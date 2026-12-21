//! Standalone dual-pane SFTP browser tab with transfer queue, activity log,
//! conflict/resume handling, recursive transfers, chmod permissions, and context menus.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fjord_ssh::sftp::{
    SftpEntry, SftpSession, TransferConflictPolicy, TransferOutcome, TransferProgress,
    format_bytes, format_unix_mode, join_remote_path, parent_remote_path,
    sanitize_download_name, validate_remote_entry_name,
};
use fjord_ssh::ssh::{SshConfig, sanitize_terminal_text};
use fjord_vault::SftpViewPrefs;
use gpui::{
    AnyElement, App, Bounds, ClipboardItem, ContentMask, Context, DispatchPhase, EventEmitter,
    ExternalPaths, FocusHandle, Focusable, Font, FontWeight, Hsla, KeyDownEvent, MouseButton,
    MouseMoveEvent, MouseUpEvent, Pixels, Point, ShapedLine, SharedString, Task, TextAlign,
    TextRun, UniformListScrollHandle, Window, anchored, canvas, div, fill, point, prelude::*, px,
    rgb, rgba, size, uniform_list,
};
use uuid::Uuid;

use crate::actions::Copy;
use crate::native_menu::{self, NativeMenuItem};
use crate::text_input::{TextFieldState, TextFieldStyle, render_text_field};
use crate::theme::Theme;

const MAX_CONCURRENT_TRANSFERS: usize = 4;
const MAX_ACTIVITY_LOG_ENTRIES: usize = 2_000;
const MAX_LOCAL_WALK_ENTRIES: usize = 50_000;
const MAX_LOCAL_WALK_DEPTH: usize = 32;
const UI_EVENT_COALESCE_INTERVAL: Duration = Duration::from_millis(33);
const AUTO_REFRESH_INTERVAL: Duration = Duration::from_secs(2);
const STATE_EMIT_INTERVAL: Duration = Duration::from_millis(150);
const BATCH_LOG_FLUSH_INTERVAL: Duration = Duration::from_secs(2);
const BATCH_LOG_THRESHOLD: usize = 8;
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
struct ConflictInfo {
    item_id: Uuid,
    direction: TransferDirection,
    file_name: String,
    source_size: Option<u64>,
    dest_size: Option<u64>,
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
    started_at: Option<Instant>,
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
    uploads: usize,
    downloads: usize,
    bytes: u64,
    skipped: usize,
    total_uploads: usize,
    total_downloads: usize,
    total_bytes: u64,
    total_skipped: usize,
    started_at: Instant,
    last_flushed: Instant,
}

impl BatchLogSummary {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            uploads: 0,
            downloads: 0,
            bytes: 0,
            skipped: 0,
            total_uploads: 0,
            total_downloads: 0,
            total_bytes: 0,
            total_skipped: 0,
            started_at: now,
            last_flushed: now,
        }
    }

    fn record_transfer(&mut self, direction: TransferDirection, bytes: u64) {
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
        let elapsed = self.started_at.elapsed().as_secs_f64().max(0.05);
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

enum WorkerEvent {
    Progress {
        id: Uuid,
        progress: TransferProgress,
    },
    Conflict {
        worker_slot: usize,
        info: ConflictInfo,
    },
    Completed {
        worker_slot: usize,
        id: Uuid,
        outcome: TransferOutcome,
    },
    Failed {
        worker_slot: usize,
        id: Uuid,
        error: String,
        cancelled: bool,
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
    remote_path_editing: bool,
    remote_path_buf: TextFieldState,
    remote_entries: Vec<SftpEntry>,
    remote_selected: HashSet<String>,
    remote_anchor: Option<String>,
    remote_sort_col: SortColumn,
    remote_sort_asc: bool,
    remote_loading: bool,
    remote_error: Option<String>,
    remote_scroll: UniformListScrollHandle,

    // Local pane state
    local_path: PathBuf,
    local_path_editing: bool,
    local_path_buf: TextFieldState,
    local_entries: Vec<LocalEntry>,
    local_selected: HashSet<String>,
    local_anchor: Option<String>,
    local_sort_col: SortColumn,
    local_sort_asc: bool,
    local_error: Option<String>,
    local_scroll: UniformListScrollHandle,

    // Transfer queue & conflict handling (O(1) lookup, persistent worker pool, virtualized list)
    worker_sessions: Vec<SftpSession>,
    worker_busy: Vec<bool>,
    queue: Vec<TransferItem>,
    queue_index: HashMap<Uuid, usize>,
    next_queued_cursor: usize,
    queue_counts: QueueCounts,
    queue_scroll: UniformListScrollHandle,
    queue_paused: bool,
    default_conflict_policy: Option<TransferConflictPolicy>,
    conflict_apply_all: bool,
    active_conflict: Option<ConflictInfo>,
    worker_tx: async_channel::Sender<WorkerEvent>,
    _worker_rx_task: Task<()>,

    // Debounced auto-refresh & tab-state emission during large batches
    pending_local_refresh: bool,
    pending_remote_refresh: bool,
    last_auto_refresh: Instant,
    last_state_emit: Instant,

    // Cached sorted/filtered directory snapshots (avoids O(N log N) work on every frame)
    cached_filter_text: String,
    cached_remote_view: Arc<Vec<SftpEntry>>,
    cached_local_view: Arc<Vec<LocalEntry>>,
    remote_view_dirty: bool,
    local_view_dirty: bool,

    // Activity log (O(1) ring buffer, virtualized list, batch coalescing, read-only text selection)
    log_entries: VecDeque<ActivityLogEntry>,
    next_log_seq: u64,
    log_scroll: UniformListScrollHandle,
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

    // Background browse / mutation / tree walk / preview / native menu tasks
    _remote_task: Option<Task<()>>,
    _tree_task: Option<Task<()>>,
    _local_walk_task: Option<Task<()>>,
    _preview_task: Option<Task<()>>,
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
        // Cancel any in-flight queue transfers cleanly when closing the SFTP tab.
        for item in &self.queue {
            item.cancel_flag.store(true, Ordering::Release);
        }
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
        let worker_sessions: Vec<SftpSession> = (0..MAX_CONCURRENT_TRANSFERS)
            .map(|_| browse_session.clone_for_worker())
            .collect();
        let worker_busy = vec![false; MAX_CONCURRENT_TRANSFERS];
        let local_home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));

        // Coalesce high-frequency progress/completion bursts to ~30 Hz so thousands of tiny files
        // never starve the GPUI main thread, while keeping idle first-event & conflict latency 0ms.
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

        let now = Instant::now();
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
            show_hidden: true,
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
            remote_path_editing: false,
            remote_path_buf: TextFieldState::new(),
            remote_entries: Vec::new(),
            remote_selected: HashSet::new(),
            remote_anchor: None,
            remote_sort_col: SortColumn::Name,
            remote_sort_asc: true,
            remote_loading: true,
            remote_error: None,
            remote_scroll: UniformListScrollHandle::new(),
            local_path: local_home.clone(),
            local_path_editing: false,
            local_path_buf: TextFieldState::new(),
            local_entries: Vec::new(),
            local_selected: HashSet::new(),
            local_anchor: None,
            local_sort_col: SortColumn::Name,
            local_sort_asc: true,
            local_error: None,
            local_scroll: UniformListScrollHandle::new(),
            worker_sessions,
            worker_busy,
            queue: Vec::new(),
            queue_index: HashMap::new(),
            next_queued_cursor: 0,
            queue_counts: QueueCounts::default(),
            queue_scroll: UniformListScrollHandle::new(),
            queue_paused: false,
            default_conflict_policy: None,
            conflict_apply_all: false,
            active_conflict: None,
            worker_tx,
            _worker_rx_task: worker_rx_task,
            pending_local_refresh: false,
            pending_remote_refresh: false,
            last_auto_refresh: now,
            last_state_emit: now,
            cached_filter_text: String::new(),
            cached_remote_view: Arc::new(Vec::new()),
            cached_local_view: Arc::new(Vec::new()),
            remote_view_dirty: true,
            local_view_dirty: true,
            log_entries: VecDeque::with_capacity(128),
            next_log_seq: 1,
            log_scroll: UniformListScrollHandle::new(),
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
            _remote_task: None,
            _tree_task: None,
            _local_walk_task: None,
            _preview_task: None,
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

    pub fn set_theme(&mut self, theme: Theme, cx: &mut Context<Self>) {
        self.theme = theme;
        cx.notify();
    }

    pub fn set_prefs(&mut self, prefs: SftpViewPrefs, cx: &mut Context<Self>) {
        let sort_changed = self.prefs.folders_first != prefs.folders_first;
        self.prefs = prefs;
        if sort_changed {
            self.remote_view_dirty = true;
            self.local_view_dirty = true;
        }
        cx.notify();
    }

    fn update_prefs_and_persist(
        &mut self,
        f: impl FnOnce(&mut SftpViewPrefs),
        cx: &mut Context<Self>,
    ) {
        let prev_folders_first = self.prefs.folders_first;
        f(&mut self.prefs);
        if self.prefs.folders_first != prev_folders_first {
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
            self.cached_remote_view = Arc::new(self.compute_filtered_remote_entries());
            self.remote_view_dirty = false;
        }
        if self.local_view_dirty {
            self.cached_local_view = Arc::new(self.compute_filtered_local_entries());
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

    fn has_log_selection(&self) -> bool {
        normalized_log_selection(self.log_selection).is_some()
    }

    fn copy_log_selection(&self, cx: &mut Context<Self>) -> bool {
        let Some(text) = extract_selected_log_text(&self.log_entries, self.log_selection) else {
            return false;
        };
        if text.is_empty() {
            return false;
        }
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        true
    }

    fn copy_full_log(&self, cx: &mut Context<Self>) {
        if self.log_entries.is_empty() {
            return;
        }
        let text: String = self
            .log_entries
            .iter()
            .rev()
            .map(ActivityLogEntry::full_line)
            .collect::<Vec<_>>()
            .join("\n");
        cx.write_to_clipboard(ClipboardItem::new_string(text));
    }

    fn select_all_log(&mut self, cx: &mut Context<Self>) {
        if let (Some(newest), Some(oldest)) = (self.log_entries.back(), self.log_entries.front()) {
            self.log_selection = Some((
                LogTextPos {
                    seq: newest.seq,
                    byte_idx: 0,
                },
                LogTextPos {
                    seq: oldest.seq,
                    byte_idx: oldest.full_line().len(),
                },
            ));
            self.log_focused = true;
            cx.notify();
        }
    }

    fn hit_test_log_pos(&self, pos: Point<Pixels>) -> Option<LogTextPos> {
        let cache = self.log_layout.borrow();
        if cache.rows.is_empty() {
            return None;
        }

        // Direct vertical band hit first.
        let mut target: Option<&LogRowLayout> = cache
            .rows
            .iter()
            .find(|r| pos.y >= r.bounds.origin.y && pos.y <= r.bounds.bottom());

        if target.is_none() {
            let top = cache
                .rows
                .iter()
                .min_by(|a, b| a.bounds.origin.y.partial_cmp(&b.bounds.origin.y).unwrap_or(std::cmp::Ordering::Equal));
            let bottom = cache
                .rows
                .iter()
                .max_by(|a, b| a.bounds.origin.y.partial_cmp(&b.bounds.origin.y).unwrap_or(std::cmp::Ordering::Equal));

            if let Some(top_row) = top
                && pos.y < top_row.bounds.origin.y
            {
                return Some(LogTextPos {
                    seq: top_row.seq,
                    byte_idx: 0,
                });
            }
            if let Some(bot_row) = bottom
                && pos.y > bot_row.bounds.bottom()
            {
                return Some(LogTextPos {
                    seq: bot_row.seq,
                    byte_idx: bot_row.shaped.text.len(),
                });
            }

            // Tiny gap between rows: pick the vertically closest row.
            target = cache.rows.iter().min_by(|a, b| {
                let da = (f32::from(pos.y)
                    - (f32::from(a.bounds.origin.y) + f32::from(a.bounds.size.height) * 0.5))
                    .abs();
                let db = (f32::from(pos.y)
                    - (f32::from(b.bounds.origin.y) + f32::from(b.bounds.size.height) * 0.5))
                    .abs();
                da.partial_cmp(&db).unwrap_or(std::cmp::Ordering::Equal)
            });
        }

        let row = target?;
        let local_x = pos.x - row.bounds.origin.x;
        let len = row.shaped.text.len();
        let byte_idx = if local_x <= px(0.0) {
            0
        } else if local_x >= row.shaped.width {
            len
        } else {
            row.shaped.closest_index_for_x(local_x).min(len)
        };
        Some(LogTextPos {
            seq: row.seq,
            byte_idx,
        })
    }

    fn log_mouse_down(
        &mut self,
        pos: Point<Pixels>,
        click_count: usize,
        shift: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.focus_handle.focus(window, cx);
        self.log_focused = true;
        self.active_field = ActiveTextField::None;
        self.context_menu = None;
        self.path_menu = None;

        let Some(hit) = self.hit_test_log_pos(pos) else {
            self.log_selection = None;
            self.log_dragging = false;
            cx.notify();
            return;
        };

        if click_count >= 3 {
            let line_len = self
                .log_entries
                .iter()
                .rev()
                .find(|e| e.seq == hit.seq)
                .map_or(hit.byte_idx, |e| e.full_line().len());
            self.log_selection = Some((
                LogTextPos {
                    seq: hit.seq,
                    byte_idx: 0,
                },
                LogTextPos {
                    seq: hit.seq,
                    byte_idx: line_len,
                },
            ));
            self.log_dragging = false;
        } else if click_count == 2 {
            let (ws, we) = self
                .log_entries
                .iter()
                .rev()
                .find(|e| e.seq == hit.seq)
                .map(|e| log_word_bounds_at(&e.full_line(), hit.byte_idx))
                .unwrap_or((hit.byte_idx, hit.byte_idx));
            self.log_selection = Some((
                LogTextPos {
                    seq: hit.seq,
                    byte_idx: ws,
                },
                LogTextPos {
                    seq: hit.seq,
                    byte_idx: we,
                },
            ));
            self.log_dragging = false;
        } else if shift
            && let Some((anchor, _)) = self.log_selection
        {
            self.log_selection = Some((anchor, hit));
            self.log_dragging = true;
        } else {
            self.log_selection = Some((hit, hit));
            self.log_dragging = true;
        }
        cx.notify();
    }

    fn log_mouse_drag(&mut self, pos: Point<Pixels>, cx: &mut Context<Self>) {
        if !self.log_dragging {
            return;
        }
        let Some(hit) = self.hit_test_log_pos(pos) else {
            return;
        };
        if let Some((anchor, head)) = self.log_selection
            && head != hit
        {
            self.log_selection = Some((anchor, hit));
            cx.notify();
        }
    }

    fn open_log_context_menu(
        &mut self,
        pos: Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !native_menu::is_supported() {
            return;
        }
        let has_sel = self.has_log_selection();
        let has_entries = !self.log_entries.is_empty();
        let items = vec![
            NativeMenuItem::action_enabled(1, "Copy", has_sel),
            NativeMenuItem::action_enabled(2, "Select All", has_entries),
            NativeMenuItem::Separator,
            NativeMenuItem::action_enabled(3, "Copy Full Log", has_entries),
            NativeMenuItem::action_enabled(4, "Clear Log", has_entries),
        ];
        if let Some(menu_task) =
            native_menu::popup_context_menu(window, pos, self.theme.is_ui_dark(), items, cx)
        {
            self._menu_task = Some(cx.spawn_in(window, async move |weak, cx| {
                let Some(choice) = menu_task.await else {
                    return;
                };
                let _ = weak.update(cx, |this, cx| match choice {
                    1 => {
                        this.copy_log_selection(cx);
                    }
                    2 => this.select_all_log(cx),
                    3 => this.copy_full_log(cx),
                    4 => {
                        this.log_entries.clear();
                        this.log_selection = None;
                        this.log_dragging = false;
                        this.has_unread_log_error = false;
                        cx.notify();
                    }
                    _ => {}
                });
            }));
        }
    }

    fn compute_filtered_remote_entries(&self) -> Vec<SftpEntry> {
        sort_remote_entries(
            &self.remote_entries,
            self.show_hidden,
            &self.cached_filter_text,
            self.remote_sort_col,
            self.remote_sort_asc,
            self.prefs.folders_first,
        )
    }

    fn compute_filtered_local_entries(&self) -> Vec<LocalEntry> {
        sort_local_entries(
            &self.local_entries,
            self.show_hidden,
            &self.cached_filter_text,
            self.local_sort_col,
            self.local_sort_asc,
            self.prefs.folders_first,
        )
    }

    fn filtered_remote_entries(&self) -> Vec<SftpEntry> {
        if !self.remote_view_dirty && self.filter_buf.text() == self.cached_filter_text {
            (*self.cached_remote_view).clone()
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
            (*self.cached_local_view).clone()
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
    }

    fn navigate_local(&mut self, target: PathBuf, cx: &mut Context<Self>) {
        let resolved = if target.is_dir() {
            target
        } else {
            self.local_error = Some(format!("Not a directory: {}", target.display()));
            cx.notify();
            return;
        };
        let changed_dir = self.local_path != resolved;
        self.local_path = resolved;
        self.local_path_editing = false;
        if changed_dir {
            self.local_selected.clear();
            self.local_anchor = None;
            self.type_ahead_buf.clear();
            self.local_scroll
                .scroll_to_item(0, gpui::ScrollStrategy::Top);
        }
        self.refresh_local();
        cx.notify();
    }

    fn navigate_remote(&mut self, path: String, cx: &mut Context<Self>) {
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
        let task = cx.spawn(async move |weak, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { session.list_directory_blocking(path) })
                .await;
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
                                let count = listing.entries.len();
                                let shown_path = listing.path.clone();
                                this.remote_path = listing.path;
                                this.remote_entries = listing.entries;
                                this.remote_view_dirty = true;
                                this.remote_error = None;
                                if changed_dir {
                                    this.remote_selected.clear();
                                    this.remote_anchor = None;
                                    this.type_ahead_buf.clear();
                                    this.remote_scroll
                                        .scroll_to_item(0, gpui::ScrollStrategy::Top);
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
                                this.conn_status = ConnectionStatus::Error;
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

    fn enqueue_local_paths_for_upload(&mut self, paths: Vec<PathBuf>, cx: &mut Context<Self>) {
        if paths.is_empty() {
            return;
        }
        let remote_base = self.remote_path.clone();
        let mut added = 0usize;
        let mut dirs_to_walk: Vec<(PathBuf, String)> = Vec::new();
        for path in paths {
            let Ok(lmeta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if lmeta.file_type().is_symlink() {
                self.push_log(
                    LogLevel::Warn,
                    format!("Skipped symlink during upload: {}", path.display()),
                );
                continue;
            }
            let Some(root_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Ok(safe_root) = validate_remote_entry_name(root_name) else {
                self.push_log(
                    LogLevel::Warn,
                    format!("Skipped unsafe filename: {root_name}"),
                );
                continue;
            };
            if lmeta.is_file() {
                let remote_dest = join_remote_path(&remote_base, &safe_root);
                self.push_transfer(
                    TransferDirection::Upload,
                    path,
                    remote_dest,
                    safe_root,
                    Some(lmeta.len()),
                    None,
                );
                added += 1;
            } else if lmeta.is_dir() {
                dirs_to_walk.push((path, safe_root));
            }
        }
        if added > 0 {
            self.dock_open = true;
            self.dock_tab = DockTab::Queue;
            self.push_log(
                LogLevel::Info,
                format!(
                    "Queued {added} file{} for upload to {}",
                    if added == 1 { "" } else { "s" },
                    remote_base
                ),
            );
            self.pump_queue(cx);
            cx.emit(SftpViewEvent::StateChanged);
            cx.notify();
        }
        if !dirs_to_walk.is_empty() {
            let dir_count = dirs_to_walk.len();
            self.dock_open = true;
            self.dock_tab = DockTab::Queue;
            self.push_log(
                LogLevel::Info,
                format!(
                    "Scanning {dir_count} local folder{} for upload…",
                    if dir_count == 1 { "" } else { "s" }
                ),
            );
            cx.notify();

            let task = cx.spawn(async move |weak, cx| {
                let collected = cx
                    .background_executor()
                    .spawn(async move {
                        let mut out = Vec::new();
                        for (dir_path, safe_root) in dirs_to_walk {
                            collect_local_tree(&dir_path, &[safe_root], 0, &mut out);
                        }
                        out
                    })
                    .await;
                cx.update(|cx| {
                    if let Some(entity) = weak.upgrade() {
                        entity.update(cx, |this, cx| {
                            let count = collected.len();
                            this.queue.reserve(count);
                            this.queue_index.reserve(count);
                            for (local_file, rel_segs, size) in collected {
                                let mut remote_dest = remote_base.clone();
                                for seg in &rel_segs {
                                    remote_dest = join_remote_path(&remote_dest, seg);
                                }
                                let label = rel_segs.join("/");
                                this.push_transfer(
                                    TransferDirection::Upload,
                                    local_file,
                                    remote_dest,
                                    label,
                                    Some(size),
                                    None,
                                );
                            }
                            if count > 0 {
                                this.push_log(
                                    LogLevel::Info,
                                    format!(
                                        "Queued {count} file{} from local folder(s) for upload to {remote_base}",
                                        if count == 1 { "" } else { "s" }
                                    ),
                                );
                                this.pump_queue(cx);
                            } else {
                                this.push_log(
                                    LogLevel::Info,
                                    "No regular files found in selected local folder(s)".to_string(),
                                );
                            }
                            cx.emit(SftpViewEvent::StateChanged);
                            cx.notify();
                        });
                    }
                });
            });
            self._local_walk_task = Some(task);
        }
    }

    fn enqueue_remote_entries_for_download(
        &mut self,
        entries: Vec<SftpEntry>,
        cx: &mut Context<Self>,
    ) {
        if entries.is_empty() {
            return;
        }
        let remote_base = self.remote_path.clone();
        let local_base = self.local_path.clone();
        let mut dirs_to_walk = Vec::new();
        let mut added = 0usize;

        for entry in entries {
            if entry.is_dir && !entry.is_symlink {
                dirs_to_walk.push(entry.name);
            } else if !entry.is_dir {
                let Ok(safe_name) = sanitize_download_name(&entry.name) else {
                    self.push_log(
                        LogLevel::Warn,
                        format!("Skipped unsafe remote filename: {}", entry.display_name()),
                    );
                    continue;
                };
                let remote_src = join_remote_path(&remote_base, &entry.name);
                let local_dest = local_base.join(&safe_name);
                self.push_transfer(
                    TransferDirection::Download,
                    local_dest,
                    remote_src,
                    safe_name,
                    Some(entry.size),
                    entry.mtime,
                );
                added += 1;
            }
        }

        if added > 0 {
            self.dock_open = true;
            self.dock_tab = DockTab::Queue;
            self.push_log(
                LogLevel::Info,
                format!(
                    "Queued {added} file{} for download to {}",
                    if added == 1 { "" } else { "s" },
                    local_base.display()
                ),
            );
            self.pump_queue(cx);
            cx.emit(SftpViewEvent::StateChanged);
            cx.notify();
        }

        if !dirs_to_walk.is_empty() {
            let session = self.browse_session.clone_for_worker();
            self.dock_open = true;
            self.dock_tab = DockTab::Queue;
            self.push_log(
                LogLevel::Info,
                format!(
                    "Scanning {} remote folder{} for recursive download…",
                    dirs_to_walk.len(),
                    if dirs_to_walk.len() == 1 { "" } else { "s" }
                ),
            );
            cx.notify();

            let task = cx.spawn(async move |weak, cx| {
                let walked = cx
                    .background_executor()
                    .spawn(async move {
                        let mut files = Vec::new();
                        for dir_name in dirs_to_walk {
                            let Ok(safe_root) = sanitize_download_name(&dir_name) else {
                                continue;
                            };
                            let remote_dir = join_remote_path(&remote_base, &dir_name);
                            let tree = session.collect_remote_tree_blocking(remote_dir)?;
                            for node in tree {
                                if !node.is_dir {
                                    let mut local_dest = local_base.join(&safe_root);
                                    for seg in &node.rel_components {
                                        local_dest.push(seg);
                                    }
                                    let label = format!(
                                        "{safe_root}/{}",
                                        node.rel_components.join("/")
                                    );
                                    files.push((
                                        local_dest,
                                        node.remote_path,
                                        label,
                                        node.size,
                                        node.mtime,
                                    ));
                                }
                            }
                        }
                        Ok::<_, String>(files)
                    })
                    .await;

                cx.update(|cx| {
                    if let Some(entity) = weak.upgrade() {
                        entity.update(cx, |this, cx| {
                            match walked {
                                Ok(files) => {
                                    let count = files.len();
                                    for (local_dest, remote_src, label, size, mtime) in files {
                                        this.push_transfer(
                                            TransferDirection::Download,
                                            local_dest,
                                            remote_src,
                                            label,
                                            Some(size),
                                            mtime,
                                        );
                                    }
                                    this.push_log(
                                        LogLevel::Info,
                                        format!(
                                            "Queued {count} file{} from remote folder(s)",
                                            if count == 1 { "" } else { "s" }
                                        ),
                                    );
                                    this.pump_queue(cx);
                                }
                                Err(err) => {
                                    this.push_log(
                                        LogLevel::Error,
                                        format!("Recursive remote scan failed: {err}"),
                                    );
                                }
                            }
                            cx.emit(SftpViewEvent::StateChanged);
                            cx.notify();
                        });
                    }
                });
            });
            self._tree_task = Some(task);
        }
    }

    fn push_transfer(
        &mut self,
        direction: TransferDirection,
        local_path: PathBuf,
        remote_path: String,
        display_name: String,
        total: Option<u64>,
        source_mtime: Option<u64>,
    ) {
        let id = Uuid::new_v4();
        let idx = self.queue.len();
        self.queue.push(TransferItem {
            id,
            direction,
            local_path,
            remote_path,
            display_name,
            status: TransferStatus::Queued,
            transferred: 0,
            total,
            source_mtime,
            started_at: None,
            speed_bps: 0.0,
            cancel_flag: Arc::new(AtomicBool::new(false)),
            conflict_override: None,
            detail: None,
        });
        self.queue_index.insert(id, idx);
        self.queue_counts.inc(&TransferStatus::Queued);
    }

    fn pump_queue(&mut self, cx: &mut Context<Self>) {
        if self.queue_paused {
            return;
        }
        while let Some(worker_slot) = self.worker_busy.iter().position(|busy| !*busy) {
            // Advance O(1) amortized cursor to the next Queued item.
            while self.next_queued_cursor < self.queue.len()
                && self.queue[self.next_queued_cursor].status != TransferStatus::Queued
            {
                self.next_queued_cursor += 1;
            }
            if self.next_queued_cursor >= self.queue.len() {
                break;
            }
            let idx = self.next_queued_cursor;
            self.next_queued_cursor += 1;

            self.set_item_status(idx, TransferStatus::Running);
            let item = &mut self.queue[idx];
            item.started_at = Some(Instant::now());
            item.speed_bps = 0.0;
            item.detail = None;
            item.cancel_flag = Arc::new(AtomicBool::new(false));

            let id = item.id;
            let direction = item.direction;
            let local_path = item.local_path.clone();
            let remote_path = item.remote_path.clone();
            let display_name = item.display_name.clone();
            let source_size = item.total;
            let source_mtime = item.source_mtime;
            let cancel = Arc::clone(&item.cancel_flag);
            let policy = item.conflict_override.or(self.default_conflict_policy);
            // Reuse this worker slot's persistent SFTP session (zero extra SSH channel opens!).
            let session = self.worker_sessions[worker_slot].clone();
            let tx = self.worker_tx.clone();
            self.worker_busy[worker_slot] = true;

            cx.background_executor()
                .spawn(async move {
                    // Pre-flight conflict check when no conflict policy has been chosen yet.
                    let resolved_policy = match policy {
                        Some(p) => p,
                        None => match direction {
                            TransferDirection::Download => {
                                if let Ok(meta) = std::fs::symlink_metadata(&local_path) {
                                    let dest_size = Some(meta.len());
                                    let can_resume = meta.is_file()
                                        && source_size.is_some_and(|s| meta.len() < s);
                                    let _ = tx
                                        .send(WorkerEvent::Conflict {
                                            worker_slot,
                                            info: ConflictInfo {
                                                item_id: id,
                                                direction,
                                                file_name: display_name,
                                                source_size,
                                                dest_size,
                                                can_resume,
                                            },
                                        })
                                        .await;
                                    return;
                                }
                                TransferConflictPolicy::Overwrite
                            }
                            TransferDirection::Upload => {
                                match session.stat_blocking(remote_path.clone()) {
                                    Ok(Some(stat)) if !stat.is_dir => {
                                        let can_resume =
                                            source_size.is_some_and(|s| stat.size < s);
                                        let _ = tx
                                            .send(WorkerEvent::Conflict {
                                                worker_slot,
                                                info: ConflictInfo {
                                                    item_id: id,
                                                    direction,
                                                    file_name: display_name,
                                                    source_size,
                                                    dest_size: Some(stat.size),
                                                    can_resume,
                                                },
                                            })
                                            .await;
                                        return;
                                    }
                                    Ok(_) => TransferConflictPolicy::Overwrite,
                                    Err(err) => {
                                        let _ = tx
                                            .send(WorkerEvent::Failed {
                                                worker_slot,
                                                id,
                                                error: err,
                                                cancelled: false,
                                            })
                                            .await;
                                        return;
                                    }
                                }
                            }
                        },
                    };

                    let progress_tx = tx.clone();
                    let result = match direction {
                        TransferDirection::Download => {
                            let dest_dir = local_path
                                .parent()
                                .unwrap_or_else(|| Path::new("."))
                                .to_path_buf();
                            session.download_file_streaming(
                                remote_path,
                                dest_dir,
                                resolved_policy,
                                source_size,
                                source_mtime,
                                Arc::clone(&cancel),
                                |progress| {
                                    let _ = progress_tx
                                        .try_send(WorkerEvent::Progress { id, progress });
                                },
                            )
                        }
                        TransferDirection::Upload => session.upload_file_streaming(
                            local_path,
                            remote_path,
                            resolved_policy,
                            Arc::clone(&cancel),
                            |progress| {
                                let _ =
                                    progress_tx.try_send(WorkerEvent::Progress { id, progress });
                            },
                        ),
                    };

                    // Always await delivery of terminal events so a full channel can never leak a worker slot!
                    match result {
                        Ok(outcome) => {
                            let _ = tx
                                .send(WorkerEvent::Completed {
                                    worker_slot,
                                    id,
                                    outcome,
                                })
                                .await;
                        }
                        Err(error) => {
                            let cancelled = cancel.load(Ordering::Acquire)
                                || error.eq_ignore_ascii_case("Transfer cancelled");
                            let _ = tx
                                .send(WorkerEvent::Failed {
                                    worker_slot,
                                    id,
                                    error,
                                    cancelled,
                                })
                                .await;
                        }
                    }
                })
                .detach();
        }
    }

    fn handle_worker_events(&mut self, events: Vec<WorkerEvent>, cx: &mut Context<Self>) {
        let mut need_pump = false;
        let mut state_changed = false;

        // Enter batch-summary logging mode whenever a large transfer batch is in flight so
        // thousands of tiny files don't spam/evict the activity log with per-file lines.
        if self.batch_log.is_none() && self.queue_counts.active() > BATCH_LOG_THRESHOLD {
            self.batch_log = Some(BatchLogSummary::new());
        }

        for ev in events {
            match ev {
                WorkerEvent::Progress { id, progress } => {
                    if let Some(&idx) = self.queue_index.get(&id)
                        && let Some(item) = self.queue.get_mut(idx)
                    {
                        item.transferred = progress.transferred;
                        if progress.total.is_some() {
                            item.total = progress.total;
                        }
                        if let Some(started) = item.started_at {
                            let secs = started.elapsed().as_secs_f64();
                            if secs > 0.05 {
                                item.speed_bps = item.transferred as f64 / secs;
                            }
                        }
                    }
                }
                WorkerEvent::Conflict { worker_slot, info } => {
                    if let Some(slot) = self.worker_busy.get_mut(worker_slot) {
                        *slot = false;
                    }
                    if let Some(&idx) = self.queue_index.get(&info.item_id) {
                        self.set_item_status(idx, TransferStatus::AwaitingConflict);
                    }
                    if let Some(policy) = self.default_conflict_policy {
                        self.apply_conflict_decision(info.item_id, policy, false, cx);
                    } else if self.active_conflict.is_none() {
                        self.active_conflict = Some(info);
                    }
                    need_pump = true;
                    state_changed = true;
                }
                WorkerEvent::Completed {
                    worker_slot,
                    id,
                    outcome,
                } => {
                    if let Some(slot) = self.worker_busy.get_mut(worker_slot) {
                        *slot = false;
                    }
                    need_pump = true;
                    state_changed = true;
                    if let Some(&idx) = self.queue_index.get(&id)
                        && idx < self.queue.len()
                    {
                        let dir = self.queue[idx].direction;
                        let name = self.queue[idx].display_name.clone();
                        let elapsed = self.queue[idx]
                            .started_at
                            .map(|t| t.elapsed().as_secs_f64())
                            .unwrap_or(0.0);
                        if outcome.skipped {
                            self.set_item_status(idx, TransferStatus::Skipped);
                            self.queue[idx].detail = Some("Skipped (already exists)".to_string());
                            if let Some(batch) = self.batch_log.as_mut() {
                                batch.record_skip();
                            } else {
                                self.push_log(
                                    LogLevel::Warn,
                                    format!("SKIP {name} (already exists)"),
                                );
                            }
                        } else {
                            self.set_item_status(idx, TransferStatus::Completed);
                            if let Some(total) = self.queue[idx].total {
                                self.queue[idx].transferred = total;
                            } else {
                                self.queue[idx].transferred =
                                    outcome.bytes_transferred + outcome.resumed_from;
                            }
                            let resumed = if outcome.resumed_from > 0 {
                                format!(" (resumed from {})", format_bytes(outcome.resumed_from))
                            } else {
                                String::new()
                            };
                            self.queue[idx].detail = Some(format!(
                                "{} in {:.1}s{resumed}",
                                format_bytes(outcome.bytes_transferred),
                                elapsed.max(0.1)
                            ));
                            if let Some(batch) = self.batch_log.as_mut() {
                                batch.record_transfer(dir, outcome.bytes_transferred);
                            } else {
                                let verb = match dir {
                                    TransferDirection::Upload => "UPLOAD",
                                    TransferDirection::Download => "DOWNLOAD",
                                };
                                self.push_log(
                                    LogLevel::Success,
                                    format!(
                                        "{verb} {name} -> {} ({} in {:.1}s){resumed}",
                                        outcome.dest_path,
                                        format_bytes(outcome.bytes_transferred),
                                        elapsed.max(0.1)
                                    ),
                                );
                            }
                            match dir {
                                TransferDirection::Download => self.pending_local_refresh = true,
                                TransferDirection::Upload => self.pending_remote_refresh = true,
                            }
                        }
                    }
                }
                WorkerEvent::Failed {
                    worker_slot,
                    id,
                    error,
                    cancelled,
                } => {
                    if let Some(slot) = self.worker_busy.get_mut(worker_slot) {
                        *slot = false;
                    }
                    need_pump = true;
                    state_changed = true;
                    if let Some(&idx) = self.queue_index.get(&id)
                        && idx < self.queue.len()
                    {
                        let name = self.queue[idx].display_name.clone();
                        if cancelled {
                            self.set_item_status(idx, TransferStatus::Cancelled);
                            self.queue[idx].detail = Some("Cancelled".to_string());
                            self.push_log(LogLevel::Warn, format!("CANCELLED {name}"));
                        } else {
                            self.set_item_status(idx, TransferStatus::Failed(error.clone()));
                            self.queue[idx].detail = Some(error.clone());
                            // Always log individual failures immediately even in batch mode.
                            self.push_log(LogLevel::Error, format!("FAILED {name}: {error}"));
                        }
                    }
                }
            }
        }

        if self.active_conflict.is_none()
            && self.queue_counts.awaiting > 0
            && let Some(policy) = self.default_conflict_policy
            && let Some(next_id) = self
                .queue
                .iter()
                .find(|i| i.status == TransferStatus::AwaitingConflict)
                .map(|i| i.id)
        {
            self.apply_conflict_decision(next_id, policy, false, cx);
        }

        if need_pump {
            self.pump_queue(cx);
        }

        let all_idle = self.queue_counts.active() == 0;

        // Flush periodic or final batch-summary log line.
        if let Some(mut batch) = self.batch_log.take() {
            if all_idle {
                if let Some(line) = batch.format_final_line() {
                    self.push_log(LogLevel::Success, line);
                }
            } else {
                if batch.pending_events() > 0
                    && batch.last_flushed.elapsed() >= BATCH_LOG_FLUSH_INTERVAL
                    && let Some(line) = batch.format_progress_line()
                {
                    self.push_log(LogLevel::Info, line);
                }
                self.batch_log = Some(batch);
            }
        }

        // Debounce directory refreshes so uploading/downloading 1,000 tiny files triggers
        // 1–2 refreshes instead of 1,000 `READDIR` RPCs.
        let should_refresh =
            all_idle || self.last_auto_refresh.elapsed() >= AUTO_REFRESH_INTERVAL;
        if should_refresh && (self.pending_local_refresh || self.pending_remote_refresh) {
            self.last_auto_refresh = Instant::now();
            if self.pending_local_refresh {
                self.pending_local_refresh = false;
                self.refresh_local();
            }
            if self.pending_remote_refresh && !self.remote_loading {
                self.pending_remote_refresh = false;
                let path = self.remote_path.clone();
                self.navigate_remote(path, cx);
            }
        }

        if state_changed && (all_idle || self.last_state_emit.elapsed() >= STATE_EMIT_INTERVAL) {
            self.last_state_emit = Instant::now();
            cx.emit(SftpViewEvent::StateChanged);
        }
        cx.notify();
    }

    fn apply_conflict_decision(
        &mut self,
        item_id: Uuid,
        policy: TransferConflictPolicy,
        apply_all: bool,
        cx: &mut Context<Self>,
    ) {
        if apply_all {
            self.default_conflict_policy = Some(policy);
        }
        if self
            .active_conflict
            .as_ref()
            .is_some_and(|c| c.item_id == item_id)
        {
            self.active_conflict = None;
        }
        if apply_all {
            for idx in 0..self.queue.len() {
                if self.queue[idx].id == item_id
                    || self.queue[idx].status == TransferStatus::AwaitingConflict
                {
                    self.queue[idx].conflict_override = Some(policy);
                    if self.queue[idx].status == TransferStatus::AwaitingConflict {
                        self.set_item_status(idx, TransferStatus::Queued);
                        self.next_queued_cursor = self.next_queued_cursor.min(idx);
                    }
                }
            }
        } else if let Some(&idx) = self.queue_index.get(&item_id)
            && idx < self.queue.len()
        {
            self.queue[idx].conflict_override = Some(policy);
            if self.queue[idx].status == TransferStatus::AwaitingConflict {
                self.set_item_status(idx, TransferStatus::Queued);
                self.next_queued_cursor = self.next_queued_cursor.min(idx);
            }
        }
        self.conflict_apply_all = false;
        self.pump_queue(cx);
        cx.notify();
    }

    fn submit_dialog(&mut self, cx: &mut Context<Self>) {
        let Some(dialog) = self.dialog.clone() else {
            return;
        };
        match dialog {
            ModalDialog::NewFolder { side, input } => {
                let raw = input.text();
                let name = match validate_remote_entry_name(&raw) {
                    Ok(valid) => valid,
                    Err(err) => {
                        self.dialog_error = Some(err);
                        cx.notify();
                        return;
                    }
                };
                self.dialog = None;
                self.dialog_error = None;
                self.active_field = ActiveTextField::None;
                match side {
                    PaneSide::Local => {
                        let target = self.local_path.join(&name);
                        match std::fs::create_dir(&target) {
                            Ok(()) => {
                                self.push_log(
                                    LogLevel::Success,
                                    format!("LOCAL MKDIR {}", target.display()),
                                );
                                self.refresh_local();
                            }
                            Err(err) => {
                                let msg = format!("Could not create folder: {err}");
                                self.local_error = Some(msg.clone());
                                self.push_log(LogLevel::Error, msg);
                            }
                        }
                        cx.notify();
                    }
                    PaneSide::Remote => {
                        let target = join_remote_path(&self.remote_path, &name);
                        let list_dir = self.remote_path.clone();
                        self.remote_loading = true;
                        self.remote_error = None;
                        cx.notify();

                        let session = self.browse_session.clone();
                        let target_log = target.clone();
                        let task = cx.spawn(async move |weak, cx| {
                            let res = cx
                                .background_executor()
                                .spawn(async move {
                                    session.mkdir_and_list_blocking(target, list_dir)
                                })
                                .await;
                            cx.update(|cx| {
                                if let Some(entity) = weak.upgrade() {
                                    entity.update(cx, |this, cx| {
                                        this.remote_loading = false;
                                        match res {
                                            Ok(listing) => {
                                                this.remote_path = listing.path;
                                                this.remote_entries = listing.entries;
                                                this.remote_view_dirty = true;
                                                this.push_log(
                                                    LogLevel::Success,
                                                    format!("MKDIR {target_log}"),
                                                );
                                            }
                                            Err(err) => {
                                                this.remote_error = Some(err.clone());
                                                this.push_log(
                                                    LogLevel::Error,
                                                    format!("MKDIR {target_log} failed: {err}"),
                                                );
                                            }
                                        }
                                        cx.notify();
                                    });
                                }
                            });
                        });
                        self._remote_task = Some(task);
                    }
                }
            }
            ModalDialog::NewFile { side, input } => {
                let raw = input.text();
                let name = match validate_remote_entry_name(&raw) {
                    Ok(valid) => valid,
                    Err(err) => {
                        self.dialog_error = Some(err);
                        cx.notify();
                        return;
                    }
                };
                self.dialog = None;
                self.dialog_error = None;
                self.active_field = ActiveTextField::None;
                match side {
                    PaneSide::Local => {
                        let target = self.local_path.join(&name);
                        let mut opts = std::fs::OpenOptions::new();
                        opts.write(true).create_new(true);
                        match opts.open(&target) {
                            Ok(_) => {
                                self.push_log(
                                    LogLevel::Success,
                                    format!("LOCAL NEW FILE {}", target.display()),
                                );
                                self.refresh_local();
                            }
                            Err(err) => {
                                let msg = format!("Could not create file: {err}");
                                self.local_error = Some(msg.clone());
                                self.push_log(LogLevel::Error, msg);
                            }
                        }
                        cx.notify();
                    }
                    PaneSide::Remote => {
                        let target = join_remote_path(&self.remote_path, &name);
                        let list_dir = self.remote_path.clone();
                        self.remote_loading = true;
                        self.remote_error = None;
                        cx.notify();

                        let session = self.browse_session.clone();
                        let target_log = target.clone();
                        let task = cx.spawn(async move |weak, cx| {
                            let res = cx
                                .background_executor()
                                .spawn(async move {
                                    session.create_empty_file_and_list_blocking(target, list_dir)
                                })
                                .await;
                            cx.update(|cx| {
                                if let Some(entity) = weak.upgrade() {
                                    entity.update(cx, |this, cx| {
                                        this.remote_loading = false;
                                        match res {
                                            Ok(listing) => {
                                                this.remote_path = listing.path;
                                                this.remote_entries = listing.entries;
                                                this.remote_view_dirty = true;
                                                this.push_log(
                                                    LogLevel::Success,
                                                    format!("NEW FILE {target_log}"),
                                                );
                                            }
                                            Err(err) => {
                                                this.remote_error = Some(err.clone());
                                                this.push_log(
                                                    LogLevel::Error,
                                                    format!("NEW FILE {target_log} failed: {err}"),
                                                );
                                            }
                                        }
                                        cx.notify();
                                    });
                                }
                            });
                        });
                        self._remote_task = Some(task);
                    }
                }
            }
            ModalDialog::Rename {
                side,
                old_name,
                input,
            } => {
                let raw = input.text();
                let new_name = match validate_remote_entry_name(&raw) {
                    Ok(valid) => valid,
                    Err(err) => {
                        self.dialog_error = Some(err);
                        cx.notify();
                        return;
                    }
                };
                if new_name == old_name {
                    self.dialog = None;
                    self.dialog_error = None;
                    self.active_field = ActiveTextField::None;
                    cx.notify();
                    return;
                }
                self.dialog = None;
                self.dialog_error = None;
                self.active_field = ActiveTextField::None;
                match side {
                    PaneSide::Local => {
                        let old_path = self.local_path.join(&old_name);
                        let new_path = self.local_path.join(&new_name);
                        match std::fs::rename(&old_path, &new_path) {
                            Ok(()) => {
                                self.push_log(
                                    LogLevel::Success,
                                    format!("LOCAL RENAME {old_name} -> {new_name}"),
                                );
                                self.refresh_local();
                            }
                            Err(err) => {
                                let msg = format!("Rename failed: {err}");
                                self.local_error = Some(msg.clone());
                                self.push_log(LogLevel::Error, msg);
                            }
                        }
                        cx.notify();
                    }
                    PaneSide::Remote => {
                        let old_path = join_remote_path(&self.remote_path, &old_name);
                        let new_path = join_remote_path(&self.remote_path, &new_name);
                        let list_dir = self.remote_path.clone();
                        self.remote_loading = true;
                        self.remote_error = None;
                        cx.notify();

                        let session = self.browse_session.clone();
                        let task = cx.spawn(async move |weak, cx| {
                            let res = cx
                                .background_executor()
                                .spawn(async move {
                                    session.rename_and_list_blocking(old_path, new_path, list_dir)
                                })
                                .await;
                            cx.update(|cx| {
                                if let Some(entity) = weak.upgrade() {
                                    entity.update(cx, |this, cx| {
                                        this.remote_loading = false;
                                        match res {
                                            Ok(listing) => {
                                                this.remote_path = listing.path;
                                                this.remote_entries = listing.entries;
                                                this.remote_view_dirty = true;
                                                this.push_log(
                                                    LogLevel::Success,
                                                    format!("RENAME {old_name} -> {new_name}"),
                                                );
                                            }
                                            Err(err) => {
                                                this.remote_error = Some(err.clone());
                                                this.push_log(
                                                    LogLevel::Error,
                                                    format!("RENAME {old_name} failed: {err}"),
                                                );
                                            }
                                        }
                                        cx.notify();
                                    });
                                }
                            });
                        });
                        self._remote_task = Some(task);
                    }
                }
            }
            ModalDialog::Chmod {
                name,
                remote_path,
                mode,
                input,
            } => {
                let raw = input.text().trim().to_string();
                let parsed_mode = if raw.is_empty() {
                    mode
                } else {
                    match u32::from_str_radix(raw.trim_start_matches('0').max("0"), 8) {
                        Ok(m) if m <= 0o7777 => m,
                        _ => {
                            self.dialog_error =
                                Some("Enter a valid octal mode (e.g. 0644 or 0755)".to_string());
                            cx.notify();
                            return;
                        }
                    }
                };
                self.dialog = None;
                self.dialog_error = None;
                self.active_field = ActiveTextField::None;
                self.remote_loading = true;
                self.remote_error = None;
                cx.notify();

                let list_dir = self.remote_path.clone();
                let session = self.browse_session.clone();
                let task = cx.spawn(async move |weak, cx| {
                    let res = cx
                        .background_executor()
                        .spawn(async move {
                            session.chmod_and_list_blocking(remote_path, parsed_mode, list_dir)
                        })
                        .await;
                    cx.update(|cx| {
                        if let Some(entity) = weak.upgrade() {
                            entity.update(cx, |this, cx| {
                                this.remote_loading = false;
                                match res {
                                    Ok(listing) => {
                                        this.remote_path = listing.path;
                                        this.remote_entries = listing.entries;
                                        this.remote_view_dirty = true;
                                        this.push_log(
                                            LogLevel::Success,
                                            format!("CHMOD {:04o} {name}", parsed_mode),
                                        );
                                    }
                                    Err(err) => {
                                        this.remote_error = Some(err.clone());
                                        this.push_log(
                                            LogLevel::Error,
                                            format!("CHMOD {name} failed: {err}"),
                                        );
                                    }
                                }
                                cx.notify();
                            });
                        }
                    });
                });
                self._remote_task = Some(task);
            }
            ModalDialog::ConfirmDelete { side, items } => {
                self.dialog = None;
                self.dialog_error = None;
                self.active_field = ActiveTextField::None;
                match side {
                    PaneSide::Local => {
                        let mut deleted = 0usize;
                        for (name, is_dir, is_symlink) in items {
                            let target = self.local_path.join(&name);
                            let res = if is_dir && !is_symlink {
                                std::fs::remove_dir_all(&target)
                            } else {
                                std::fs::remove_file(&target)
                            };
                            match res {
                                Ok(()) => {
                                    deleted += 1;
                                }
                                Err(err) => {
                                    let msg = format!("Delete {name} failed: {err}");
                                    self.local_error = Some(msg.clone());
                                    self.push_log(LogLevel::Error, msg);
                                }
                            }
                        }
                        if deleted > 0 {
                            self.push_log(
                                LogLevel::Success,
                                format!(
                                    "LOCAL DELETE ({deleted} item{})",
                                    if deleted == 1 { "" } else { "s" }
                                ),
                            );
                        }
                        self.local_selected.clear();
                        self.refresh_local();
                        cx.notify();
                    }
                    PaneSide::Remote => {
                        let base = self.remote_path.clone();
                        let list_dir = self.remote_path.clone();
                        self.remote_loading = true;
                        self.remote_error = None;
                        self.remote_selected.clear();
                        cx.notify();

                        let session = self.browse_session.clone();
                        let task = cx.spawn(async move |weak, cx| {
                            let res = cx
                                .background_executor()
                                .spawn(async move {
                                    let mut total_deleted = 0usize;
                                    let mut latest_listing = None;
                                    for (name, is_dir, is_symlink) in items {
                                        let target = join_remote_path(&base, &name);
                                        let (n, listing) = session
                                            .delete_recursive_and_list_blocking(
                                                target,
                                                is_dir,
                                                is_symlink,
                                                list_dir.clone(),
                                            )?;
                                        total_deleted += n;
                                        latest_listing = Some(listing);
                                    }
                                    let listing = match latest_listing {
                                        Some(l) => l,
                                        None => session.list_directory_blocking(list_dir)?,
                                    };
                                    Ok::<_, String>((total_deleted, listing))
                                })
                                .await;
                            cx.update(|cx| {
                                if let Some(entity) = weak.upgrade() {
                                    entity.update(cx, |this, cx| {
                                        this.remote_loading = false;
                                        match res {
                                            Ok((deleted, listing)) => {
                                                this.remote_path = listing.path;
                                                this.remote_entries = listing.entries;
                                                this.remote_view_dirty = true;
                                                this.push_log(
                                                    LogLevel::Success,
                                                    format!(
                                                        "DELETE ({deleted} remote item{})",
                                                        if deleted == 1 { "" } else { "s" }
                                                    ),
                                                );
                                            }
                                            Err(err) => {
                                                this.remote_error = Some(err.clone());
                                                this.push_log(
                                                    LogLevel::Error,
                                                    format!("DELETE failed: {err}"),
                                                );
                                            }
                                        }
                                        cx.notify();
                                    });
                                }
                            });
                        });
                        self._remote_task = Some(task);
                    }
                }
            }
        }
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

    fn on_key_down(&mut self, event: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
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
            if let Some(ModalDialog::Chmod { mode, input, .. }) = &mut self.dialog {
                let raw = input.text().trim().to_string();
                if let Ok(parsed) =
                    u32::from_str_radix(raw.trim_start_matches('0').max("0"), 8)
                    && parsed <= 0o7777
                {
                    *mode = parsed;
                }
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
            && self.copy_log_selection(cx)
        {
            cx.stop_propagation();
            return;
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
                    self.move_selection(key == "down", cx);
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
                let names: Vec<&str> = items.iter().map(|e| e.name.as_str()).collect();
                let cur_idx = self
                    .remote_anchor
                    .as_ref()
                    .and_then(|a| items.iter().position(|e| &e.name == a));
                if let Some(idx) = find_type_ahead_match(&names, &self.type_ahead_buf, cur_idx) {
                    let name = items[idx].name.clone();
                    self.remote_selected.clear();
                    self.remote_selected.insert(name.clone());
                    self.remote_anchor = Some(name);
                    self.remote_scroll
                        .scroll_to_item(idx, gpui::ScrollStrategy::Nearest);
                    cx.notify();
                }
            }
            PaneSide::Local => {
                let items = Arc::clone(&self.cached_local_view);
                let names: Vec<&str> = items.iter().map(|e| e.name.as_str()).collect();
                let cur_idx = self
                    .local_anchor
                    .as_ref()
                    .and_then(|a| items.iter().position(|e| &e.name == a));
                if let Some(idx) = find_type_ahead_match(&names, &self.type_ahead_buf, cur_idx) {
                    let name = items[idx].name.clone();
                    self.local_selected.clear();
                    self.local_selected.insert(name.clone());
                    self.local_anchor = Some(name);
                    self.local_scroll
                        .scroll_to_item(idx, gpui::ScrollStrategy::Nearest);
                    cx.notify();
                }
            }
        }
    }

    fn move_selection(&mut self, down: bool, cx: &mut Context<Self>) {
        match self.focused_pane {
            PaneSide::Remote => {
                let items = self.filtered_remote_entries();
                if items.is_empty() {
                    return;
                }
                let cur_idx = self
                    .remote_anchor
                    .as_ref()
                    .and_then(|a| items.iter().position(|e| &e.name == a));
                let next_idx = match cur_idx {
                    None => 0,
                    Some(i) if down => (i + 1).min(items.len() - 1),
                    Some(i) => i.saturating_sub(1),
                };
                let name = items[next_idx].name.clone();
                self.remote_selected.clear();
                self.remote_selected.insert(name.clone());
                self.remote_anchor = Some(name);
                self.remote_scroll
                    .scroll_to_item(next_idx, gpui::ScrollStrategy::Nearest);
            }
            PaneSide::Local => {
                let items = self.filtered_local_entries();
                if items.is_empty() {
                    return;
                }
                let cur_idx = self
                    .local_anchor
                    .as_ref()
                    .and_then(|a| items.iter().position(|e| &e.name == a));
                let next_idx = match cur_idx {
                    None => 0,
                    Some(i) if down => (i + 1).min(items.len() - 1),
                    Some(i) => i.saturating_sub(1),
                };
                let name = items[next_idx].name.clone();
                self.local_selected.clear();
                self.local_selected.insert(name.clone());
                self.local_anchor = Some(name);
                self.local_scroll
                    .scroll_to_item(next_idx, gpui::ScrollStrategy::Nearest);
            }
        }
        cx.notify();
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

    fn render_pane(
        &self,
        side: PaneSide,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = self.theme.clone();
        let is_focused = self.focused_pane == side;
        let is_remote = side == PaneSide::Remote;
        let weak_for_path = cx.entity().downgrade();

        let (sort_col, sort_asc, path_editing, sel_count) = if is_remote {
            (
                self.remote_sort_col,
                self.remote_sort_asc,
                self.remote_path_editing,
                self.remote_selected.len(),
            )
        } else {
            (
                self.local_sort_col,
                self.local_sort_asc,
                self.local_path_editing,
                self.local_selected.len(),
            )
        };

        let side_id = if is_remote { "remote" } else { "local" };

        let sort_header =
            |id_suffix: &'static str, label: &'static str, col: SortColumn, right_align: bool| {
                let active = sort_col == col;
                let arrow = if active {
                    if sort_asc { " ▴" } else { " ▾" }
                } else {
                    ""
                };
                let mut el = div()
                    .id(SharedString::from(format!("sftp-sort-{side_id}-{id_suffix}")))
                    .size_full()
                    .flex()
                    .items_center()
                    .rounded(px(3.0))
                    .cursor_pointer()
                    .text_size(px(11.0))
                    .text_color(if active {
                        theme.text_primary
                    } else {
                        theme.text_muted
                    })
                    .hover(|h| {
                        h.bg(theme.tab_hover_bg.opacity(0.65))
                            .text_color(theme.text_primary)
                    })
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            let default_asc = matches!(col, SortColumn::Name | SortColumn::Kind);
                            if is_remote {
                                if this.remote_sort_col == col {
                                    this.remote_sort_asc = !this.remote_sort_asc;
                                } else {
                                    this.remote_sort_col = col;
                                    this.remote_sort_asc = default_asc;
                                }
                                this.remote_view_dirty = true;
                            } else {
                                if this.local_sort_col == col {
                                    this.local_sort_asc = !this.local_sort_asc;
                                } else {
                                    this.local_sort_col = col;
                                    this.local_sort_asc = default_asc;
                                }
                                this.local_view_dirty = true;
                            }
                            cx.notify();
                            cx.stop_propagation();
                        }),
                    );
                el = if right_align {
                    el.justify_end()
                } else {
                    el.justify_start()
                };
                el.child(format!("{label}{arrow}"))
            };

        let icon_btn = |id_suffix: &'static str, label: &'static str| {
            div()
                .id(SharedString::from(format!("sftp-{side_id}-{id_suffix}")))
                .px(px(6.0))
                .h(px(24.0))
                .rounded(px(5.0))
                .flex()
                .items_center()
                .text_size(px(11.0))
                .text_color(theme.text_secondary)
                .cursor_pointer()
                .hover(|h| {
                    h.bg(theme.button_hover_bg)
                        .text_color(theme.text_primary)
                })
                .child(label)
        };

        let path_widget: AnyElement = if path_editing {
            let field = if is_remote {
                &self.remote_path_buf
            } else {
                &self.local_path_buf
            };
            let active = if is_remote {
                self.active_field == ActiveTextField::RemotePath
            } else {
                self.active_field == ActiveTextField::LocalPath
            };
            render_text_field(
                if is_remote {
                    "sftp-remote-path-input"
                } else {
                    "sftp-local-path-input"
                },
                field,
                if is_remote {
                    "/path/on/server"
                } else {
                    "~/folder"
                },
                active,
                TextFieldStyle {
                    font_family: self.mono_font_family.clone(),
                    font_size: px(11.5),
                    height: px(24.0),
                    padding_x: px(7.0),
                    radius: px(5.0),
                    bg: theme.modal_input_bg(),
                    border: theme.modal_border(),
                    focused_border: theme.accent,
                    text_color: theme.text_primary,
                    placeholder_color: theme.text_muted,
                    caret_color: theme.accent,
                    selection_bg: theme.accent.opacity(0.32),
                    masked: false,
                },
                move |window, cx| {
                    if let Some(entity) = weak_for_path.upgrade() {
                        entity.update(cx, |this, cx| {
                            this.focused_pane = side;
                            this.active_field = if is_remote {
                                ActiveTextField::RemotePath
                            } else {
                                ActiveTextField::LocalPath
                            };
                            this.focus_handle.focus(window, cx);
                            cx.notify();
                        });
                    }
                },
            )
            .into_any_element()
        } else {
            // Clickable breadcrumb bar (e.g. `forge › ifg-general-worker › storage ⌄`) with
            // single-click jump to any parent/home folder and dropdown for full hierarchy.
            let local_home = dirs::home_dir();
            enum CrumbTarget {
                Remote(String),
                Local(PathBuf),
            }
            let crumbs: Vec<(String, CrumbTarget)> = if is_remote {
                let (vis, _) =
                    build_remote_breadcrumbs(&self.remote_path, self.remote_home.as_deref());
                vis.into_iter()
                    .map(|(label, target)| (sanitize_terminal_text(&label), CrumbTarget::Remote(target)))
                    .collect()
            } else {
                let (vis, _) = build_local_breadcrumbs(&self.local_path, local_home.as_deref());
                vis.into_iter()
                    .map(|(label, target)| (sanitize_terminal_text(&label), CrumbTarget::Local(target)))
                    .collect()
            };

            let total_crumbs = crumbs.len();
            // Keep deep paths compact: show root/home + `…` + last 3 segments.
            let (display_indices, has_ellipsis): (Vec<usize>, bool) = if total_crumbs > 4 {
                (
                    vec![0, total_crumbs - 3, total_crumbs - 2, total_crumbs - 1],
                    true,
                )
            } else {
                ((0..total_crumbs).collect(), false)
            };

            let mut bar = div()
                .id(SharedString::from(format!("sftp-{side_id}-path-bar")))
                .flex_1()
                .min_w_0()
                .h(px(24.0))
                .px(px(3.0))
                .flex()
                .items_center()
                .gap(px(1.0))
                .overflow_hidden();

            for (pos_idx, &crumb_idx) in display_indices.iter().enumerate() {
                if pos_idx > 0 {
                    bar = bar.child(
                        div()
                            .flex_none()
                            .px(px(2.0))
                            .text_size(px(12.0))
                            .text_color(theme.text_muted.opacity(0.75))
                            .child("›"),
                    );
                }
                if has_ellipsis && pos_idx == 1 {
                    bar = bar
                        .child(
                            div()
                                .id(SharedString::from(format!("sftp-{side_id}-crumb-ellipsis")))
                                .flex_none()
                                .px(px(4.0))
                                .h(px(20.0))
                                .rounded(px(4.0))
                                .flex()
                                .items_center()
                                .text_size(px(11.5))
                                .text_color(theme.text_muted)
                                .cursor_pointer()
                                .hover(|h| {
                                    h.bg(theme.tab_hover_bg).text_color(theme.text_primary)
                                })
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, ev: &gpui::MouseDownEvent, window, cx| {
                                        this.focused_pane = side;
                                        this.context_menu = None;
                                        this.focus_handle.focus(window, cx);
                                        this.open_path_menu(side, ev.position, window, cx);
                                        cx.stop_propagation();
                                    }),
                                )
                                .child("…"),
                        )
                        .child(
                            div()
                                .flex_none()
                                .px(px(2.0))
                                .text_size(px(12.0))
                                .text_color(theme.text_muted.opacity(0.75))
                                .child("›"),
                        );
                }

                let is_last = crumb_idx + 1 == total_crumbs;
                let (label, target) = &crumbs[crumb_idx];
                let label_text = label.clone();

                if is_last {
                    bar = bar.child(
                        div()
                            .id(SharedString::from(format!(
                                "sftp-{side_id}-crumb-active"
                            )))
                            .min_w_0()
                            .px(px(5.0))
                            .h(px(21.0))
                            .rounded(px(4.0))
                            .flex()
                            .items_center()
                            .gap(px(3.0))
                            .cursor_pointer()
                            .hover(|h| h.bg(theme.tab_hover_bg))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, ev: &gpui::MouseDownEvent, window, cx| {
                                    this.focused_pane = side;
                                    this.context_menu = None;
                                    this.focus_handle.focus(window, cx);
                                    this.open_path_menu(side, ev.position, window, cx);
                                    cx.stop_propagation();
                                }),
                            )
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme.accent)
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .child(label_text),
                            )
                            .child(
                                div()
                                    .flex_none()
                                    .text_size(px(10.5))
                                    .text_color(theme.accent)
                                    .child("⌄"),
                            ),
                    );
                } else {
                    let remote_target = match target {
                        CrumbTarget::Remote(p) => Some(p.clone()),
                        CrumbTarget::Local(_) => None,
                    };
                    let local_target = match target {
                        CrumbTarget::Local(p) => Some(p.clone()),
                        CrumbTarget::Remote(_) => None,
                    };
                    bar = bar.child(
                        div()
                            .id(SharedString::from(format!(
                                "sftp-{side_id}-crumb-{crumb_idx}"
                            )))
                            .flex_none()
                            .max_w(px(140.0))
                            .px(px(5.0))
                            .h(px(21.0))
                            .rounded(px(4.0))
                            .flex()
                            .items_center()
                            .text_size(px(12.0))
                            .text_color(theme.text_secondary)
                            .cursor_pointer()
                            .hover(|h| h.bg(theme.tab_hover_bg).text_color(theme.text_primary))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, window, cx| {
                                    this.focused_pane = side;
                                    this.context_menu = None;
                                    this.path_menu = None;
                                    this.active_field = ActiveTextField::None;
                                    if let Some(p) = &remote_target {
                                        this.navigate_remote(p.clone(), cx);
                                    } else if let Some(p) = &local_target {
                                        this.navigate_local(p.clone(), cx);
                                    }
                                    this.focus_handle.focus(window, cx);
                                    cx.stop_propagation();
                                }),
                            )
                            .child(
                                div()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .child(label_text),
                            ),
                    );
                }
            }

            // Clicking the empty space to the right of the breadcrumbs switches to free-text edit.
            bar.child(
                div()
                    .id(SharedString::from(format!("sftp-{side_id}-path-edit-area")))
                    .flex_1()
                    .min_w(px(14.0))
                    .h_full()
                    .cursor_text()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, window, cx| {
                            this.focused_pane = side;
                            this.path_menu = None;
                            if is_remote {
                                this.remote_path_buf.set_text(this.remote_path.clone());
                                this.remote_path_buf.select_all();
                                this.remote_path_editing = true;
                                this.active_field = ActiveTextField::RemotePath;
                            } else {
                                this.local_path_buf
                                    .set_text(this.local_path.display().to_string());
                                this.local_path_buf.select_all();
                                this.local_path_editing = true;
                                this.active_field = ActiveTextField::LocalPath;
                            }
                            this.focus_handle.focus(window, cx);
                            cx.notify();
                            cx.stop_propagation();
                        }),
                    ),
            )
            .into_any_element()
        };

        let list_body: AnyElement = if is_remote {
            if self.remote_loading && self.remote_entries.is_empty() {
                div()
                    .flex_1()
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_size(px(12.0))
                    .text_color(theme.text_muted)
                    .child("Connecting & listing remote directory…")
                    .into_any_element()
            } else if let Some(err) = self.remote_error.clone() {
                div()
                    .flex_1()
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap(px(10.0))
                    .px(px(20.0))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(rgb(0xe06c75))
                            .child(err),
                    )
                    .child(
                        div()
                            .id("sftp-remote-retry")
                            .px(px(12.0))
                            .h(px(28.0))
                            .rounded(px(6.0))
                            .bg(theme.accent)
                            .flex()
                            .items_center()
                            .text_size(px(11.5))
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
                    .into_any_element()
            } else {
                let items_rc = Arc::clone(&self.cached_remote_view);
                let count = items_rc.len();
                if count == 0 {
                    div()
                        .flex_1()
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_size(px(12.0))
                        .text_color(theme.text_muted)
                        .child(if self.filter_buf.is_empty() {
                            "Empty directory"
                        } else {
                            "No matching files"
                        })
                        .into_any_element()
                } else {
                    let row_theme = theme.clone();
                    let mono_font = self.mono_font_family.clone();
                    let list_items = Arc::clone(&items_rc);
                    let mut list = uniform_list(
                        "sftp-remote-list",
                        count,
                        cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
                            let pane_focused = this.focused_pane == PaneSide::Remote;
                            let is_dark = row_theme.is_ui_dark();
                            let file_fg: Hsla = if is_dark {
                                row_theme.text_primary
                            } else {
                                rgb(0x111827).into()
                            };
                            let meta_fg: Hsla = if is_dark {
                                rgb(0x7c8597).into()
                            } else {
                                rgb(0x8a919e).into()
                            };
                            let unfocused_sel_bg: Hsla = if is_dark {
                                rgba(0xffffff1a).into()
                            } else {
                                rgb(0xe5e7eb).into()
                            };
                            range
                                .map(|idx| {
                                    let entry = &list_items[idx];
                                    let selected = this.remote_selected.contains(&entry.name);
                                    let active_sel = selected && pane_focused;
                                    let entry_name = entry.name.clone();
                                    let entry_is_dir = entry.is_dir;
                                    let entry_clone = entry.clone();
                                    let list_for_shift = Arc::clone(&list_items);
                                    let name_color = if active_sel {
                                        row_theme.accent_fg
                                    } else {
                                        file_fg
                                    };
                                    let col_meta_color = if active_sel {
                                        row_theme.accent_fg.opacity(0.86)
                                    } else {
                                        meta_fg
                                    };
                                    let name_for_ctx = entry.name.clone();
                                    div()
                                        .id(("sftp-r-row", idx))
                                        .h(px(22.0))
                                        .w_full()
                                        .px(px(5.0))
                                        .flex()
                                        .items_center()
                                        .cursor_default()
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(
                                                move |this, ev: &gpui::MouseDownEvent, window, cx| {
                                                    this.focus_handle.focus(window, cx);
                                                    this.focused_pane = PaneSide::Remote;
                                                    this.log_focused = false;
                                                    this.active_field = ActiveTextField::None;
                                                    this.context_menu = None;
                                                    let multi = ev.modifiers.platform
                                                        || ev.modifiers.control;
                                                    if ev.click_count >= 2 {
                                                        if entry_is_dir {
                                                            let next = join_remote_path(
                                                                &this.remote_path,
                                                                &entry_name,
                                                            );
                                                            this.navigate_remote(next, cx);
                                                        } else {
                                                            this.enqueue_remote_entries_for_download(
                                                                vec![entry_clone.clone()],
                                                                cx,
                                                            );
                                                        }
                                                    } else if ev.modifiers.shift
                                                        && let Some(anchor) = &this.remote_anchor
                                                        && let Some(a_idx) = list_for_shift
                                                            .iter()
                                                            .position(|e| &e.name == anchor)
                                                    {
                                                        let (lo, hi) = if a_idx <= idx {
                                                            (a_idx, idx)
                                                        } else {
                                                            (idx, a_idx)
                                                        };
                                                        this.remote_selected.clear();
                                                        for e in &list_for_shift[lo..=hi] {
                                                            this.remote_selected
                                                                .insert(e.name.clone());
                                                        }
                                                    } else if multi {
                                                        if !this
                                                            .remote_selected
                                                            .remove(&entry_name)
                                                        {
                                                            this.remote_selected
                                                                .insert(entry_name.clone());
                                                        }
                                                        this.remote_anchor =
                                                            Some(entry_name.clone());
                                                    } else {
                                                        this.remote_selected.clear();
                                                        this.remote_selected
                                                            .insert(entry_name.clone());
                                                        this.remote_anchor =
                                                            Some(entry_name.clone());
                                                    }
                                                    cx.notify();
                                                    cx.stop_propagation();
                                                },
                                            ),
                                        )
                                        .on_mouse_down(
                                            MouseButton::Right,
                                            cx.listener(
                                                move |this, ev: &gpui::MouseDownEvent, window, cx| {
                                                    this.focus_handle.focus(window, cx);
                                                    this.focused_pane = PaneSide::Remote;
                                                    this.log_focused = false;
                                                    this.active_field = ActiveTextField::None;
                                                    if !this.remote_selected.contains(&name_for_ctx)
                                                    {
                                                        this.remote_selected.clear();
                                                        this.remote_selected
                                                            .insert(name_for_ctx.clone());
                                                        this.remote_anchor =
                                                            Some(name_for_ctx.clone());
                                                    }
                                                    this.open_context_menu(
                                                        PaneSide::Remote,
                                                        Some(name_for_ctx.clone()),
                                                        entry_is_dir,
                                                        ev.position,
                                                        window,
                                                        cx,
                                                    );
                                                    cx.stop_propagation();
                                                },
                                            ),
                                        )
                                        .child(
                                            div()
                                                .w_full()
                                                .h(px(21.0))
                                                .px(px(6.0))
                                                .rounded(px(5.0))
                                                .flex()
                                                .items_center()
                                                .gap(px(8.0))
                                                .bg(if active_sel {
                                                    row_theme.accent
                                                } else if selected {
                                                    unfocused_sel_bg
                                                } else {
                                                    Hsla::from(rgba(0x00000000))
                                                })
                                                .hover(|h| {
                                                    if active_sel {
                                                        h.bg(row_theme.accent)
                                                    } else if selected {
                                                        h.bg(unfocused_sel_bg)
                                                    } else {
                                                        h.bg(row_theme.tab_hover_bg.opacity(0.65))
                                                    }
                                                })
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .min_w_0()
                                                        .flex()
                                                        .items_center()
                                                        .gap(px(6.0))
                                                        .overflow_hidden()
                                                        .child(render_entry_icon(
                                                            &entry.name,
                                                            entry.is_dir,
                                                            entry.is_symlink,
                                                            is_dark,
                                                            active_sel,
                                                        ))
                                                        .child(
                                                            div()
                                                                .text_size(px(12.5))
                                                                .text_color(name_color)
                                                                .overflow_hidden()
                                                                .whitespace_nowrap()
                                                                .text_ellipsis()
                                                                .child(entry.display_name()),
                                                        ),
                                                )
                                                .when(this.prefs.show_size, |row| {
                                                    row.child(
                                                        div()
                                                            .w(px(74.0))
                                                            .flex()
                                                            .justify_end()
                                                            .text_size(px(11.5))
                                                            .text_color(col_meta_color)
                                                            .whitespace_nowrap()
                                                            .child(entry.formatted_size()),
                                                    )
                                                })
                                                .when(this.prefs.show_date, |row| {
                                                    let date_w = if this.prefs.date_format == "iso"
                                                    {
                                                        px(118.0)
                                                    } else {
                                                        px(144.0)
                                                    };
                                                    row.child(
                                                        div()
                                                            .w(date_w)
                                                            .pl(px(8.0))
                                                            .flex()
                                                            .justify_start()
                                                            .text_size(px(11.5))
                                                            .text_color(col_meta_color)
                                                            .whitespace_nowrap()
                                                            .child(format_sftp_mtime(
                                                                entry.mtime,
                                                                &this.prefs.date_format,
                                                            )),
                                                    )
                                                })
                                                .when(this.prefs.show_kind, |row| {
                                                    row.child(
                                                        div()
                                                            .w(px(106.0))
                                                            .flex()
                                                            .justify_start()
                                                            .text_size(px(11.5))
                                                            .text_color(col_meta_color)
                                                            .overflow_hidden()
                                                            .whitespace_nowrap()
                                                            .text_ellipsis()
                                                            .child(entry_kind_label(
                                                                &entry.name,
                                                                entry.is_dir,
                                                                entry.is_symlink,
                                                            )),
                                                    )
                                                })
                                                .when(this.prefs.show_permissions, |row| {
                                                    row.child(
                                                        div()
                                                            .w(px(72.0))
                                                            .flex()
                                                            .justify_start()
                                                            .font_family(mono_font.clone())
                                                            .text_size(px(10.5))
                                                            .text_color(col_meta_color)
                                                            .whitespace_nowrap()
                                                            .child(entry.formatted_permissions()),
                                                    )
                                                }),
                                        )
                                        .into_any_element()
                                })
                                .collect::<Vec<_>>()
                        }),
                    )
                    .track_scroll(&self.remote_scroll)
                    .size_full();
                    list.interactivity().base_style.restrict_scroll_to_axis = Some(true);
                    list.into_any_element()
                }
            }
        } else if let Some(err) = self.local_error.clone() {
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .px(px(20.0))
                .text_size(px(12.0))
                .text_color(rgb(0xe06c75))
                .child(err)
                .into_any_element()
        } else {
            let items_rc = Arc::clone(&self.cached_local_view);
            let count = items_rc.len();
            if count == 0 {
                div()
                    .flex_1()
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_size(px(12.0))
                    .text_color(theme.text_muted)
                    .child(if self.filter_buf.is_empty() {
                        "Empty folder"
                    } else {
                        "No matching files"
                    })
                    .into_any_element()
            } else {
                let row_theme = theme.clone();
                let mono_font = self.mono_font_family.clone();
                let list_items = Arc::clone(&items_rc);
                let mut list = uniform_list(
                    "sftp-local-list",
                    count,
                    cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
                        let pane_focused = this.focused_pane == PaneSide::Local;
                        let is_dark = row_theme.is_ui_dark();
                        let file_fg: Hsla = if is_dark {
                            row_theme.text_primary
                        } else {
                            rgb(0x111827).into()
                        };
                        let meta_fg: Hsla = if is_dark {
                            rgb(0x7c8597).into()
                        } else {
                            rgb(0x8a919e).into()
                        };
                        let unfocused_sel_bg: Hsla = if is_dark {
                            rgba(0xffffff1a).into()
                        } else {
                            rgb(0xe5e7eb).into()
                        };
                        range
                            .map(|idx| {
                                let entry = &list_items[idx];
                                let selected = this.local_selected.contains(&entry.name);
                                let active_sel = selected && pane_focused;
                                let entry_name = entry.name.clone();
                                let entry_is_dir = entry.is_dir;
                                let entry_path = entry.path.clone();
                                let list_for_shift = Arc::clone(&list_items);
                                let name_color = if active_sel {
                                    row_theme.accent_fg
                                } else {
                                    file_fg
                                };
                                let col_meta_color = if active_sel {
                                    row_theme.accent_fg.opacity(0.86)
                                } else {
                                    meta_fg
                                };
                                let name_for_ctx = entry.name.clone();
                                div()
                                    .id(("sftp-l-row", idx))
                                    .h(px(22.0))
                                    .w_full()
                                    .px(px(5.0))
                                    .flex()
                                    .items_center()
                                    .cursor_default()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(
                                            move |this, ev: &gpui::MouseDownEvent, window, cx| {
                                                this.focus_handle.focus(window, cx);
                                                this.focused_pane = PaneSide::Local;
                                                this.log_focused = false;
                                                this.active_field = ActiveTextField::None;
                                                this.context_menu = None;
                                                let multi = ev.modifiers.platform
                                                    || ev.modifiers.control;
                                                if ev.click_count >= 2 {
                                                    if entry_is_dir {
                                                        this.navigate_local(
                                                            entry_path.clone(),
                                                            cx,
                                                        );
                                                    } else {
                                                        this.enqueue_local_paths_for_upload(
                                                            vec![entry_path.clone()],
                                                            cx,
                                                        );
                                                    }
                                                } else if ev.modifiers.shift
                                                    && let Some(anchor) = &this.local_anchor
                                                    && let Some(a_idx) = list_for_shift
                                                        .iter()
                                                        .position(|e| &e.name == anchor)
                                                {
                                                    let (lo, hi) = if a_idx <= idx {
                                                        (a_idx, idx)
                                                    } else {
                                                        (idx, a_idx)
                                                    };
                                                    this.local_selected.clear();
                                                    for e in &list_for_shift[lo..=hi] {
                                                        this.local_selected.insert(e.name.clone());
                                                    }
                                                } else if multi {
                                                    if !this.local_selected.remove(&entry_name) {
                                                        this.local_selected
                                                            .insert(entry_name.clone());
                                                    }
                                                    this.local_anchor = Some(entry_name.clone());
                                                } else {
                                                    this.local_selected.clear();
                                                    this.local_selected.insert(entry_name.clone());
                                                    this.local_anchor = Some(entry_name.clone());
                                                }
                                                cx.notify();
                                                cx.stop_propagation();
                                            },
                                        ),
                                    )
                                    .on_mouse_down(
                                        MouseButton::Right,
                                        cx.listener(
                                            move |this, ev: &gpui::MouseDownEvent, window, cx| {
                                                this.focus_handle.focus(window, cx);
                                                this.focused_pane = PaneSide::Local;
                                                this.log_focused = false;
                                                this.active_field = ActiveTextField::None;
                                                if !this.local_selected.contains(&name_for_ctx) {
                                                    this.local_selected.clear();
                                                    this.local_selected
                                                        .insert(name_for_ctx.clone());
                                                    this.local_anchor = Some(name_for_ctx.clone());
                                                }
                                                this.open_context_menu(
                                                    PaneSide::Local,
                                                    Some(name_for_ctx.clone()),
                                                    entry_is_dir,
                                                    ev.position,
                                                    window,
                                                    cx,
                                                );
                                                cx.stop_propagation();
                                            },
                                        ),
                                    )
                                    .child(
                                        div()
                                            .w_full()
                                            .h(px(21.0))
                                            .px(px(6.0))
                                            .rounded(px(5.0))
                                            .flex()
                                            .items_center()
                                            .gap(px(8.0))
                                            .bg(if active_sel {
                                                row_theme.accent
                                            } else if selected {
                                                unfocused_sel_bg
                                            } else {
                                                Hsla::from(rgba(0x00000000))
                                            })
                                            .hover(|h| {
                                                if active_sel {
                                                    h.bg(row_theme.accent)
                                                } else if selected {
                                                    h.bg(unfocused_sel_bg)
                                                } else {
                                                    h.bg(row_theme.tab_hover_bg.opacity(0.65))
                                                }
                                            })
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .flex()
                                                    .items_center()
                                                    .gap(px(6.0))
                                                    .overflow_hidden()
                                                    .child(render_entry_icon(
                                                        &entry.name,
                                                        entry.is_dir,
                                                        entry.is_symlink,
                                                        is_dark,
                                                        active_sel,
                                                    ))
                                                    .child(
                                                        div()
                                                            .text_size(px(12.5))
                                                            .text_color(name_color)
                                                            .overflow_hidden()
                                                            .whitespace_nowrap()
                                                            .text_ellipsis()
                                                            .child(entry.display_name()),
                                                    ),
                                            )
                                            .when(this.prefs.show_size, |row| {
                                                row.child(
                                                    div()
                                                        .w(px(74.0))
                                                        .flex()
                                                        .justify_end()
                                                        .text_size(px(11.5))
                                                        .text_color(col_meta_color)
                                                        .whitespace_nowrap()
                                                        .child(entry.formatted_size()),
                                                )
                                            })
                                            .when(this.prefs.show_date, |row| {
                                                let date_w = if this.prefs.date_format == "iso" {
                                                    px(118.0)
                                                } else {
                                                    px(144.0)
                                                };
                                                row.child(
                                                    div()
                                                        .w(date_w)
                                                        .pl(px(8.0))
                                                        .flex()
                                                        .justify_start()
                                                        .text_size(px(11.5))
                                                        .text_color(col_meta_color)
                                                        .whitespace_nowrap()
                                                        .child(format_sftp_mtime(
                                                            entry.mtime,
                                                            &this.prefs.date_format,
                                                        )),
                                                )
                                            })
                                            .when(this.prefs.show_kind, |row| {
                                                row.child(
                                                    div()
                                                        .w(px(106.0))
                                                        .flex()
                                                        .justify_start()
                                                        .text_size(px(11.5))
                                                        .text_color(col_meta_color)
                                                        .overflow_hidden()
                                                        .whitespace_nowrap()
                                                        .text_ellipsis()
                                                        .child(entry_kind_label(
                                                            &entry.name,
                                                            entry.is_dir,
                                                            entry.is_symlink,
                                                        )),
                                                )
                                            })
                                            .when(this.prefs.show_permissions, |row| {
                                                row.child(
                                                    div()
                                                        .w(px(72.0))
                                                        .flex()
                                                        .justify_start()
                                                        .font_family(mono_font.clone())
                                                        .text_size(px(10.5))
                                                        .text_color(col_meta_color)
                                                        .whitespace_nowrap()
                                                        .child(entry.formatted_permissions()),
                                                )
                                            }),
                                    )
                                    .into_any_element()
                            })
                            .collect::<Vec<_>>()
                    }),
                )
                .track_scroll(&self.local_scroll)
                .size_full();
                list.interactivity().base_style.restrict_scroll_to_axis = Some(true);
                list.into_any_element()
            }
        };

        let mut pane = div()
            .id(SharedString::from(format!("sftp-pane-{side_id}")))
            .flex_1()
            .min_w_0()
            .h_full()
            .flex()
            .flex_col()
            .bg(theme.modal_bg())
            .border_1()
            .border_color(if is_focused {
                theme.accent.opacity(0.65)
            } else {
                theme.modal_border()
            })
            .rounded(px(8.0))
            .overflow_hidden()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, window, cx| {
                    this.focus_handle.focus(window, cx);
                    this.focused_pane = side;
                    this.log_focused = false;
                    this.active_field = ActiveTextField::None;
                    this.context_menu = None;
                    cx.notify();
                }),
            )
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(move |this, ev: &gpui::MouseDownEvent, window, cx| {
                    this.focus_handle.focus(window, cx);
                    this.focused_pane = side;
                    this.log_focused = false;
                    this.active_field = ActiveTextField::None;
                    this.open_context_menu(side, None, false, ev.position, window, cx);
                    cx.stop_propagation();
                }),
            );

        // Allow dropping files/folders from Finder/Explorer onto the Remote pane to upload them.
        if is_remote {
            pane = pane.on_drop(cx.listener(|this, dropped: &ExternalPaths, _, cx| {
                let paths = dropped.paths().to_vec();
                this.enqueue_local_paths_for_upload(paths, cx);
            }));
        }

        pane.child(
            // Pane header bar: badge + path + action buttons
            div()
                .flex_none()
                .h(px(36.0))
                .px(px(10.0))
                .bg(theme.chrome_bg)
                .border_b_1()
                .border_color(theme.chrome_border)
                .flex()
                .items_center()
                .gap(px(6.0))
                .child(
                    div()
                        .px(px(6.0))
                        .py(px(2.0))
                        .rounded(px(4.0))
                        .bg(if is_remote {
                            theme.accent.opacity(0.16)
                        } else {
                            theme.tab_hover_bg
                        })
                        .text_size(px(10.0))
                        .text_color(if is_remote {
                            theme.accent
                        } else {
                            theme.text_secondary
                        })
                        .child(if is_remote { "REMOTE" } else { "LOCAL" }),
                )
                .child(path_widget)
                .when(sel_count > 0, |bar| {
                    bar.child(
                        div()
                            .id(SharedString::from(format!("sftp-{side_id}-transfer-btn")))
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
                                cx.listener(move |this, _, _, cx| {
                                    if is_remote {
                                        let chosen: Vec<SftpEntry> = this
                                            .filtered_remote_entries()
                                            .into_iter()
                                            .filter(|e| this.remote_selected.contains(&e.name))
                                            .collect();
                                        this.enqueue_remote_entries_for_download(chosen, cx);
                                    } else {
                                        let chosen: Vec<PathBuf> = this
                                            .filtered_local_entries()
                                            .into_iter()
                                            .filter(|e| this.local_selected.contains(&e.name))
                                            .map(|e| e.path)
                                            .collect();
                                        this.enqueue_local_paths_for_upload(chosen, cx);
                                    }
                                    cx.stop_propagation();
                                }),
                            )
                            .child(if is_remote {
                                format!("↓ Download ({sel_count})")
                            } else {
                                format!("↑ Upload ({sel_count})")
                            }),
                    )
                })
                .child(icon_btn("up", "↑").on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        if is_remote {
                            let parent = parent_remote_path(&this.remote_path);
                            if parent != this.remote_path {
                                this.navigate_remote(parent, cx);
                            }
                        } else if let Some(parent) = this.local_path.parent() {
                            this.navigate_local(parent.to_path_buf(), cx);
                        }
                        cx.stop_propagation();
                    }),
                ))
                .child(icon_btn("home", "~").on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        if is_remote {
                            let home = this
                                .remote_home
                                .clone()
                                .unwrap_or_else(|| ".".to_string());
                            this.navigate_remote(home, cx);
                        } else if let Some(home) = dirs::home_dir() {
                            this.navigate_local(home, cx);
                        }
                        cx.stop_propagation();
                    }),
                ))
                .child(icon_btn("mkdir", "+ Folder").on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, window, cx| {
                        this.focused_pane = side;
                        this.dialog = Some(ModalDialog::NewFolder {
                            side,
                            input: TextFieldState::new(),
                        });
                        this.dialog_error = None;
                        this.active_field = ActiveTextField::DialogInput;
                        this.focus_handle.focus(window, cx);
                        cx.notify();
                        cx.stop_propagation();
                    }),
                ))
                .child(icon_btn("refresh", "↻").on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        if is_remote {
                            let p = this.remote_path.clone();
                            this.navigate_remote(p, cx);
                        } else {
                            this.refresh_local();
                            cx.notify();
                        }
                        cx.stop_propagation();
                    }),
                ))
                .child(icon_btn("cols", "⊞").on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, ev: &gpui::MouseDownEvent, window, cx| {
                        this.focused_pane = side;
                        this.log_focused = false;
                        this.focus_handle.focus(window, cx);
                        this.open_column_menu(ev.position, window, cx);
                        cx.stop_propagation();
                    }),
                )),
        )
        .child({
            let show_size = self.prefs.show_size;
            let show_date = self.prefs.show_date;
            let show_kind = self.prefs.show_kind;
            let show_perms = self.prefs.show_permissions;
            let date_w = if self.prefs.date_format == "iso" {
                px(118.0)
            } else {
                px(144.0)
            };
            // Sortable column header row (right-click anywhere on the header or click the grid icon to customize columns)
            div()
                .id(SharedString::from(format!("sftp-{side_id}-col-header")))
                .flex_none()
                .h(px(24.0))
                .px(px(11.0))
                .bg(theme.modal_sidebar_bg())
                .border_b_1()
                .border_color(theme.chrome_border)
                .flex()
                .items_center()
                .gap(px(8.0))
                .on_mouse_down(
                    MouseButton::Right,
                    cx.listener(move |this, ev: &gpui::MouseDownEvent, window, cx| {
                        this.focused_pane = side;
                        this.log_focused = false;
                        this.focus_handle.focus(window, cx);
                        this.open_column_menu(ev.position, window, cx);
                        cx.stop_propagation();
                    }),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .h_full()
                        .child(sort_header("name", "Name", SortColumn::Name, false).pl(px(22.0))),
                )
                .when(show_size, |row| {
                    row.child(
                        div()
                            .w(px(74.0))
                            .h_full()
                            .child(sort_header("size", "Size", SortColumn::Size, true)),
                    )
                })
                .when(show_date, |row| {
                    row.child(
                        div()
                            .w(date_w)
                            .h_full()
                            .child(
                                sort_header("date", "Date", SortColumn::Modified, false)
                                    .pl(px(8.0)),
                            ),
                    )
                })
                .when(show_kind, |row| {
                    row.child(
                        div()
                            .w(px(106.0))
                            .h_full()
                            .child(sort_header("kind", "Kind", SortColumn::Kind, false)),
                    )
                })
                .when(show_perms, |row| {
                    row.child(
                        div()
                            .w(px(72.0))
                            .flex()
                            .justify_start()
                            .text_size(px(11.0))
                            .text_color(theme.text_muted)
                            .child("Permissions"),
                    )
                })
        })
        .child(div().flex_1().min_h_0().w_full().child(list_body))
        .into_any_element()
    }

    fn render_dock(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme.clone();
        let active_count = self.queue_counts.active();
        let failed_count = self.queue_counts.failed;
        let done_count = self.queue_counts.done();

        let tab_btn = |id: &'static str, label: String, active: bool, tab: DockTab| {
            div()
                .id(id)
                .px(px(10.0))
                .h(px(24.0))
                .rounded(px(5.0))
                .flex()
                .items_center()
                .bg(if active {
                    theme.button_hover_bg
                } else {
                    Hsla::from(rgba(0x00000000))
                })
                .text_size(px(11.5))
                .text_color(if active {
                    theme.text_primary
                } else {
                    theme.text_secondary
                })
                .cursor_pointer()
                .hover(|h| h.text_color(theme.text_primary))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        this.dock_tab = tab;
                        if tab == DockTab::Log {
                            this.has_unread_log_error = false;
                        }
                        cx.notify();
                        cx.stop_propagation();
                    }),
                )
                .child(label)
        };

        let dock_body: AnyElement = match self.dock_tab {
            DockTab::Queue => {
                let queue_len = self.queue.len();
                if queue_len == 0 {
                    div()
                        .flex_1()
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_size(px(12.0))
                        .text_color(theme.text_muted)
                        .child("No queued transfers — double-click a file, drag files onto the Remote pane, or use right-click.")
                        .into_any_element()
                } else {
                    let row_theme = theme.clone();
                    let danger_color: Hsla = if theme.is_ui_dark() {
                        rgb(0xe06c75).into()
                    } else {
                        rgb(0xdc2626).into()
                    };
                    let warn_color: Hsla = if theme.is_ui_dark() {
                        rgb(0xe5c07b).into()
                    } else {
                        rgb(0xb45309).into()
                    };
                    // Virtualized O(1) queue rendering — renders only the visible rows even with 10,000+ queued files.
                    let mut list = uniform_list(
                        "sftp-queue-list",
                        queue_len,
                        cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
                            let len = this.queue.len();
                            range
                                .filter_map(|vis_idx| {
                                    let q_idx = len.checked_sub(1 + vis_idx)?;
                                    let item = this.queue.get(q_idx)?;
                                    let item_id = item.id;
                                    let ratio = item.progress_ratio();
                                    let dir_badge = match item.direction {
                                        TransferDirection::Upload => "↑ Upload",
                                        TransferDirection::Download => "↓ Download",
                                    };
                                    let status_text = match &item.status {
                                        TransferStatus::Queued => "Queued".to_string(),
                                        TransferStatus::Running => {
                                            let total_str = item
                                                .total
                                                .map(format_bytes)
                                                .unwrap_or_else(|| "?".to_string());
                                            let speed_str = if item.speed_bps > 1.0 {
                                                format!(
                                                    " · {}/s",
                                                    format_bytes(item.speed_bps as u64)
                                                )
                                            } else {
                                                String::new()
                                            };
                                            format!(
                                                "{} / {}{speed_str}",
                                                format_bytes(item.transferred),
                                                total_str
                                            )
                                        }
                                        TransferStatus::AwaitingConflict => {
                                            "Waiting for decision…".to_string()
                                        }
                                        TransferStatus::Completed => item
                                            .detail
                                            .clone()
                                            .unwrap_or_else(|| "Completed".to_string()),
                                        TransferStatus::Skipped => "Skipped".to_string(),
                                        TransferStatus::Cancelled => "Cancelled".to_string(),
                                        TransferStatus::Failed(err) => err.clone(),
                                    };
                                    let status_color = match &item.status {
                                        TransferStatus::Completed => row_theme.status_active,
                                        TransferStatus::Failed(_) => danger_color,
                                        TransferStatus::AwaitingConflict
                                        | TransferStatus::Skipped => warn_color,
                                        TransferStatus::Running => row_theme.accent,
                                        _ => row_theme.text_muted,
                                    };
                                    let can_cancel = matches!(
                                        item.status,
                                        TransferStatus::Running
                                            | TransferStatus::Queued
                                            | TransferStatus::AwaitingConflict
                                    );
                                    let can_retry = matches!(
                                        item.status,
                                        TransferStatus::Failed(_) | TransferStatus::Cancelled
                                    );

                                    Some(
                                        div()
                                            .id(("sftp-q-row", vis_idx))
                                            .h(px(40.0))
                                            .w_full()
                                            .px(px(12.0))
                                            .border_b_1()
                                            .border_color(row_theme.chrome_border.opacity(0.6))
                                            .flex()
                                            .items_center()
                                            .gap(px(10.0))
                                            .child(
                                                div()
                                                    .w(px(74.0))
                                                    .text_size(px(10.5))
                                                    .text_color(row_theme.text_muted)
                                                    .child(dir_badge),
                                            )
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .flex()
                                                    .flex_col()
                                                    .gap(px(3.0))
                                                    .child(
                                                        div()
                                                            .flex()
                                                            .items_center()
                                                            .justify_between()
                                                            .gap(px(10.0))
                                                            .child(
                                                                div()
                                                                    .text_size(px(11.5))
                                                                    .text_color(
                                                                        row_theme.text_primary,
                                                                    )
                                                                    .overflow_hidden()
                                                                    .whitespace_nowrap()
                                                                    .text_ellipsis()
                                                                    .child(
                                                                        item.display_name.clone(),
                                                                    ),
                                                            )
                                                            .child(
                                                                div()
                                                                    .text_size(px(10.5))
                                                                    .text_color(status_color)
                                                                    .whitespace_nowrap()
                                                                    .child(status_text),
                                                            ),
                                                    )
                                                    .child(
                                                        div()
                                                            .w_full()
                                                            .h(px(3.0))
                                                            .rounded(px(2.0))
                                                            .bg(row_theme.tab_hover_bg)
                                                            .overflow_hidden()
                                                            .child(
                                                                div()
                                                                    .h_full()
                                                                    .w(gpui::relative(ratio))
                                                                    .bg(status_color),
                                                            ),
                                                    ),
                                            )
                                            .when(can_cancel, |r| {
                                                r.child(
                                                    div()
                                                        .id(("sftp-q-cancel", vis_idx))
                                                        .px(px(7.0))
                                                        .py(px(2.0))
                                                        .rounded(px(4.0))
                                                        .bg(row_theme.tab_hover_bg)
                                                        .text_size(px(10.5))
                                                        .text_color(row_theme.text_secondary)
                                                        .cursor_pointer()
                                                        .hover(|h| h.bg(row_theme.button_hover_bg))
                                                        .on_mouse_down(
                                                            MouseButton::Left,
                                                            cx.listener(move |this, _, _, cx| {
                                                                if let Some(&idx) =
                                                                    this.queue_index.get(&item_id)
                                                                    && idx < this.queue.len()
                                                                {
                                                                    this.queue[idx]
                                                                        .cancel_flag
                                                                        .store(
                                                                            true,
                                                                            Ordering::Release,
                                                                        );
                                                                    if this.queue[idx].status
                                                                        != TransferStatus::Running
                                                                    {
                                                                        this.set_item_status(
                                                                            idx,
                                                                            TransferStatus::Cancelled,
                                                                        );
                                                                        this.queue[idx].detail =
                                                                            Some(
                                                                                "Cancelled"
                                                                                    .to_string(),
                                                                            );
                                                                    }
                                                                }
                                                                if this
                                                                    .active_conflict
                                                                    .as_ref()
                                                                    .is_some_and(|c| {
                                                                        c.item_id == item_id
                                                                    })
                                                                {
                                                                    this.active_conflict = None;
                                                                }
                                                                cx.emit(SftpViewEvent::StateChanged);
                                                                cx.notify();
                                                                cx.stop_propagation();
                                                            }),
                                                        )
                                                        .child("Cancel"),
                                                )
                                            })
                                            .when(can_retry, |r| {
                                                r.child(
                                                    div()
                                                        .id(("sftp-q-retry", vis_idx))
                                                        .px(px(7.0))
                                                        .py(px(2.0))
                                                        .rounded(px(4.0))
                                                        .bg(row_theme.tab_hover_bg)
                                                        .text_size(px(10.5))
                                                        .text_color(row_theme.accent)
                                                        .cursor_pointer()
                                                        .hover(|h| h.bg(row_theme.button_hover_bg))
                                                        .on_mouse_down(
                                                            MouseButton::Left,
                                                            cx.listener(move |this, _, _, cx| {
                                                                if let Some(&idx) =
                                                                    this.queue_index.get(&item_id)
                                                                    && idx < this.queue.len()
                                                                {
                                                                    this.set_item_status(
                                                                        idx,
                                                                        TransferStatus::Queued,
                                                                    );
                                                                    this.queue[idx].transferred = 0;
                                                                    this.queue[idx].detail = None;
                                                                    this.next_queued_cursor =
                                                                        this.next_queued_cursor
                                                                            .min(idx);
                                                                }
                                                                this.pump_queue(cx);
                                                                cx.emit(SftpViewEvent::StateChanged);
                                                                cx.notify();
                                                                cx.stop_propagation();
                                                            }),
                                                        )
                                                        .child("Retry"),
                                                )
                                            }),
                                    )
                                })
                                .collect()
                        }),
                    )
                    .size_full()
                    .track_scroll(&self.queue_scroll);
                    list.interactivity().base_style.restrict_scroll_to_axis = Some(true);
                    list.into_any_element()
                }
            }
            DockTab::Log => {
                let log_len = self.log_entries.len();
                let row_theme = theme.clone();
                let mono_font = self.mono_font_family.clone();
                let danger_color: Hsla = if theme.is_ui_dark() {
                    rgb(0xe06c75).into()
                } else {
                    rgb(0xdc2626).into()
                };
                let warn_color: Hsla = if theme.is_ui_dark() {
                    rgb(0xe5c07b).into()
                } else {
                    rgb(0xb45309).into()
                };
                let sel_bg: Hsla = if theme.is_ui_dark() {
                    rgba(0x528bff55).into()
                } else {
                    rgba(0x3b82f648).into()
                };
                let frame_gen = self.log_frame_gen.get().wrapping_add(1);
                self.log_frame_gen.set(frame_gen);
                let layout_for_list = Rc::clone(&self.log_layout);
                let selection = self.log_selection;
                let is_dragging = self.log_dragging;
                let weak_drag = cx.entity().downgrade();

                // Virtualized O(visible rows) selectable read-only Activity Log.
                let mut list = uniform_list(
                    "sftp-log-list",
                    log_len,
                    cx.processor(move |this, range: std::ops::Range<usize>, _window, _cx| {
                        let len = this.log_entries.len();
                        range
                            .filter_map(|vis_idx| {
                                let l_idx = len.checked_sub(1 + vis_idx)?;
                                let entry = this.log_entries.get(l_idx)?;
                                let seq = entry.seq;
                                let full_text: SharedString = entry.full_line().into();
                                let prefix_len = entry.timestamp_prefix_len();
                                let level_color = match entry.level {
                                    LogLevel::Info => row_theme.text_secondary,
                                    LogLevel::Success => row_theme.status_active,
                                    LogLevel::Warn => warn_color,
                                    LogLevel::Error => danger_color,
                                };
                                let ts_color = row_theme.text_muted;
                                let font_family = mono_font.clone();
                                let layout_ref = Rc::clone(&layout_for_list);
                                let sel_range =
                                    log_row_selection_range(selection, seq, full_text.len());

                                Some(
                                    div()
                                        .id(("sftp-log-row", vis_idx))
                                        .h(px(20.0))
                                        .w_full()
                                        .px(px(12.0))
                                        .cursor_text()
                                        .child(
                                            canvas(
                                                move |bounds, window, _cx| {
                                                    let font = Font {
                                                        family: font_family.clone(),
                                                        features: Default::default(),
                                                        fallbacks: None,
                                                        weight: FontWeight::NORMAL,
                                                        style: Default::default(),
                                                    };
                                                    let mut runs = Vec::with_capacity(2);
                                                    let split = prefix_len.min(full_text.len());
                                                    if split > 0 {
                                                        runs.push(TextRun {
                                                            len: split,
                                                            font: font.clone(),
                                                            color: ts_color,
                                                            background_color: None,
                                                            underline: None,
                                                            strikethrough: None,
                                                        });
                                                    }
                                                    let msg_len =
                                                        full_text.len().saturating_sub(split);
                                                    if msg_len > 0 {
                                                        runs.push(TextRun {
                                                            len: msg_len,
                                                            font,
                                                            color: level_color,
                                                            background_color: None,
                                                            underline: None,
                                                            strikethrough: None,
                                                        });
                                                    }
                                                    let shaped = window.text_system().shape_line(
                                                        full_text.clone(),
                                                        px(11.0),
                                                        &runs,
                                                        None,
                                                    );
                                                    let sel_pixels =
                                                        sel_range.map(|(s, e, extends)| {
                                                            let sx =
                                                                f32::from(shaped.x_for_index(s));
                                                            let ex = if extends {
                                                                f32::from(shaped.width) + 6.0
                                                            } else {
                                                                f32::from(shaped.x_for_index(e))
                                                            };
                                                            (sx, ex)
                                                        });
                                                    let mut cache = layout_ref.borrow_mut();
                                                    if cache.frame_gen != frame_gen {
                                                        cache.frame_gen = frame_gen;
                                                        cache.rows.clear();
                                                    }
                                                    if let Some(existing) =
                                                        cache.rows.iter_mut().find(|r| r.seq == seq)
                                                    {
                                                        existing.bounds = bounds;
                                                        existing.shaped = shaped.clone();
                                                    } else {
                                                        cache.rows.push(LogRowLayout {
                                                            seq,
                                                            bounds,
                                                            shaped: shaped.clone(),
                                                        });
                                                    }
                                                    (shaped, sel_pixels)
                                                },
                                                move |bounds, (shaped, sel_pixels), window, cx| {
                                                    let text_h = px(11.0 * 1.25);
                                                    let text_top = bounds.origin.y
                                                        + (bounds.size.height - text_h) * 0.5;
                                                    window.with_content_mask(
                                                        Some(ContentMask { bounds }),
                                                        |window| {
                                                            if let Some((sx, ex)) = sel_pixels {
                                                                let sel_w =
                                                                    px((ex - sx).max(2.0));
                                                                window.paint_quad(fill(
                                                                    Bounds::new(
                                                                        point(
                                                                            bounds.origin.x
                                                                                + px(sx),
                                                                            bounds.origin.y
                                                                                + px(1.0),
                                                                        ),
                                                                        size(
                                                                            sel_w,
                                                                            bounds.size.height
                                                                                - px(2.0),
                                                                        ),
                                                                    ),
                                                                    sel_bg,
                                                                ));
                                                            }
                                                            let _ = shaped.paint(
                                                                point(bounds.origin.x, text_top),
                                                                text_h,
                                                                TextAlign::Left,
                                                                None,
                                                                window,
                                                                cx,
                                                            );
                                                        },
                                                    );
                                                },
                                            )
                                            .size_full(),
                                        ),
                                )
                            })
                            .collect()
                    }),
                )
                .size_full()
                .py(px(4.0))
                .track_scroll(&self.log_scroll);
                list.interactivity().base_style.restrict_scroll_to_axis = Some(true);

                div()
                    .id("sftp-log-viewport")
                    .relative()
                    .size_full()
                    .cursor_text()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, ev: &gpui::MouseDownEvent, window, cx| {
                            this.log_mouse_down(
                                ev.position,
                                ev.click_count,
                                ev.modifiers.shift,
                                window,
                                cx,
                            );
                            cx.stop_propagation();
                        }),
                    )
                    .on_mouse_down(
                        MouseButton::Right,
                        cx.listener(|this, ev: &gpui::MouseDownEvent, window, cx| {
                            this.focus_handle.focus(window, cx);
                            this.log_focused = true;
                            this.active_field = ActiveTextField::None;
                            this.open_log_context_menu(ev.position, window, cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child(list)
                    .when(is_dragging, |viewport| {
                        let weak_move = weak_drag.clone();
                        let weak_up = weak_drag;
                        viewport.child(
                            canvas(
                                |_, _, _| {},
                                move |_, _, window, _cx| {
                                    let wm = weak_move.clone();
                                    window.on_mouse_event(
                                        move |event: &MouseMoveEvent, phase, _window, cx| {
                                            if phase == DispatchPhase::Bubble {
                                                let _ = wm.update(cx, |this, cx| {
                                                    if this.log_dragging {
                                                        if event.pressed_button
                                                            != Some(MouseButton::Left)
                                                        {
                                                            this.log_dragging = false;
                                                            cx.notify();
                                                        } else {
                                                            this.log_mouse_drag(event.position, cx);
                                                        }
                                                    }
                                                });
                                            }
                                        },
                                    );
                                    let wu = weak_up.clone();
                                    window.on_mouse_event(
                                        move |_event: &MouseUpEvent, phase, _window, cx| {
                                            if phase == DispatchPhase::Bubble {
                                                let _ = wu.update(cx, |this, cx| {
                                                    if this.log_dragging {
                                                        this.log_dragging = false;
                                                        cx.notify();
                                                    }
                                                });
                                            }
                                        },
                                    );
                                },
                            )
                            .absolute()
                            .size(px(0.0)),
                        )
                    })
                    .into_any_element()
            }
        };

        div()
            .flex_none()
            .h(px(190.0))
            .w_full()
            .bg(theme.modal_bg())
            .border_t_1()
            .border_color(theme.chrome_border)
            .flex()
            .flex_col()
            .child(
                div()
                    .flex_none()
                    .h(px(32.0))
                    .px(px(10.0))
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
                            .gap(px(4.0))
                            .child(tab_btn(
                                "sftp-dock-tab-queue",
                                if active_count > 0 {
                                    format!("Transfer Queue ({active_count})")
                                } else {
                                    "Transfer Queue".to_string()
                                },
                                self.dock_tab == DockTab::Queue,
                                DockTab::Queue,
                            ))
                            .child(tab_btn(
                                "sftp-dock-tab-log",
                                format!("Activity Log ({})", self.log_entries.len()),
                                self.dock_tab == DockTab::Log,
                                DockTab::Log,
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .when(self.dock_tab == DockTab::Queue, |bar| {
                                bar.child(
                                    div()
                                        .id("sftp-q-pause-btn")
                                        .px(px(8.0))
                                        .py(px(2.0))
                                        .rounded(px(4.0))
                                        .bg(theme.tab_hover_bg)
                                        .text_size(px(11.0))
                                        .text_color(theme.text_secondary)
                                        .cursor_pointer()
                                        .hover(|h| h.bg(theme.button_hover_bg))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                this.queue_paused = !this.queue_paused;
                                                if !this.queue_paused {
                                                    this.pump_queue(cx);
                                                }
                                                cx.notify();
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child(if self.queue_paused {
                                            "Resume Queue"
                                        } else {
                                            "Pause Queue"
                                        }),
                                )
                                .when(failed_count > 0, |b| {
                                    b.child(
                                        div()
                                            .id("sftp-q-retry-failed")
                                            .px(px(8.0))
                                            .py(px(2.0))
                                            .rounded(px(4.0))
                                            .bg(theme.tab_hover_bg)
                                            .text_size(px(11.0))
                                            .text_color(theme.accent)
                                            .cursor_pointer()
                                            .hover(|h| h.bg(theme.button_hover_bg))
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _, cx| {
                                                    for idx in 0..this.queue.len() {
                                                        if matches!(
                                                            this.queue[idx].status,
                                                            TransferStatus::Failed(_)
                                                        ) {
                                                            this.set_item_status(
                                                                idx,
                                                                TransferStatus::Queued,
                                                            );
                                                            this.queue[idx].transferred = 0;
                                                            this.queue[idx].detail = None;
                                                            this.next_queued_cursor =
                                                                this.next_queued_cursor.min(idx);
                                                        }
                                                    }
                                                    this.pump_queue(cx);
                                                    cx.emit(SftpViewEvent::StateChanged);
                                                    cx.notify();
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child(format!("Retry Failed ({failed_count})")),
                                    )
                                })
                                .when(done_count > 0, |b| {
                                    b.child(
                                        div()
                                            .id("sftp-q-clear-done")
                                            .px(px(8.0))
                                            .py(px(2.0))
                                            .rounded(px(4.0))
                                            .bg(theme.tab_hover_bg)
                                            .text_size(px(11.0))
                                            .text_color(theme.text_secondary)
                                            .cursor_pointer()
                                            .hover(|h| h.bg(theme.button_hover_bg))
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _, cx| {
                                                    this.queue.retain(|i| {
                                                        !matches!(
                                                            i.status,
                                                            TransferStatus::Completed
                                                                | TransferStatus::Skipped
                                                                | TransferStatus::Cancelled
                                                        )
                                                    });
                                                    this.queue_index.clear();
                                                    this.queue_counts = QueueCounts::default();
                                                    for (i, item) in this.queue.iter().enumerate() {
                                                        this.queue_index.insert(item.id, i);
                                                        this.queue_counts.inc(&item.status);
                                                    }
                                                    this.next_queued_cursor = 0;
                                                    if this.queue.is_empty() {
                                                        this.default_conflict_policy = None;
                                                    }
                                                    cx.notify();
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("Clear Done"),
                                    )
                                })
                            })
                            .when(self.dock_tab == DockTab::Log, |bar| {
                                bar.child(
                                    div()
                                        .id("sftp-log-copy")
                                        .px(px(8.0))
                                        .py(px(2.0))
                                        .rounded(px(4.0))
                                        .bg(theme.tab_hover_bg)
                                        .text_size(px(11.0))
                                        .text_color(theme.text_secondary)
                                        .cursor_pointer()
                                        .hover(|h| h.bg(theme.button_hover_bg))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                let text: String = this
                                                    .log_entries
                                                    .iter()
                                                    .map(|e| {
                                                        format!("[{}] {}", e.timestamp, e.message)
                                                    })
                                                    .collect::<Vec<_>>()
                                                    .join("\n");
                                                cx.write_to_clipboard(ClipboardItem::new_string(
                                                    text,
                                                ));
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("Copy Log"),
                                )
                                .child(
                                    div()
                                        .id("sftp-log-clear")
                                        .px(px(8.0))
                                        .py(px(2.0))
                                        .rounded(px(4.0))
                                        .bg(theme.tab_hover_bg)
                                        .text_size(px(11.0))
                                        .text_color(theme.text_secondary)
                                        .cursor_pointer()
                                        .hover(|h| h.bg(theme.button_hover_bg))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                this.log_entries.clear();
                                                this.log_selection = None;
                                                this.log_dragging = false;
                                                this.has_unread_log_error = false;
                                                cx.notify();
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("Clear"),
                                )
                            })
                            .child(
                                div()
                                    .id("sftp-dock-close")
                                    .px(px(6.0))
                                    .py(px(2.0))
                                    .rounded(px(4.0))
                                    .text_size(px(12.0))
                                    .text_color(theme.text_muted)
                                    .cursor_pointer()
                                    .hover(|h| {
                                        h.bg(theme.button_hover_bg)
                                            .text_color(theme.text_primary)
                                    })
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.dock_open = false;
                                            cx.notify();
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("×"),
                            ),
                    ),
            )
            .child(div().flex_1().min_h_0().w_full().child(dock_body))
            .into_any_element()
    }

    fn open_remote_file_in_os(
        &mut self,
        entry_name: String,
        app: Option<PathBuf>,
        quick_look: bool,
        windows_open_with: bool,
        cx: &mut Context<Self>,
    ) {
        let remote_path = join_remote_path(&self.remote_path, &entry_name);
        let entry_meta = self
            .remote_entries
            .iter()
            .find(|e| e.name == entry_name)
            .map(|e| (e.size, e.mtime));
        let (known_size, known_mtime) = match entry_meta {
            Some((sz, mt)) => (Some(sz), mt),
            None => (None, None),
        };
        let session = self.browse_session.clone_for_worker();
        let display = sanitize_terminal_text(&entry_name);
        let verb = if quick_look { "Quick Look" } else { "Opening" };
        self.push_log(LogLevel::Info, format!("{verb} remote file \"{display}\"…"));
        cx.notify();

        let task = cx.spawn(async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    let temp_dir = native_menu::remote_preview_temp_dir()?;
                    let cancel = Arc::new(AtomicBool::new(false));
                    let outcome = session.download_file_streaming(
                        remote_path,
                        temp_dir,
                        TransferConflictPolicy::Overwrite,
                        known_size,
                        known_mtime,
                        cancel,
                        |_| {},
                    )?;
                    Ok::<PathBuf, String>(PathBuf::from(outcome.dest_path))
                })
                .await;

            cx.update(|cx| {
                if let Some(entity) = weak.upgrade() {
                    entity.update(cx, |this, cx| {
                        match res {
                            Ok(local_tmp) => {
                                if quick_look {
                                    #[cfg(target_os = "macos")]
                                    native_menu::quick_look_path(&local_tmp);
                                } else if windows_open_with {
                                    #[cfg(windows)]
                                    native_menu::open_with_dialog_windows(&local_tmp);
                                    #[cfg(not(windows))]
                                    native_menu::open_path_with_os(&local_tmp, app.as_deref());
                                } else {
                                    native_menu::open_path_with_os(&local_tmp, app.as_deref());
                                }
                            }
                            Err(err) => {
                                this.push_log(
                                    LogLevel::Error,
                                    format!("Could not open \"{display}\": {err}"),
                                );
                            }
                        }
                        cx.notify();
                    });
                }
            });
        });
        self._preview_task = Some(task);
    }

    fn open_column_menu(
        &mut self,
        pos: Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.context_menu = None;
        self.path_menu = None;
        if !native_menu::is_supported() {
            self.column_menu = Some(pos);
            cx.notify();
            return;
        }
        let is_iso = self.prefs.date_format == "iso";
        let items = vec![
            NativeMenuItem::action_checked(1, "Size", self.prefs.show_size, None),
            NativeMenuItem::action_checked(2, "Date", self.prefs.show_date, None),
            NativeMenuItem::action_checked(3, "Kind", self.prefs.show_kind, None),
            NativeMenuItem::action_checked(4, "Permissions", self.prefs.show_permissions, None),
            NativeMenuItem::Separator,
            NativeMenuItem::action_checked(
                5,
                "Keep Folders on Top",
                self.prefs.folders_first,
                None,
            ),
            NativeMenuItem::submenu(
                "Date Format",
                vec![
                    NativeMenuItem::action_checked(6, "21 Dec 2026 at 14:01", !is_iso, None),
                    NativeMenuItem::action_checked(7, "2026-12-21 14:01", is_iso, None),
                ],
            ),
        ];
        if let Some(menu_task) =
            native_menu::popup_context_menu(window, pos, self.theme.is_ui_dark(), items, cx)
        {
            self.column_menu = None;
            self._menu_task = Some(cx.spawn_in(window, async move |weak, cx| {
                let Some(choice) = menu_task.await else {
                    return;
                };
                let _ = weak.update(cx, |this, cx| match choice {
                    1 => this.update_prefs_and_persist(|p| p.show_size = !p.show_size, cx),
                    2 => this.update_prefs_and_persist(|p| p.show_date = !p.show_date, cx),
                    3 => this.update_prefs_and_persist(|p| p.show_kind = !p.show_kind, cx),
                    4 => this.update_prefs_and_persist(
                        |p| p.show_permissions = !p.show_permissions,
                        cx,
                    ),
                    5 => this.update_prefs_and_persist(|p| p.folders_first = !p.folders_first, cx),
                    6 => this
                        .update_prefs_and_persist(|p| p.date_format = "readable".to_string(), cx),
                    7 => this.update_prefs_and_persist(|p| p.date_format = "iso".to_string(), cx),
                    _ => {}
                });
            }));
            cx.notify();
        }
    }

    fn render_column_menu(&self, pos: Point<Pixels>, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme.clone();
        let is_iso = self.prefs.date_format == "iso";
        let row = |id: &'static str, label: &'static str, checked: bool| {
            div()
                .id(id)
                .px(px(10.0))
                .py(px(5.0))
                .rounded(px(4.0))
                .flex()
                .items_center()
                .gap(px(8.0))
                .text_size(px(12.0))
                .text_color(theme.text_primary)
                .cursor_default()
                .hover(|h| h.bg(theme.button_hover_bg))
                .child(
                    div()
                        .w(px(12.0))
                        .text_size(px(11.0))
                        .text_color(theme.accent)
                        .child(if checked { "✓" } else { "" }),
                )
                .child(label)
        };
        let sep = || {
            div()
                .h(px(1.0))
                .mx(px(6.0))
                .my(px(3.0))
                .bg(theme.chrome_border)
        };

        div()
            .id("sftp-col-menu-backdrop")
            .absolute()
            .inset_0()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.column_menu = None;
                    cx.notify();
                    cx.stop_propagation();
                }),
            )
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(|this, _, _, cx| {
                    this.column_menu = None;
                    cx.notify();
                    cx.stop_propagation();
                }),
            )
            .child(
                anchored().position(pos).snap_to_window().child(
                    div()
                        .id("sftp-col-menu-card")
                        .min_w(px(195.0))
                        .p(px(5.0))
                        .rounded(px(8.0))
                        .bg(theme.modal_bg())
                        .border_1()
                        .border_color(theme.modal_border())
                        .shadow_lg()
                        .flex()
                        .flex_col()
                        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                        .child(row("sftp-cm-size", "Size", self.prefs.show_size).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                this.column_menu = None;
                                this.update_prefs_and_persist(|p| p.show_size = !p.show_size, cx);
                                cx.stop_propagation();
                            }),
                        ))
                        .child(row("sftp-cm-date", "Date", self.prefs.show_date).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                this.column_menu = None;
                                this.update_prefs_and_persist(|p| p.show_date = !p.show_date, cx);
                                cx.stop_propagation();
                            }),
                        ))
                        .child(row("sftp-cm-kind", "Kind", self.prefs.show_kind).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                this.column_menu = None;
                                this.update_prefs_and_persist(|p| p.show_kind = !p.show_kind, cx);
                                cx.stop_propagation();
                            }),
                        ))
                        .child(
                            row("sftp-cm-perms", "Permissions", self.prefs.show_permissions)
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        this.column_menu = None;
                                        this.update_prefs_and_persist(
                                            |p| p.show_permissions = !p.show_permissions,
                                            cx,
                                        );
                                        cx.stop_propagation();
                                    }),
                                ),
                        )
                        .child(sep())
                        .child(
                            row(
                                "sftp-cm-folders",
                                "Keep Folders on Top",
                                self.prefs.folders_first,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.column_menu = None;
                                    this.update_prefs_and_persist(
                                        |p| p.folders_first = !p.folders_first,
                                        cx,
                                    );
                                    cx.stop_propagation();
                                }),
                            ),
                        )
                        .child(sep())
                        .child(
                            row("sftp-cm-fmt-read", "21 Dec 2026 at 14:01", !is_iso).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.column_menu = None;
                                    this.update_prefs_and_persist(
                                        |p| p.date_format = "readable".to_string(),
                                        cx,
                                    );
                                    cx.stop_propagation();
                                }),
                            ),
                        )
                        .child(
                            row("sftp-cm-fmt-iso", "2026-12-21 14:01", is_iso).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.column_menu = None;
                                    this.update_prefs_and_persist(
                                        |p| p.date_format = "iso".to_string(),
                                        cx,
                                    );
                                    cx.stop_propagation();
                                }),
                            ),
                        ),
                ),
            )
            .into_any_element()
    }

    fn open_path_menu(
        &mut self,
        side: PaneSide,
        pos: Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !native_menu::is_supported() {
            if self.path_menu.as_ref().is_some_and(|m| m.side == side) {
                self.path_menu = None;
            } else {
                self.path_menu = Some(PathMenuState { side, pos });
            }
            cx.notify();
            return;
        }

        enum PathAction {
            NavRemote(String),
            NavLocal(PathBuf),
            EditPath,
        }

        let mut items: Vec<NativeMenuItem> = Vec::new();
        let mut actions: Vec<PathAction> = Vec::new();
        fn push_path_act(
            items: &mut Vec<NativeMenuItem>,
            actions: &mut Vec<PathAction>,
            title: String,
            checked: bool,
            icon: Option<PathBuf>,
            act: PathAction,
        ) {
            let id = actions.len();
            actions.push(act);
            items.push(NativeMenuItem::action_checked(id, title, checked, icon));
        }

        if side == PaneSide::Remote {
            let (_, ancestors) =
                build_remote_breadcrumbs(&self.remote_path, self.remote_home.as_deref());
            for (idx, (label, target_path)) in ancestors.iter().enumerate() {
                push_path_act(
                    &mut items,
                    &mut actions,
                    sanitize_terminal_text(label),
                    idx == 0,
                    None,
                    PathAction::NavRemote(target_path.clone()),
                );
            }
            if let Some(home) = &self.remote_home
                && !ancestors.iter().any(|(_, p)| p == home)
            {
                items.push(NativeMenuItem::Separator);
                let home_label = home
                    .rsplit('/')
                    .find(|s| !s.is_empty())
                    .unwrap_or("~");
                push_path_act(
                    &mut items,
                    &mut actions,
                    format!("Home ({})", sanitize_terminal_text(home_label)),
                    false,
                    None,
                    PathAction::NavRemote(home.clone()),
                );
            }
        } else {
            let local_home = dirs::home_dir();
            let (_, ancestors) = build_local_breadcrumbs(&self.local_path, local_home.as_deref());
            for (idx, (label, target_path)) in ancestors.iter().enumerate() {
                push_path_act(
                    &mut items,
                    &mut actions,
                    sanitize_terminal_text(label),
                    idx == 0,
                    Some(target_path.clone()),
                    PathAction::NavLocal(target_path.clone()),
                );
            }
            let mut shortcuts: Vec<(&'static str, PathBuf)> = Vec::new();
            if let Some(home) = local_home
                && !ancestors.iter().any(|(_, p)| p == &home)
            {
                shortcuts.push(("Home", home));
            }
            if let Some(desktop) = dirs::desktop_dir()
                && desktop.is_dir()
                && desktop != self.local_path
            {
                shortcuts.push(("Desktop", desktop));
            }
            if let Some(dl) = dirs::download_dir()
                && dl.is_dir()
                && dl != self.local_path
            {
                shortcuts.push(("Downloads", dl));
            }
            if !shortcuts.is_empty() {
                items.push(NativeMenuItem::Separator);
                for (label, path) in shortcuts {
                    push_path_act(
                        &mut items,
                        &mut actions,
                        label.to_string(),
                        false,
                        Some(path.clone()),
                        PathAction::NavLocal(path),
                    );
                }
            }
        }

        items.push(NativeMenuItem::Separator);
        push_path_act(
            &mut items,
            &mut actions,
            "Edit Path…".to_string(),
            false,
            None,
            PathAction::EditPath,
        );

        let is_dark = self.theme.is_ui_dark();
        if let Some(menu_future) = native_menu::popup_context_menu(window, pos, is_dark, items, cx) {
            let task = cx.spawn_in(window, async move |weak, cx| {
                if let Some(chosen_id) = menu_future.await
                    && let Some(action) = actions.into_iter().nth(chosen_id)
                {
                    let _ = cx.update(|window, cx| {
                        if let Some(entity) = weak.upgrade() {
                            entity.update(cx, |this, cx| {
                                this.focused_pane = side;
                                match action {
                                    PathAction::NavRemote(p) => {
                                        if p != this.remote_path {
                                            this.navigate_remote(p, cx);
                                        }
                                    }
                                    PathAction::NavLocal(p) => {
                                        if p != this.local_path {
                                            this.navigate_local(p, cx);
                                        }
                                    }
                                    PathAction::EditPath => {
                                        if side == PaneSide::Remote {
                                            this.remote_path_buf
                                                .set_text(this.remote_path.clone());
                                            this.remote_path_buf.select_all();
                                            this.remote_path_editing = true;
                                            this.active_field = ActiveTextField::RemotePath;
                                        } else {
                                            this.local_path_buf
                                                .set_text(this.local_path.display().to_string());
                                            this.local_path_buf.select_all();
                                            this.local_path_editing = true;
                                            this.active_field = ActiveTextField::LocalPath;
                                        }
                                        this.focus_handle.focus(window, cx);
                                        cx.notify();
                                    }
                                }
                            });
                        }
                    });
                }
            });
            self._menu_task = Some(task);
        }
    }

    fn open_context_menu(
        &mut self,
        side: PaneSide,
        entry_name: Option<String>,
        entry_is_dir: bool,
        pos: Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.path_menu = None;
        if !native_menu::is_supported() {
            self.context_menu = Some(ContextMenuState {
                side,
                entry_name,
                entry_is_dir,
                pos,
            });
            cx.notify();
            return;
        }

        enum SftpMenuAction {
            Transfer,
            Open,
            OpenWith(PathBuf),
            #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
            QuickLook,
            Rename,
            Chmod,
            Reveal,
            CopyPath,
            NewFolder,
            NewFile,
            Refresh,
            Delete,
        }

        let mut items: Vec<NativeMenuItem> = Vec::new();
        let mut actions: Vec<SftpMenuAction> = Vec::new();
        fn push_sftp_act(
            items: &mut Vec<NativeMenuItem>,
            actions: &mut Vec<SftpMenuAction>,
            title: String,
            act: SftpMenuAction,
        ) {
            let id = actions.len();
            actions.push(act);
            items.push(NativeMenuItem::action(id, title));
        }

        let is_remote = side == PaneSide::Remote;
        let sel_count = if is_remote {
            self.remote_selected.len()
        } else {
            self.local_selected.len()
        };

        if let Some(ref name) = entry_name {
            let quoted = truncate_menu_name(name, 38);
            let transfer_label = if is_remote {
                if sel_count > 1 {
                    format!("Download {sel_count} Items")
                } else {
                    format!("Download \"{quoted}\"")
                }
            } else if sel_count > 1 {
                format!("Upload {sel_count} Items")
            } else {
                format!("Upload \"{quoted}\"")
            };
            push_sftp_act(&mut items, &mut actions, transfer_label, SftpMenuAction::Transfer);

            items.push(NativeMenuItem::Separator);
            push_sftp_act(
                &mut items,
                &mut actions,
                if entry_is_dir {
                    "Open Folder".to_string()
                } else {
                    "Open".to_string()
                },
                SftpMenuAction::Open,
            );
            if !entry_is_dir {
                let local_probe = (!is_remote).then(|| self.local_path.join(name));
                let apps = native_menu::open_with_apps_for_file(local_probe.as_deref(), name);
                if !apps.is_empty() {
                    let mut sub_items = Vec::with_capacity(apps.len());
                    for (app_label, app_path) in apps {
                        let id = actions.len();
                        actions.push(SftpMenuAction::OpenWith(app_path.clone()));
                        sub_items.push(NativeMenuItem::Action {
                            id,
                            title: app_label,
                            enabled: true,
                            checked: false,
                            icon_path: Some(app_path),
                        });
                    }
                    items.push(NativeMenuItem::submenu("Open With", sub_items));
                }
                #[cfg(target_os = "macos")]
                push_sftp_act(
                    &mut items,
                    &mut actions,
                    format!("Quick Look \"{quoted}\""),
                    SftpMenuAction::QuickLook,
                );
            }

            items.push(NativeMenuItem::Separator);
            push_sftp_act(&mut items, &mut actions, "Rename…".to_string(), SftpMenuAction::Rename);
            if is_remote {
                push_sftp_act(
                    &mut items,
                    &mut actions,
                    "Permissions (chmod)…".to_string(),
                    SftpMenuAction::Chmod,
                );
                push_sftp_act(
                    &mut items,
                    &mut actions,
                    "Copy Remote Path".to_string(),
                    SftpMenuAction::CopyPath,
                );
            } else {
                push_sftp_act(
                    &mut items,
                    &mut actions,
                    "Reveal in Finder".to_string(),
                    SftpMenuAction::Reveal,
                );
                push_sftp_act(
                    &mut items,
                    &mut actions,
                    "Copy Local Path".to_string(),
                    SftpMenuAction::CopyPath,
                );
            }

            items.push(NativeMenuItem::Separator);
            push_sftp_act(
                &mut items,
                &mut actions,
                "New Folder…".to_string(),
                SftpMenuAction::NewFolder,
            );
            push_sftp_act(
                &mut items,
                &mut actions,
                "New File…".to_string(),
                SftpMenuAction::NewFile,
            );
            push_sftp_act(&mut items, &mut actions, "Refresh".to_string(), SftpMenuAction::Refresh);

            items.push(NativeMenuItem::Separator);
            push_sftp_act(&mut items, &mut actions, "Delete…".to_string(), SftpMenuAction::Delete);
        } else {
            push_sftp_act(
                &mut items,
                &mut actions,
                "New Folder…".to_string(),
                SftpMenuAction::NewFolder,
            );
            push_sftp_act(
                &mut items,
                &mut actions,
                "New File…".to_string(),
                SftpMenuAction::NewFile,
            );
            items.push(NativeMenuItem::Separator);
            push_sftp_act(&mut items, &mut actions, "Refresh".to_string(), SftpMenuAction::Refresh);
        }

        let is_dark = self.theme.is_ui_dark();
        let entry_name_owned = entry_name;
        if let Some(menu_future) = native_menu::popup_context_menu(window, pos, is_dark, items, cx) {
            let task = cx.spawn_in(window, async move |weak, cx| {
                if let Some(chosen_id) = menu_future.await
                    && let Some(action) = actions.into_iter().nth(chosen_id)
                {
                    let _ = cx.update(|window, cx| {
                        if let Some(entity) = weak.upgrade() {
                            entity.update(cx, |this, cx| {
                                this.focused_pane = side;
                                match action {
                                    SftpMenuAction::Transfer => {
                                        if is_remote {
                                            let chosen: Vec<SftpEntry> = this
                                                .filtered_remote_entries()
                                                .into_iter()
                                                .filter(|e| this.remote_selected.contains(&e.name))
                                                .collect();
                                            this.enqueue_remote_entries_for_download(chosen, cx);
                                        } else {
                                            let paths: Vec<PathBuf> = this
                                                .filtered_local_entries()
                                                .into_iter()
                                                .filter(|e| this.local_selected.contains(&e.name))
                                                .map(|e| e.path)
                                                .collect();
                                            this.enqueue_local_paths_for_upload(paths, cx);
                                        }
                                    }
                                    SftpMenuAction::Open => {
                                        if let Some(name) = entry_name_owned.clone() {
                                            if entry_is_dir {
                                                if is_remote {
                                                    let next =
                                                        join_remote_path(&this.remote_path, &name);
                                                    this.navigate_remote(next, cx);
                                                } else {
                                                    let next = this.local_path.join(&name);
                                                    this.navigate_local(next, cx);
                                                }
                                            } else if is_remote {
                                                this.open_remote_file_in_os(
                                                    name, None, false, false, cx,
                                                );
                                            } else {
                                                let target = this.local_path.join(&name);
                                                native_menu::open_path_with_os(&target, None);
                                            }
                                        }
                                    }
                                    SftpMenuAction::OpenWith(app_path) => {
                                        if let Some(name) = entry_name_owned.clone() {
                                            if is_remote {
                                                this.open_remote_file_in_os(
                                                    name,
                                                    Some(app_path),
                                                    false,
                                                    false,
                                                    cx,
                                                );
                                            } else {
                                                let target = this.local_path.join(&name);
                                                native_menu::open_path_with_os(
                                                    &target,
                                                    Some(&app_path),
                                                );
                                            }
                                        }
                                    }
                                    SftpMenuAction::QuickLook => {
                                        if let Some(name) = entry_name_owned.clone() {
                                            if is_remote {
                                                this.open_remote_file_in_os(
                                                    name, None, true, false, cx,
                                                );
                                            } else {
                                                #[cfg(target_os = "macos")]
                                                {
                                                    let target = this.local_path.join(&name);
                                                    native_menu::quick_look_path(&target);
                                                }
                                            }
                                        }
                                    }
                                    SftpMenuAction::Rename => {
                                        if let Some(name) = entry_name_owned.clone() {
                                            let input = TextFieldState::with_text(name.clone());
                                            input.select_all();
                                            this.dialog = Some(ModalDialog::Rename {
                                                side,
                                                old_name: name,
                                                input,
                                            });
                                            this.dialog_error = None;
                                            this.active_field = ActiveTextField::DialogInput;
                                            this.focus_handle.focus(window, cx);
                                            cx.notify();
                                        }
                                    }
                                    SftpMenuAction::Chmod => {
                                        if let Some(name) = entry_name_owned.clone() {
                                            let cur_mode = this
                                                .remote_entries
                                                .iter()
                                                .find(|e| e.name == name)
                                                .map(|e| e.permissions & 0o7777)
                                                .unwrap_or(0o644);
                                            let input = TextFieldState::with_text(format!(
                                                "{cur_mode:04o}"
                                            ));
                                            input.select_all();
                                            let remote_path =
                                                join_remote_path(&this.remote_path, &name);
                                            this.dialog = Some(ModalDialog::Chmod {
                                                name,
                                                remote_path,
                                                mode: cur_mode,
                                                input,
                                            });
                                            this.dialog_error = None;
                                            this.active_field = ActiveTextField::DialogInput;
                                            this.focus_handle.focus(window, cx);
                                            cx.notify();
                                        }
                                    }
                                    SftpMenuAction::Reveal => {
                                        if let Some(name) = entry_name_owned.clone() {
                                            let target = this.local_path.join(&name);
                                            reveal_in_os_file_manager(&target);
                                        }
                                    }
                                    SftpMenuAction::CopyPath => {
                                        if let Some(name) = entry_name_owned.clone() {
                                            let full = if is_remote {
                                                join_remote_path(&this.remote_path, &name)
                                            } else {
                                                this.local_path.join(&name).display().to_string()
                                            };
                                            cx.write_to_clipboard(ClipboardItem::new_string(full));
                                        }
                                    }
                                    SftpMenuAction::NewFolder => {
                                        this.dialog = Some(ModalDialog::NewFolder {
                                            side,
                                            input: TextFieldState::new(),
                                        });
                                        this.dialog_error = None;
                                        this.active_field = ActiveTextField::DialogInput;
                                        this.focus_handle.focus(window, cx);
                                        cx.notify();
                                    }
                                    SftpMenuAction::NewFile => {
                                        this.dialog = Some(ModalDialog::NewFile {
                                            side,
                                            input: TextFieldState::new(),
                                        });
                                        this.dialog_error = None;
                                        this.active_field = ActiveTextField::DialogInput;
                                        this.focus_handle.focus(window, cx);
                                        cx.notify();
                                    }
                                    SftpMenuAction::Refresh => {
                                        if is_remote {
                                            let p = this.remote_path.clone();
                                            this.navigate_remote(p, cx);
                                        } else {
                                            this.refresh_local();
                                            cx.notify();
                                        }
                                    }
                                    SftpMenuAction::Delete => {
                                        let items: Vec<(String, bool, bool)> = if is_remote {
                                            this.remote_entries
                                                .iter()
                                                .filter(|e| this.remote_selected.contains(&e.name))
                                                .map(|e| (e.name.clone(), e.is_dir, e.is_symlink))
                                                .collect()
                                        } else {
                                            this.local_entries
                                                .iter()
                                                .filter(|e| this.local_selected.contains(&e.name))
                                                .map(|e| (e.name.clone(), e.is_dir, e.is_symlink))
                                                .collect()
                                        };
                                        if !items.is_empty() {
                                            this.dialog =
                                                Some(ModalDialog::ConfirmDelete { side, items });
                                            this.dialog_error = None;
                                            this.active_field = ActiveTextField::None;
                                            this.focus_handle.focus(window, cx);
                                            cx.notify();
                                        }
                                    }
                                }
                            });
                        }
                    });
                }
            });
            self._menu_task = Some(task);
        }
    }

    fn render_context_menu(
        &self,
        menu_state: ContextMenuState,
        _window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = self.theme.clone();
        let menu_w = 204.0_f32;
        let menu_pos = menu_state.pos;

        let hover_bg = theme.button_hover_bg;
        let text_primary = theme.text_primary;
        let sep_color = theme.modal_border();
        let danger_fg: Hsla = if theme.is_ui_dark() {
            rgb(0xfca5a5).into()
        } else {
            rgb(0xdc2626).into()
        };
        let danger_hover_bg: Hsla = if theme.is_ui_dark() {
            rgba(0xf8717124).into()
        } else {
            rgba(0xdc262618).into()
        };

        let menu_row = |id: &'static str, label: &str, danger: bool| {
            let label = label.to_string();
            div()
                .id(id)
                .px(px(9.0))
                .py(px(6.0))
                .rounded(px(5.0))
                .cursor_default()
                .text_size(px(12.0))
                .text_color(if danger { danger_fg } else { text_primary })
                .hover(move |h| {
                    if danger {
                        h.bg(danger_hover_bg).text_color(danger_fg)
                    } else {
                        h.bg(hover_bg).text_color(text_primary)
                    }
                })
                .child(label)
        };
        let sep = || div().h(px(1.0)).my(px(4.0)).mx(px(4.0)).bg(sep_color);

        let mut card = div()
            .id("sftp-ctx-menu")
            .occlude()
            .w(px(menu_w))
            .p(px(5.0))
            .rounded(px(8.0))
            .bg(theme.modal_bg())
            .border_1()
            .border_color(theme.modal_border())
            .shadow_lg()
            .flex()
            .flex_col()
            .gap(px(1.0))
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation());

        match menu_state.side {
            PaneSide::Remote => {
                if let Some(entry_name) = menu_state.entry_name {
                    let open_name = entry_name.clone();
                    let open_with_name = entry_name.clone();
                    let rename_name = entry_name.clone();
                    let chmod_name = entry_name.clone();
                    let copy_name = entry_name.clone();
                    let is_dir = menu_state.entry_is_dir;
                    let sel_count = self.remote_selected.len();
                    let quoted = truncate_menu_name(&entry_name, 30);
                    let dl_label = if sel_count > 1 {
                        format!("Download {sel_count} Items")
                    } else {
                        format!("Download \"{quoted}\"")
                    };

                    card = card
                        .child(
                            menu_row("sftp-ctx-dl", &dl_label, false).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.context_menu = None;
                                    let chosen: Vec<SftpEntry> = this
                                        .filtered_remote_entries()
                                        .into_iter()
                                        .filter(|e| this.remote_selected.contains(&e.name))
                                        .collect();
                                    this.enqueue_remote_entries_for_download(chosen, cx);
                                    cx.stop_propagation();
                                }),
                            ),
                        )
                        .child(sep())
                        .child(
                            menu_row(
                                "sftp-ctx-open",
                                if is_dir { "Open Folder" } else { "Open" },
                                false,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    this.context_menu = None;
                                    if is_dir {
                                        let next =
                                            join_remote_path(&this.remote_path, &open_name);
                                        this.navigate_remote(next, cx);
                                    } else {
                                        this.open_remote_file_in_os(
                                            open_name.clone(),
                                            None,
                                            false,
                                            false,
                                            cx,
                                        );
                                    }
                                    cx.stop_propagation();
                                }),
                            ),
                        );
                    if !is_dir {
                        card = card.child(
                            menu_row("sftp-ctx-open-with", "Open With…", false).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    this.context_menu = None;
                                    this.open_remote_file_in_os(
                                        open_with_name.clone(),
                                        None,
                                        false,
                                        true,
                                        cx,
                                    );
                                    cx.stop_propagation();
                                }),
                            ),
                        );
                    }
                    card = card
                        .child(sep())
                        .child(menu_row("sftp-ctx-rename", "Rename…", false).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, window, cx| {
                                this.context_menu = None;
                                let input = TextFieldState::with_text(rename_name.clone());
                                input.select_all();
                                this.dialog = Some(ModalDialog::Rename {
                                    side: PaneSide::Remote,
                                    old_name: rename_name.clone(),
                                    input,
                                });
                                this.dialog_error = None;
                                this.active_field = ActiveTextField::DialogInput;
                                this.focus_handle.focus(window, cx);
                                cx.notify();
                                cx.stop_propagation();
                            }),
                        ))
                        .child(
                            menu_row("sftp-ctx-chmod", "Permissions (chmod)…", false)
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, window, cx| {
                                        this.context_menu = None;
                                        let cur_mode = this
                                            .remote_entries
                                            .iter()
                                            .find(|e| e.name == chmod_name)
                                            .map(|e| e.permissions & 0o7777)
                                            .unwrap_or(0o644);
                                        let input = TextFieldState::with_text(format!(
                                            "{cur_mode:04o}"
                                        ));
                                        input.select_all();
                                        let remote_path =
                                            join_remote_path(&this.remote_path, &chmod_name);
                                        this.dialog = Some(ModalDialog::Chmod {
                                            name: chmod_name.clone(),
                                            remote_path,
                                            mode: cur_mode,
                                            input,
                                        });
                                        this.dialog_error = None;
                                        this.active_field = ActiveTextField::DialogInput;
                                        this.focus_handle.focus(window, cx);
                                        cx.notify();
                                        cx.stop_propagation();
                                    }),
                                ),
                        )
                        .child(
                            menu_row("sftp-ctx-copy-path", "Copy Remote Path", false)
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, _, cx| {
                                        this.context_menu = None;
                                        let full = join_remote_path(&this.remote_path, &copy_name);
                                        cx.write_to_clipboard(ClipboardItem::new_string(full));
                                        cx.notify();
                                        cx.stop_propagation();
                                    }),
                                ),
                        )
                        .child(sep())
                        .child(menu_row("sftp-ctx-mkdir", "New Folder…", false).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, window, cx| {
                                this.context_menu = None;
                                this.dialog = Some(ModalDialog::NewFolder {
                                    side: PaneSide::Remote,
                                    input: TextFieldState::new(),
                                });
                                this.dialog_error = None;
                                this.active_field = ActiveTextField::DialogInput;
                                this.focus_handle.focus(window, cx);
                                cx.notify();
                                cx.stop_propagation();
                            }),
                        ))
                        .child(menu_row("sftp-ctx-newfile", "New File…", false).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, window, cx| {
                                this.context_menu = None;
                                this.dialog = Some(ModalDialog::NewFile {
                                    side: PaneSide::Remote,
                                    input: TextFieldState::new(),
                                });
                                this.dialog_error = None;
                                this.active_field = ActiveTextField::DialogInput;
                                this.focus_handle.focus(window, cx);
                                cx.notify();
                                cx.stop_propagation();
                            }),
                        ))
                        .child(menu_row("sftp-ctx-refresh", "Refresh", false).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                this.context_menu = None;
                                let p = this.remote_path.clone();
                                this.navigate_remote(p, cx);
                                cx.stop_propagation();
                            }),
                        ))
                        .child(sep())
                        .child(menu_row("sftp-ctx-delete", "Delete…", true).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, window, cx| {
                                this.context_menu = None;
                                let items: Vec<(String, bool, bool)> = this
                                    .remote_entries
                                    .iter()
                                    .filter(|e| this.remote_selected.contains(&e.name))
                                    .map(|e| (e.name.clone(), e.is_dir, e.is_symlink))
                                    .collect();
                                if !items.is_empty() {
                                    this.dialog = Some(ModalDialog::ConfirmDelete {
                                        side: PaneSide::Remote,
                                        items,
                                    });
                                    this.dialog_error = None;
                                    this.active_field = ActiveTextField::None;
                                    this.focus_handle.focus(window, cx);
                                }
                                cx.notify();
                                cx.stop_propagation();
                            }),
                        ));
                } else {
                    card = card
                        .child(menu_row("sftp-ctx-mkdir-bg", "New Folder…", false).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, window, cx| {
                                this.context_menu = None;
                                this.dialog = Some(ModalDialog::NewFolder {
                                    side: PaneSide::Remote,
                                    input: TextFieldState::new(),
                                });
                                this.dialog_error = None;
                                this.active_field = ActiveTextField::DialogInput;
                                this.focus_handle.focus(window, cx);
                                cx.notify();
                                cx.stop_propagation();
                            }),
                        ))
                        .child(menu_row("sftp-ctx-newfile-bg", "New File…", false).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, window, cx| {
                                this.context_menu = None;
                                this.dialog = Some(ModalDialog::NewFile {
                                    side: PaneSide::Remote,
                                    input: TextFieldState::new(),
                                });
                                this.dialog_error = None;
                                this.active_field = ActiveTextField::DialogInput;
                                this.focus_handle.focus(window, cx);
                                cx.notify();
                                cx.stop_propagation();
                            }),
                        ))
                        .child(sep())
                        .child(menu_row("sftp-ctx-refresh-bg", "Refresh", false).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                this.context_menu = None;
                                let p = this.remote_path.clone();
                                this.navigate_remote(p, cx);
                                cx.stop_propagation();
                            }),
                        ));
                }
            }
            PaneSide::Local => {
                if let Some(entry_name) = menu_state.entry_name {
                    let open_name = entry_name.clone();
                    let open_with_name = entry_name.clone();
                    let rename_name = entry_name.clone();
                    let copy_name = entry_name.clone();
                    let reveal_name = entry_name.clone();
                    let is_dir = menu_state.entry_is_dir;
                    let sel_count = self.local_selected.len();
                    let quoted = truncate_menu_name(&entry_name, 30);
                    let ul_label = if sel_count > 1 {
                        format!("Upload {sel_count} Items")
                    } else {
                        format!("Upload \"{quoted}\"")
                    };

                    card = card
                        .child(
                            menu_row("sftp-ctx-ul", &ul_label, false).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.context_menu = None;
                                    let paths: Vec<PathBuf> = this
                                        .filtered_local_entries()
                                        .into_iter()
                                        .filter(|e| this.local_selected.contains(&e.name))
                                        .map(|e| e.path)
                                        .collect();
                                    this.enqueue_local_paths_for_upload(paths, cx);
                                    cx.stop_propagation();
                                }),
                            ),
                        )
                        .child(sep())
                        .child(
                            menu_row(
                                "sftp-ctx-l-open",
                                if is_dir { "Open Folder" } else { "Open" },
                                false,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    this.context_menu = None;
                                    let target = this.local_path.join(&open_name);
                                    if is_dir {
                                        this.navigate_local(target, cx);
                                    } else {
                                        native_menu::open_path_with_os(&target, None);
                                    }
                                    cx.stop_propagation();
                                }),
                            ),
                        );
                    if !is_dir {
                        card = card.child(
                            menu_row("sftp-ctx-l-open-with", "Open With…", false).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    this.context_menu = None;
                                    let target = this.local_path.join(&open_with_name);
                                    #[cfg(windows)]
                                    native_menu::open_with_dialog_windows(&target);
                                    #[cfg(not(windows))]
                                    native_menu::open_path_with_os(&target, None);
                                    cx.stop_propagation();
                                }),
                            ),
                        );
                    }
                    card = card
                        .child(sep())
                        .child(menu_row("sftp-ctx-l-rename", "Rename…", false).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, window, cx| {
                                this.context_menu = None;
                                let input = TextFieldState::with_text(rename_name.clone());
                                input.select_all();
                                this.dialog = Some(ModalDialog::Rename {
                                    side: PaneSide::Local,
                                    old_name: rename_name.clone(),
                                    input,
                                });
                                this.dialog_error = None;
                                this.active_field = ActiveTextField::DialogInput;
                                this.focus_handle.focus(window, cx);
                                cx.notify();
                                cx.stop_propagation();
                            }),
                        ))
                        .child(
                            menu_row(
                                "sftp-ctx-l-reveal",
                                if cfg!(target_os = "macos") {
                                    "Reveal in Finder"
                                } else if cfg!(windows) {
                                    "Reveal in Explorer"
                                } else {
                                    "Open Containing Folder"
                                },
                                false,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    this.context_menu = None;
                                    let target = this.local_path.join(&reveal_name);
                                    reveal_in_os_file_manager(&target);
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            ),
                        )
                        .child(
                            menu_row("sftp-ctx-l-copy-path", "Copy Local Path", false)
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, _, cx| {
                                        this.context_menu = None;
                                        let full =
                                            this.local_path.join(&copy_name).display().to_string();
                                        cx.write_to_clipboard(ClipboardItem::new_string(full));
                                        cx.notify();
                                        cx.stop_propagation();
                                    }),
                                ),
                        )
                        .child(sep())
                        .child(menu_row("sftp-ctx-l-mkdir", "New Folder…", false).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, window, cx| {
                                this.context_menu = None;
                                this.dialog = Some(ModalDialog::NewFolder {
                                    side: PaneSide::Local,
                                    input: TextFieldState::new(),
                                });
                                this.dialog_error = None;
                                this.active_field = ActiveTextField::DialogInput;
                                this.focus_handle.focus(window, cx);
                                cx.notify();
                                cx.stop_propagation();
                            }),
                        ))
                        .child(menu_row("sftp-ctx-l-newfile", "New File…", false).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, window, cx| {
                                this.context_menu = None;
                                this.dialog = Some(ModalDialog::NewFile {
                                    side: PaneSide::Local,
                                    input: TextFieldState::new(),
                                });
                                this.dialog_error = None;
                                this.active_field = ActiveTextField::DialogInput;
                                this.focus_handle.focus(window, cx);
                                cx.notify();
                                cx.stop_propagation();
                            }),
                        ))
                        .child(menu_row("sftp-ctx-l-refresh", "Refresh", false).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                this.context_menu = None;
                                this.refresh_local();
                                cx.notify();
                                cx.stop_propagation();
                            }),
                        ))
                        .child(sep())
                        .child(menu_row("sftp-ctx-l-delete", "Delete…", true).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, window, cx| {
                                this.context_menu = None;
                                let items: Vec<(String, bool, bool)> = this
                                    .local_entries
                                    .iter()
                                    .filter(|e| this.local_selected.contains(&e.name))
                                    .map(|e| (e.name.clone(), e.is_dir, e.is_symlink))
                                    .collect();
                                if !items.is_empty() {
                                    this.dialog = Some(ModalDialog::ConfirmDelete {
                                        side: PaneSide::Local,
                                        items,
                                    });
                                    this.dialog_error = None;
                                    this.active_field = ActiveTextField::None;
                                    this.focus_handle.focus(window, cx);
                                }
                                cx.notify();
                                cx.stop_propagation();
                            }),
                        ));
                } else {
                    card = card
                        .child(
                            menu_row("sftp-ctx-l-mkdir-bg", "New Folder…", false).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, window, cx| {
                                    this.context_menu = None;
                                    this.dialog = Some(ModalDialog::NewFolder {
                                        side: PaneSide::Local,
                                        input: TextFieldState::new(),
                                    });
                                    this.dialog_error = None;
                                    this.active_field = ActiveTextField::DialogInput;
                                    this.focus_handle.focus(window, cx);
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            ),
                        )
                        .child(
                            menu_row("sftp-ctx-l-newfile-bg", "New File…", false).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, window, cx| {
                                    this.context_menu = None;
                                    this.dialog = Some(ModalDialog::NewFile {
                                        side: PaneSide::Local,
                                        input: TextFieldState::new(),
                                    });
                                    this.dialog_error = None;
                                    this.active_field = ActiveTextField::DialogInput;
                                    this.focus_handle.focus(window, cx);
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            ),
                        )
                        .child(sep())
                        .child(
                            menu_row("sftp-ctx-l-refresh-bg", "Refresh", false).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.context_menu = None;
                                    this.refresh_local();
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            ),
                        );
                }
            }
        }

        div()
            .id("sftp-ctx-backdrop")
            .absolute()
            .inset_0()
            .cursor_default()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.context_menu = None;
                    cx.notify();
                    cx.stop_propagation();
                }),
            )
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(|this, _, _, cx| {
                    this.context_menu = None;
                    cx.notify();
                    cx.stop_propagation();
                }),
            )
            // Anchor in window coordinates so the menu opens right at the cursor regardless of
            // the top tab bar or left sidebar, and automatically stays inside window bounds.
            .child(
                anchored()
                    .position(menu_pos)
                    .snap_to_window_with_margin(px(8.0))
                    .child(card),
            )
            .into_any_element()
    }

    fn render_path_menu(&self, state: PathMenuState, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme.clone();
        let is_dark = theme.is_ui_dark();
        let side = state.side;
        let is_remote = side == PaneSide::Remote;
        let hover_bg = theme.button_hover_bg;
        let text_primary = theme.text_primary;
        let sep_color = theme.modal_border();

        let mut card = div()
            .id("sftp-path-menu")
            .occlude()
            .min_w(px(210.0))
            .max_w(px(300.0))
            .p(px(5.0))
            .rounded(px(8.0))
            .bg(theme.modal_bg())
            .border_1()
            .border_color(theme.modal_border())
            .shadow_lg()
            .flex()
            .flex_col()
            .gap(px(1.0))
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation());

        if is_remote {
            let (_, ancestors) =
                build_remote_breadcrumbs(&self.remote_path, self.remote_home.as_deref());
            for (idx, (label, target_path)) in ancestors.iter().enumerate() {
                let is_current = idx == 0;
                let nav_target = target_path.clone();
                card = card.child(
                    div()
                        .id(("sftp-pm-r", idx))
                        .px(px(8.0))
                        .py(px(5.0))
                        .rounded(px(5.0))
                        .cursor_pointer()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .hover(move |h| h.bg(hover_bg))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, window, cx| {
                                this.path_menu = None;
                                this.focused_pane = PaneSide::Remote;
                                if !is_current {
                                    this.navigate_remote(nav_target.clone(), cx);
                                } else {
                                    cx.notify();
                                }
                                this.focus_handle.focus(window, cx);
                                cx.stop_propagation();
                            }),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(7.0))
                                .min_w_0()
                                .child(render_entry_icon(label, true, false, is_dark, false))
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .when(is_current, |d| d.font_weight(FontWeight::SEMIBOLD))
                                        .text_color(if is_current {
                                            theme.accent
                                        } else {
                                            text_primary
                                        })
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_ellipsis()
                                        .child(sanitize_terminal_text(label)),
                                ),
                        )
                        .when(is_current, |r| {
                            r.child(
                                div()
                                    .flex_none()
                                    .text_size(px(11.0))
                                    .text_color(theme.accent)
                                    .child("✓"),
                            )
                        }),
                );
            }
            if let Some(home) = &self.remote_home
                && !ancestors.iter().any(|(_, p)| p == home)
            {
                let home_target = home.clone();
                let home_label = home
                    .rsplit('/')
                    .find(|s| !s.is_empty())
                    .unwrap_or("~")
                    .to_string();
                card = card
                    .child(div().h(px(1.0)).my(px(4.0)).mx(px(4.0)).bg(sep_color))
                    .child(
                        div()
                            .id("sftp-pm-r-home")
                            .px(px(8.0))
                            .py(px(5.0))
                            .rounded(px(5.0))
                            .cursor_pointer()
                            .flex()
                            .items_center()
                            .gap(px(7.0))
                            .hover(move |h| h.bg(hover_bg))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, window, cx| {
                                    this.path_menu = None;
                                    this.focused_pane = PaneSide::Remote;
                                    this.navigate_remote(home_target.clone(), cx);
                                    this.focus_handle.focus(window, cx);
                                    cx.stop_propagation();
                                }),
                            )
                            .child(render_entry_icon(&home_label, true, false, is_dark, false))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(text_primary)
                                    .child(format!("Home ({})", sanitize_terminal_text(&home_label))),
                            ),
                    );
            }
        } else {
            let local_home = dirs::home_dir();
            let (_, ancestors) = build_local_breadcrumbs(&self.local_path, local_home.as_deref());
            for (idx, (label, target_path)) in ancestors.iter().enumerate() {
                let is_current = idx == 0;
                let nav_target = target_path.clone();
                card = card.child(
                    div()
                        .id(("sftp-pm-l", idx))
                        .px(px(8.0))
                        .py(px(5.0))
                        .rounded(px(5.0))
                        .cursor_pointer()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .hover(move |h| h.bg(hover_bg))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, window, cx| {
                                this.path_menu = None;
                                this.focused_pane = PaneSide::Local;
                                if !is_current {
                                    this.navigate_local(nav_target.clone(), cx);
                                } else {
                                    cx.notify();
                                }
                                this.focus_handle.focus(window, cx);
                                cx.stop_propagation();
                            }),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(7.0))
                                .min_w_0()
                                .child(render_entry_icon(label, true, false, is_dark, false))
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .when(is_current, |d| d.font_weight(FontWeight::SEMIBOLD))
                                        .text_color(if is_current {
                                            theme.accent
                                        } else {
                                            text_primary
                                        })
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_ellipsis()
                                        .child(sanitize_terminal_text(label)),
                                ),
                        )
                        .when(is_current, |r| {
                            r.child(
                                div()
                                    .flex_none()
                                    .text_size(px(11.0))
                                    .text_color(theme.accent)
                                    .child("✓"),
                            )
                        }),
                );
            }

            // Quick local places (Home / Desktop / Downloads) not already in current chain.
            let mut shortcuts: Vec<(&'static str, PathBuf)> = Vec::new();
            if let Some(home) = local_home
                && !ancestors.iter().any(|(_, p)| p == &home)
            {
                shortcuts.push(("Home", home));
            }
            if let Some(desktop) = dirs::desktop_dir()
                && desktop.is_dir()
                && desktop != self.local_path
            {
                shortcuts.push(("Desktop", desktop));
            }
            if let Some(dl) = dirs::download_dir()
                && dl.is_dir()
                && dl != self.local_path
            {
                shortcuts.push(("Downloads", dl));
            }
            if !shortcuts.is_empty() {
                card = card.child(div().h(px(1.0)).my(px(4.0)).mx(px(4.0)).bg(sep_color));
                for (s_idx, (label, path)) in shortcuts.into_iter().enumerate() {
                    card = card.child(
                        div()
                            .id(("sftp-pm-l-shortcut", s_idx))
                            .px(px(8.0))
                            .py(px(5.0))
                            .rounded(px(5.0))
                            .cursor_pointer()
                            .flex()
                            .items_center()
                            .gap(px(7.0))
                            .hover(move |h| h.bg(hover_bg))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, window, cx| {
                                    this.path_menu = None;
                                    this.focused_pane = PaneSide::Local;
                                    this.navigate_local(path.clone(), cx);
                                    this.focus_handle.focus(window, cx);
                                    cx.stop_propagation();
                                }),
                            )
                            .child(render_entry_icon(label, true, false, is_dark, false))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(text_primary)
                                    .child(label),
                            ),
                    );
                }
            }
        }

        // Always offer inline path editing at the bottom of the dropdown.
        card = card
            .child(div().h(px(1.0)).my(px(4.0)).mx(px(4.0)).bg(sep_color))
            .child(
                div()
                    .id("sftp-pm-edit")
                    .px(px(8.0))
                    .py(px(5.0))
                    .rounded(px(5.0))
                    .cursor_pointer()
                    .flex()
                    .items_center()
                    .justify_between()
                    .hover(move |h| h.bg(hover_bg))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, window, cx| {
                            this.path_menu = None;
                            this.focused_pane = side;
                            if is_remote {
                                this.remote_path_buf.set_text(this.remote_path.clone());
                                this.remote_path_buf.select_all();
                                this.remote_path_editing = true;
                                this.active_field = ActiveTextField::RemotePath;
                            } else {
                                this.local_path_buf
                                    .set_text(this.local_path.display().to_string());
                                this.local_path_buf.select_all();
                                this.local_path_editing = true;
                                this.active_field = ActiveTextField::LocalPath;
                            }
                            this.focus_handle.focus(window, cx);
                            cx.notify();
                            cx.stop_propagation();
                        }),
                    )
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(text_primary)
                            .child("Edit Path…"),
                    )
                    .child(
                        div()
                            .text_size(px(10.5))
                            .text_color(theme.text_muted)
                            .child(if cfg!(target_os = "macos") {
                                "⌘L"
                            } else {
                                "Ctrl+L"
                            }),
                    ),
            );

        div()
            .id("sftp-path-menu-backdrop")
            .absolute()
            .inset_0()
            .cursor_default()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.path_menu = None;
                    cx.notify();
                    cx.stop_propagation();
                }),
            )
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(|this, _, _, cx| {
                    this.path_menu = None;
                    cx.notify();
                    cx.stop_propagation();
                }),
            )
            .child(
                anchored()
                    .position(state.pos)
                    .snap_to_window_with_margin(px(8.0))
                    .child(card),
            )
            .into_any_element()
    }

    fn render_dialog(&self, dialog: ModalDialog, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme.clone();
        let weak = cx.entity().downgrade();
        let dialog_err = self.dialog_error.clone();
        let active = self.active_field == ActiveTextField::DialogInput;

        let inner: AnyElement = match dialog {
            ModalDialog::NewFolder { side, input } => {
                let loc = if side == PaneSide::Remote {
                    "Remote"
                } else {
                    "Local"
                };
                self.dialog_shell(
                    format!("New {loc} Folder"),
                    "Enter a folder name.",
                    Some(render_text_field(
                        "sftp-dialog-input",
                        &input,
                        "Folder name",
                        active,
                        self.dialog_input_style(&theme),
                        move |window, cx| {
                            if let Some(e) = weak.upgrade() {
                                e.update(cx, |this, cx| {
                                    this.active_field = ActiveTextField::DialogInput;
                                    this.focus_handle.focus(window, cx);
                                    cx.notify();
                                });
                            }
                        },
                    )),
                    dialog_err,
                    "Create Folder",
                    false,
                    cx,
                )
            }
            ModalDialog::NewFile { side, input } => {
                let loc = if side == PaneSide::Remote {
                    "Remote"
                } else {
                    "Local"
                };
                self.dialog_shell(
                    format!("New {loc} File"),
                    "Enter a filename.",
                    Some(render_text_field(
                        "sftp-dialog-input",
                        &input,
                        "filename.txt",
                        active,
                        self.dialog_input_style(&theme),
                        move |window, cx| {
                            if let Some(e) = weak.upgrade() {
                                e.update(cx, |this, cx| {
                                    this.active_field = ActiveTextField::DialogInput;
                                    this.focus_handle.focus(window, cx);
                                    cx.notify();
                                });
                            }
                        },
                    )),
                    dialog_err,
                    "Create File",
                    false,
                    cx,
                )
            }
            ModalDialog::Rename {
                side,
                old_name,
                input,
            } => {
                let loc = if side == PaneSide::Remote {
                    "Remote"
                } else {
                    "Local"
                };
                self.dialog_shell(
                    format!("Rename {loc} Entry"),
                    format!("Renaming {}", sanitize_terminal_text(&old_name)),
                    Some(render_text_field(
                        "sftp-dialog-input",
                        &input,
                        "New name",
                        active,
                        self.dialog_input_style(&theme),
                        move |window, cx| {
                            if let Some(e) = weak.upgrade() {
                                e.update(cx, |this, cx| {
                                    this.active_field = ActiveTextField::DialogInput;
                                    this.focus_handle.focus(window, cx);
                                    cx.notify();
                                });
                            }
                        },
                    )),
                    dialog_err,
                    "Rename",
                    false,
                    cx,
                )
            }
            ModalDialog::Chmod {
                name, mode, input, ..
            } => {
                let bit_btn = |label: &'static str, bit: u32| {
                    let on = (mode & bit) != 0;
                    div()
                        .id(SharedString::from(format!("sftp-chmod-{bit:o}")))
                        .w(px(28.0))
                        .h(px(26.0))
                        .rounded(px(5.0))
                        .border_1()
                        .border_color(if on { theme.accent } else { theme.modal_border() })
                        .bg(if on {
                            theme.accent.opacity(0.22)
                        } else {
                            theme.modal_input_bg()
                        })
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_size(px(11.0))
                        .text_color(if on {
                            theme.accent
                        } else {
                            theme.text_muted
                        })
                        .cursor_pointer()
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, _, cx| {
                                if let Some(ModalDialog::Chmod { mode, input, .. }) =
                                    &mut this.dialog
                                {
                                    *mode ^= bit;
                                    input.set_text(format!("{:04o}", *mode));
                                }
                                cx.notify();
                                cx.stop_propagation();
                            }),
                        )
                        .child(label)
                };

                let perms_grid = div()
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_secondary)
                                    .child("Owner"),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap(px(4.0))
                                    .child(bit_btn("R", 0o400))
                                    .child(bit_btn("W", 0o200))
                                    .child(bit_btn("X", 0o100)),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_secondary)
                                    .child("Group"),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap(px(4.0))
                                    .child(bit_btn("R", 0o040))
                                    .child(bit_btn("W", 0o020))
                                    .child(bit_btn("X", 0o010)),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_secondary)
                                    .child("Other"),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap(px(4.0))
                                    .child(bit_btn("R", 0o004))
                                    .child(bit_btn("W", 0o002))
                                    .child(bit_btn("X", 0o001)),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(10.0))
                            .pt(px(4.0))
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_secondary)
                                    .child(format!("Octal ({})", format_unix_mode(mode))),
                            )
                            .child(div().w(px(96.0)).child(render_text_field(
                                "sftp-chmod-octal",
                                &input,
                                "0755",
                                active,
                                self.dialog_input_style(&theme),
                                move |window, cx| {
                                    if let Some(e) = weak.upgrade() {
                                        e.update(cx, |this, cx| {
                                            this.active_field = ActiveTextField::DialogInput;
                                            this.focus_handle.focus(window, cx);
                                            cx.notify();
                                        });
                                    }
                                },
                            ))),
                    )
                    .into_any_element();

                self.dialog_shell(
                    "Change Permissions".to_string(),
                    sanitize_terminal_text(&name),
                    Some(perms_grid),
                    dialog_err,
                    "Apply chmod",
                    false,
                    cx,
                )
            }
            ModalDialog::ConfirmDelete { side, items } => {
                let loc = if side == PaneSide::Remote {
                    "remote"
                } else {
                    "local"
                };
                let has_dir = items.iter().any(|(_, is_dir, is_link)| *is_dir && !*is_link);
                let desc = if items.len() == 1 {
                    let (name, is_dir, is_link) = &items[0];
                    if *is_dir && !*is_link {
                        format!(
                            "Permanently delete {loc} folder `{}` and all of its contents? This cannot be undone.",
                            sanitize_terminal_text(name)
                        )
                    } else {
                        format!(
                            "Permanently delete {loc} item `{}`? This cannot be undone.",
                            sanitize_terminal_text(name)
                        )
                    }
                } else if has_dir {
                    format!(
                        "Permanently delete {} {loc} items (including folders and their contents)? This cannot be undone.",
                        items.len()
                    )
                } else {
                    format!(
                        "Permanently delete {} {loc} items? This cannot be undone.",
                        items.len()
                    )
                };
                self.dialog_shell(
                    "Confirm Delete".to_string(),
                    desc,
                    None,
                    dialog_err,
                    "Delete",
                    true,
                    cx,
                )
            }
        };

        div()
            .id("sftp-dialog-backdrop")
            .occlude()
            .absolute()
            .inset_0()
            .bg(rgba(0x00000088))
            .flex()
            .items_center()
            .justify_center()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.dialog = None;
                    this.dialog_error = None;
                    this.active_field = ActiveTextField::None;
                    cx.notify();
                    cx.stop_propagation();
                }),
            )
            .child(inner)
            .into_any_element()
    }

    #[allow(clippy::too_many_arguments)]
    fn dialog_shell(
        &self,
        title: String,
        subtitle: impl Into<String>,
        body: Option<AnyElement>,
        error: Option<String>,
        submit_label: &'static str,
        danger: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = self.theme.clone();
        div()
            .id("sftp-dialog-card")
            .w(px(400.0))
            .p(px(18.0))
            .rounded(px(10.0))
            .bg(theme.modal_bg())
            .border_1()
            .border_color(theme.modal_border())
            .shadow_lg()
            .flex()
            .flex_col()
            .gap(px(12.0))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, window, cx| {
                    this.focus_handle.focus(window, cx);
                    cx.stop_propagation();
                }),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .child(
                        div()
                            .text_size(px(14.0))
                            .text_color(theme.text_primary)
                            .child(title),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(theme.text_muted)
                            .child(subtitle.into()),
                    ),
            )
            .when_some(body, |card, el| card.child(el))
            .when_some(error, |card, err| {
                card.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(rgb(0xe06c75))
                        .child(err),
                )
            })
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_end()
                    .gap(px(8.0))
                    .pt(px(2.0))
                    .child(
                        div()
                            .id("sftp-dialog-cancel")
                            .px(px(12.0))
                            .h(px(30.0))
                            .rounded(px(6.0))
                            .bg(theme.tab_hover_bg)
                            .flex()
                            .items_center()
                            .text_size(px(12.0))
                            .text_color(theme.text_secondary)
                            .cursor_pointer()
                            .hover(|h| h.bg(theme.button_hover_bg))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.dialog = None;
                                    this.dialog_error = None;
                                    this.active_field = ActiveTextField::None;
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            )
                            .child("Cancel"),
                    )
                    .child(
                        div()
                            .id("sftp-dialog-submit")
                            .px(px(14.0))
                            .h(px(30.0))
                            .rounded(px(6.0))
                            .bg(if danger {
                                Hsla::from(rgb(0xe06c75))
                            } else {
                                theme.accent
                            })
                            .flex()
                            .items_center()
                            .text_size(px(12.0))
                            .text_color(if danger {
                                Hsla::from(rgb(0x0b0e14))
                            } else {
                                theme.accent_fg
                            })
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.submit_dialog(cx);
                                    cx.stop_propagation();
                                }),
                            )
                            .child(submit_label),
                    ),
            )
            .into_any_element()
    }

    fn render_conflict_modal(&self, info: ConflictInfo, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme.clone();
        let apply_all = self.conflict_apply_all;
        let item_id = info.item_id;
        let src_label = match info.direction {
            TransferDirection::Upload => "Local source",
            TransferDirection::Download => "Remote source",
        };
        let dst_label = match info.direction {
            TransferDirection::Upload => "Existing remote",
            TransferDirection::Download => "Existing local",
        };
        let src_size = info
            .source_size
            .map(format_bytes)
            .unwrap_or_else(|| "unknown".to_string());
        let dst_size = info
            .dest_size
            .map(format_bytes)
            .unwrap_or_else(|| "unknown".to_string());

        let action_btn = |id: &'static str,
                          label: &'static str,
                          policy: TransferConflictPolicy,
                          primary: bool| {
            div()
                .id(id)
                .px(px(12.0))
                .h(px(30.0))
                .rounded(px(6.0))
                .bg(if primary {
                    theme.accent
                } else {
                    theme.tab_hover_bg
                })
                .flex()
                .items_center()
                .text_size(px(12.0))
                .text_color(if primary {
                    theme.accent_fg
                } else {
                    theme.text_primary
                })
                .cursor_pointer()
                .hover(|h| {
                    if primary {
                        h.opacity(0.9)
                    } else {
                        h.bg(theme.button_hover_bg)
                    }
                })
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        this.apply_conflict_decision(item_id, policy, this.conflict_apply_all, cx);
                        cx.stop_propagation();
                    }),
                )
                .child(label)
        };

        div()
            .id("sftp-conflict-backdrop")
            .occlude()
            .absolute()
            .inset_0()
            .bg(rgba(0x00000088))
            .flex()
            .items_center()
            .justify_center()
            .child(
                div()
                    .id("sftp-conflict-card")
                    .w(px(440.0))
                    .p(px(18.0))
                    .rounded(px(10.0))
                    .bg(theme.modal_bg())
                    .border_1()
                    .border_color(theme.modal_border())
                    .shadow_lg()
                    .flex()
                    .flex_col()
                    .gap(px(12.0))
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(4.0))
                            .child(
                                div()
                                    .text_size(px(14.0))
                                    .text_color(theme.text_primary)
                                    .child("Destination File Already Exists"),
                            )
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_secondary)
                                    .child(sanitize_terminal_text(&info.file_name)),
                            ),
                    )
                    .child(
                        div()
                            .p(px(10.0))
                            .rounded(px(6.0))
                            .bg(theme.modal_card_bg())
                            .border_1()
                            .border_color(theme.modal_border())
                            .flex()
                            .flex_col()
                            .gap(px(4.0))
                            .text_size(px(11.5))
                            .child(
                                div()
                                    .flex()
                                    .justify_between()
                                    .child(div().text_color(theme.text_muted).child(src_label))
                                    .child(div().text_color(theme.text_primary).child(src_size)),
                            )
                            .child(
                                div()
                                    .flex()
                                    .justify_between()
                                    .child(div().text_color(theme.text_muted).child(dst_label))
                                    .child(div().text_color(theme.text_primary).child(dst_size)),
                            ),
                    )
                    .child(
                        div()
                            .id("sftp-conflict-apply-all")
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.conflict_apply_all = !this.conflict_apply_all;
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            )
                            .child(
                                div()
                                    .w(px(14.0))
                                    .h(px(14.0))
                                    .rounded(px(3.5))
                                    .border_1()
                                    .border_color(if apply_all {
                                        theme.accent
                                    } else {
                                        theme.tab_border
                                    })
                                    .bg(if apply_all {
                                        theme.accent
                                    } else {
                                        theme.chrome_bg
                                    })
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .text_size(px(10.0))
                                    .text_color(theme.accent_fg)
                                    .when(apply_all, |b| b.child("✓")),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_secondary)
                                    .child("Apply choice to all remaining conflicts in queue"),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_end()
                            .gap(px(8.0))
                            .pt(px(2.0))
                            .child(action_btn(
                                "sftp-conflict-skip",
                                "Skip",
                                TransferConflictPolicy::Skip,
                                false,
                            ))
                            .child(action_btn(
                                "sftp-conflict-rename",
                                "Keep Both",
                                TransferConflictPolicy::Rename,
                                false,
                            ))
                            .when(info.can_resume, |row| {
                                row.child(action_btn(
                                    "sftp-conflict-resume",
                                    "Resume",
                                    TransferConflictPolicy::Resume,
                                    true,
                                ))
                            })
                            .child(action_btn(
                                "sftp-conflict-overwrite",
                                "Overwrite",
                                TransferConflictPolicy::Overwrite,
                                !info.can_resume,
                            )),
                    ),
            )
            .into_any_element()
    }

    fn dialog_input_style(&self, theme: &Theme) -> TextFieldStyle {
        TextFieldStyle {
            font_family: self.ui_font_family.clone(),
            font_size: px(12.5),
            height: px(34.0),
            padding_x: px(10.0),
            radius: px(6.0),
            bg: theme.modal_input_bg(),
            border: theme.modal_border(),
            focused_border: theme.accent,
            text_color: theme.text_primary,
            placeholder_color: theme.text_muted,
            caret_color: theme.accent,
            selection_bg: theme.accent.opacity(0.32),
            masked: false,
        }
    }
}

impl Render for SftpBrowserView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.needs_initial_focus {
            self.needs_initial_focus = false;
            self.focus_handle.focus(window, cx);
        }
        self.ensure_filtered_views_fresh();

        let theme = self.theme.clone();
        let active_transfers = self.active_transfer_count();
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
                            .child(
                                tool_btn(
                                    "sftp-queue-toggle",
                                    if active_transfers > 0 {
                                        format!("↑↓ Queue ({active_transfers})")
                                    } else {
                                        "↑↓ Queue".to_string()
                                    },
                                    self.dock_open && self.dock_tab == DockTab::Queue,
                                )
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
                                ),
                            )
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

type CrumbList<T> = Vec<(String, T)>;

/// Build `(visible_breadcrumbs, full_ancestors_leaf_first)` for a POSIX remote path.
/// When inside `home` (e.g. `/home/forge/app/storage` with home `/home/forge`), the visible
/// breadcrumb bar starts cleanly at the home folder (`forge › app › storage`) while
/// `full_ancestors` preserves the entire chain all the way up to `/` for the dropdown menu.
fn build_remote_breadcrumbs(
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
fn build_local_breadcrumbs(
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

fn current_hms() -> String {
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

fn collect_local_tree(
    dir: &Path,
    rel_prefix: &[String],
    depth: usize,
    out: &mut Vec<(PathBuf, Vec<String>, u64)>,
) {
    if depth > MAX_LOCAL_WALK_DEPTH || out.len() >= MAX_LOCAL_WALK_ENTRIES {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        if out.len() >= MAX_LOCAL_WALK_ENTRIES {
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
            collect_local_tree(&path, &rel, depth + 1, out);
        } else if lmeta.is_file() {
            out.push((path, rel, lmeta.len()));
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileIconKind {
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

fn classify_file_icon(name: &str) -> FileIconKind {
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

/// Crisp 16x16 vector-style folder and file-type icons for SFTP file lists.
fn render_entry_icon(
    name: &str,
    is_dir: bool,
    is_symlink: bool,
    is_dark: bool,
    on_accent_bg: bool,
) -> AnyElement {
    let symlink_badge = || {
        div()
            .absolute()
            .right(px(0.0))
            .bottom(px(0.0))
            .w(px(7.0))
            .h(px(7.0))
            .rounded(px(2.0))
            .bg(if is_dark { rgb(0x1f2937) } else { rgb(0xffffff) })
            .border_1()
            .border_color(if is_dark { rgb(0x64748b) } else { rgb(0x9ca3af) })
            .flex()
            .items_center()
            .justify_center()
            .text_size(px(6.5))
            .text_color(if is_dark { rgb(0xe2e8f0) } else { rgb(0x111827) })
            .child("↗")
    };

    if is_dir {
        let tab_bg = if on_accent_bg {
            rgb(0xdbeafe)
        } else if is_dark {
            rgb(0x3b82f6)
        } else {
            rgb(0x4ba3ee)
        };
        let body_bg = if on_accent_bg {
            rgb(0x93c5fd)
        } else if is_dark {
            rgb(0x60a5fa)
        } else {
            rgb(0x69bdf9)
        };
        let body_border = if on_accent_bg {
            rgb(0xeff6ff)
        } else if is_dark {
            rgb(0x3b82f6)
        } else {
            rgb(0x479ae4)
        };

        return div()
            .flex_none()
            .relative()
            .w(px(16.0))
            .h(px(15.0))
            .flex()
            .flex_col()
            .justify_center()
            .child(
                div()
                    .w(px(6.5))
                    .h(px(2.5))
                    .ml(px(1.0))
                    .rounded_t(px(1.5))
                    .bg(tab_bg),
            )
            .child(
                div()
                    .w(px(14.5))
                    .h(px(10.0))
                    .ml(px(0.5))
                    .rounded(px(2.0))
                    .bg(body_bg)
                    .border_1()
                    .border_color(body_border),
            )
            .when(is_symlink, |el| el.child(symlink_badge()))
            .into_any_element();
    }

    let kind = classify_file_icon(name);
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

    let (accent_bar, body_graphic): (Hsla, AnyElement) = match kind {
        FileIconKind::Spreadsheet => {
            let green: Hsla = if is_dark {
                rgb(0x22c55e).into()
            } else {
                rgb(0x16a34a).into()
            };
            let grid = div()
                .flex()
                .flex_col()
                .gap(px(1.5))
                .px(px(2.0))
                .child(
                    div()
                        .flex()
                        .gap(px(1.5))
                        .child(div().w(px(3.5)).h(px(2.0)).bg(green))
                        .child(div().w(px(3.5)).h(px(2.0)).bg(green.opacity(0.55))),
                )
                .child(
                    div()
                        .flex()
                        .gap(px(1.5))
                        .child(div().w(px(3.5)).h(px(2.0)).bg(green.opacity(0.75)))
                        .child(div().w(px(3.5)).h(px(2.0)).bg(green.opacity(0.4))),
                )
                .into_any_element();
            (green, grid)
        }
        FileIconKind::Code => {
            let blue: Hsla = if is_dark {
                rgb(0x60a5fa).into()
            } else {
                rgb(0x2563eb).into()
            };
            let lines = div()
                .flex()
                .flex_col()
                .gap(px(1.5))
                .px(px(2.0))
                .child(div().w(px(6.0)).h(px(1.5)).bg(blue))
                .child(div().ml(px(2.0)).w(px(5.5)).h(px(1.5)).bg(muted_line))
                .child(div().w(px(4.5)).h(px(1.5)).bg(blue.opacity(0.75)))
                .into_any_element();
            (blue, lines)
        }
        FileIconKind::Config => {
            let amber: Hsla = if is_dark {
                rgb(0xf59e0b).into()
            } else {
                rgb(0xd97706).into()
            };
            let lines = div()
                .flex()
                .flex_col()
                .gap(px(1.5))
                .px(px(2.0))
                .child(div().w(px(7.5)).h(px(1.5)).bg(amber))
                .child(div().w(px(5.5)).h(px(1.5)).bg(muted_line))
                .child(div().w(px(6.5)).h(px(1.5)).bg(muted_line))
                .into_any_element();
            (amber, lines)
        }
        FileIconKind::Shell => {
            let emerald: Hsla = rgb(0x10b981).into();
            return div()
                .flex_none()
                .relative()
                .w(px(16.0))
                .h(px(15.0))
                .flex()
                .items_center()
                .justify_center()
                .child(
                    div()
                        .w(px(13.5))
                        .h(px(12.5))
                        .rounded(px(2.5))
                        .bg(rgb(0x1e2430))
                        .border_1()
                        .border_color(if on_accent_bg {
                            rgba(0xffffff99).into()
                        } else {
                            Hsla::from(rgb(0x334155))
                        })
                        .px(px(2.0))
                        .flex()
                        .items_center()
                        .gap(px(1.5))
                        .child(div().w(px(3.5)).h(px(2.0)).bg(emerald))
                        .child(div().w(px(4.0)).h(px(1.5)).bg(rgb(0xe2e8f0))),
                )
                .when(is_symlink, |el| el.child(symlink_badge()))
                .into_any_element();
        }
        FileIconKind::Pdf => {
            let red: Hsla = if is_dark {
                rgb(0xf87171).into()
            } else {
                rgb(0xdc2626).into()
            };
            let lines = div()
                .flex()
                .flex_col()
                .gap(px(1.5))
                .px(px(2.0))
                .child(div().w(px(7.5)).h(px(1.5)).bg(red))
                .child(div().w(px(6.0)).h(px(1.5)).bg(muted_line))
                .child(div().w(px(5.0)).h(px(1.5)).bg(muted_line))
                .into_any_element();
            (red, lines)
        }
        FileIconKind::Archive => {
            let bronze: Hsla = if is_dark {
                rgb(0xd97706).into()
            } else {
                rgb(0xb45309).into()
            };
            let zip = div()
                .w_full()
                .flex()
                .justify_center()
                .child(
                    div()
                        .w(px(2.5))
                        .h(px(7.0))
                        .rounded(px(1.0))
                        .bg(bronze.opacity(0.85)),
                )
                .into_any_element();
            (bronze, zip)
        }
        FileIconKind::Image => {
            let purple: Hsla = if is_dark {
                rgb(0xc084fc).into()
            } else {
                rgb(0x9333ea).into()
            };
            let frame = div()
                .flex()
                .flex_col()
                .gap(px(1.5))
                .px(px(2.0))
                .child(div().w(px(3.0)).h(px(3.0)).rounded_full().bg(purple))
                .child(div().w(px(7.5)).h(px(2.5)).rounded(px(1.0)).bg(purple.opacity(0.55)))
                .into_any_element();
            (purple, frame)
        }
        FileIconKind::Document | FileIconKind::Generic => {
            let slate: Hsla = if kind == FileIconKind::Document {
                if is_dark {
                    rgb(0x94a3b8).into()
                } else {
                    rgb(0x64748b).into()
                }
            } else if is_dark {
                rgb(0x475569).into()
            } else {
                rgb(0xcbd5e1).into()
            };
            let lines = div()
                .flex()
                .flex_col()
                .gap(px(1.5))
                .px(px(2.0))
                .child(div().w(px(7.5)).h(px(1.5)).bg(muted_line))
                .child(div().w(px(7.5)).h(px(1.5)).bg(muted_line))
                .child(div().w(px(5.0)).h(px(1.5)).bg(muted_line.opacity(0.75)))
                .into_any_element();
            (slate, lines)
        }
    };

    div()
        .flex_none()
        .relative()
        .w(px(16.0))
        .h(px(15.0))
        .flex()
        .items_center()
        .justify_center()
        .child(
            div()
                .w(px(12.5))
                .h(px(14.5))
                .rounded(px(2.0))
                .overflow_hidden()
                .bg(page_bg)
                .border_1()
                .border_color(page_border)
                .flex()
                .flex_col()
                .gap(px(1.5))
                .child(div().w_full().h(px(2.5)).bg(accent_bar))
                .child(body_graphic),
        )
        .when(is_symlink, |el| el.child(symlink_badge()))
        .into_any_element()
}

fn truncate_menu_name(raw: &str, max_chars: usize) -> String {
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

fn find_type_ahead_match(names: &[&str], query: &str, current_idx: Option<usize>) -> Option<usize> {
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

fn reveal_in_os_file_manager(path: &Path) {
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

const SHORT_MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn format_sftp_calendar_parts(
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

fn format_sftp_mtime(mtime: Option<u64>, date_format: &str) -> String {
    let Some(secs) = mtime else {
        return "—".to_string();
    };
    let (year, month, day, hour, minute) = native_menu::local_calendar_parts(secs);
    format_sftp_calendar_parts(year, month, day, hour, minute, date_format)
}

fn entry_kind_label(name: &str, is_dir: bool, is_symlink: bool) -> &'static str {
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

fn sort_remote_entries(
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

fn sort_local_entries(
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
fn normalized_log_selection(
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
fn log_row_selection_range(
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
fn extract_selected_log_text(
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
fn log_word_bounds_at(s: &str, byte_idx: usize) -> (usize, usize) {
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
            batch.record_transfer(TransferDirection::Upload, 1_024);
        }
        for _ in 0..50 {
            batch.record_skip();
        }
        let mid = batch.format_progress_line().expect("progress summary");
        assert!(mid.contains("2500 uploaded"));
        assert!(mid.contains("50 skipped"));
        assert_eq!(batch.pending_events(), 0);

        for _ in 0..500 {
            batch.record_transfer(TransferDirection::Upload, 2_048);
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
}
