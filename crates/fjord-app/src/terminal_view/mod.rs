//! GPU-accelerated GPUI view and custom `Element` for rendering a `fjord_term::Terminal`.

mod box_drawing;
mod element;
mod helpers;
mod input;

use box_drawing::{is_gpu_box_char, paint_box_or_block_char};
use element::*;
use helpers::*;
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::Arc;
use std::time::{Duration, Instant};

use fjord_ssh::pty::LocalPtyConfig;
use fjord_ssh::ssh::{SshConfig, sanitize_terminal_text};
use fjord_ssh::{SessionExit, SessionExitKind, SessionSize};
use fjord_term::input::{OptionAsAlt, should_defer_to_os_text_input};
use fjord_term::{
    CellSide, KeyEncodeOptions, KeyEventKind, KeyModifiers, LineWidthAttr,
    MAX_INLINE_FILE_DROP_BYTES, Mode as TermMode, MouseButton as TermMouseButton, MouseEventKind,
    ProgressState, RenderCell, RenderSnapshot, SearchMatch, TermCursorShape, TermSelectionType,
    Terminal, TerminalEvent, TerminalNotification, TriggerMatchEvent, TriggerRuleSpec,
    UnderlineKind, UnderlineSpan, UrlMatch, encode_key_event, prepare_inline_file_drops,
    suspicious_url_reason,
};
use gpui::{
    App, BorderStyle, Bounds, ClipboardItem, ContentMask, Context, Corners, CursorStyle, Edges,
    Element, ElementId, ElementInputHandler, Entity, EntityInputHandler, EventEmitter,
    ExternalPaths, FocusHandle, Focusable, Font, FontFeatures, FontStyle, FontWeight,
    GlobalElementId, InputHandler, KeyDownEvent, KeyUpEvent, LayoutId, ModifiersChangedEvent,
    MouseButton, MouseDownEvent,
    MouseMoveEvent, MouseUpEvent, PathBuilder, Pixels, Point, PromptButton, PromptLevel,
    RenderImage, ScrollDelta, ScrollEvent, ScrollHandle, ShapedLine, SharedString,
    StrikethroughStyle, Style, Task, TextAlign, TextRun, UTF16Selection, UnderlineStyle, Window,
    div, fill, point, prelude::*, px, quad, relative, rgb, rgba, size, transparent_black,
};
use tracing::warn;
use uuid::Uuid;

use crate::actions::{
    ClearTerminal, Copy, CopyLastCommandOutput, NextPrompt, Paste, PrevPrompt, ResetTerminal,
    ScrollPageDown, ScrollPageUp, ScrollToBottom, ScrollToTop, SelectAll, ZoomIn, ZoomOut,
};
use crate::native_menu::{self, NativeMenuItem};
use crate::security::unsafe_paste_summary;
use crate::text_input::{TextFieldState, TextFieldStyle, render_text_field};
use crate::theme::{Theme, rgb_to_hsla};

/// Typography & crisp rendering configuration for a terminal view.
#[derive(Debug, Clone)]
pub struct TerminalFontConfig {
    pub family: SharedString,
    pub size: f32,
    pub line_height: f32,
    pub weight: String,
    pub ligatures: bool,
}

/// Map persisted font weight IDs to GPUI `FontWeight` values.
pub fn parse_font_weight(weight: &str) -> FontWeight {
    match weight {
        "light" => FontWeight::LIGHT,
        "medium" => FontWeight::MEDIUM,
        "semibold" => FontWeight::SEMIBOLD,
        _ => FontWeight::NORMAL,
    }
}

fn bold_weight_for(base: FontWeight) -> FontWeight {
    if base == FontWeight::LIGHT {
        FontWeight::MEDIUM
    } else if base == FontWeight::SEMIBOLD {
        FontWeight::EXTRA_BOLD
    } else {
        FontWeight::BOLD
    }
}

/// Snap a logical coordinate or metric to the nearest physical device pixel boundary.
#[inline]
pub(super) fn snap_px(value: Pixels, scale_factor: f32) -> Pixels {
    let scale = scale_factor.max(1.0);
    px((f32::from(value) * scale).round() / scale)
}

/// Snap a logical metric upward to the next physical device pixel boundary (never shrinking
/// below the natural glyph height while keeping every row on an exact physical pixel grid
/// across 100%, 125%, 150%, 175%, and 200% displays).
#[inline]
pub(super) fn snap_px_ceil(value: Pixels, scale_factor: f32) -> Pixels {
    let scale = scale_factor.max(1.0);
    px((f32::from(value) * scale).ceil() / scale)
}

/// Events emitted by `TerminalView` up to the `Workspace`.
#[derive(Debug, Clone)]
pub enum TerminalViewEvent {
    Focused,
    TitleChanged,
    Exited,
    RequestClose,
    RequestReconnect { quiet: bool },
    RequestEditHost,
    RequestConnectSsh,
    RequestQuickConnectSsh,
    RequestExportScrollback,
    RequestToggleSessionLog,
    RequestShowSshEventLog,
    RequestRestartSession,
    RequestTriggerSshRekey,
    RequestToggleShareMcp,
    SplitRight,
    SplitDown,
    Bell,
    Activity,
    CommandFinished {
        exit_code: Option<i32>,
        duration_secs: u64,
    },
    TriggerMatched(TriggerMatchEvent),
    ProgressChanged(ProgressState),
    Notification(TerminalNotification),
    BroadcastBytes(Vec<u8>),
    BroadcastPaste(String),
}

/// Visual session transport type for tab styling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionKind {
    Local,
    Ssh,
}

/// Compact metadata rendered inside each terminal pane's rounded card header.
#[derive(Debug, Clone)]
pub struct PaneHeaderInfo {
    pub app_icon: &'static str,
    pub app_name: SharedString,
    pub subtitle: Option<SharedString>,
    pub is_busy: bool,
    pub is_exited: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MetricsKey {
    font_size_bits: u32,
    line_height_bits: u32,
    scale_bits: u32,
    font_config_hash: u64,
}

fn hash_font_identity(cfg: &TerminalFontConfig) -> u64 {
    const FNV_OFFSET: u64 = 0xcbf29ce484222325;
    const FNV_PRIME: u64 = 0x100000001b3;
    let mut h = FNV_OFFSET;
    for b in cfg.family.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(FNV_PRIME);
    }
    h ^= 0xff;
    h = h.wrapping_mul(FNV_PRIME);
    for b in cfg.weight.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(FNV_PRIME);
    }
    h ^= u64::from(cfg.ligatures);
    h.wrapping_mul(FNV_PRIME)
}

struct CachedRow {
    hash: u64,
    chunks: Arc<Vec<ShapedChunk>>,
}

struct CachedFrame {
    generation: u64,
    cols: u16,
    rows: u16,
    metrics_key: MetricsKey,
    cursor_blink_visible: bool,
    snapshot: Arc<RenderSnapshot>,
    shaped_rows: Arc<Vec<CachedRow>>,
}

/// Backoff delays (in seconds) between automatic SSH reconnection attempts after an unexpected
/// disconnect (e.g. server reboot or network drop). Total window spans ~40s + connect timeouts,
/// comfortably covering typical Linux/cloud server reboots without looping forever.
const AUTO_RECONNECT_BACKOFF_SECS: &[u8] = &[2, 4, 6, 10, 15];
const MAX_SSH_LOG_LINES: usize = 80;
/// Cap remote OSC title update emissions to 10 Hz so rapid `\x1b]0;...\x07` floods
/// cannot freeze the window manager or starve the UI thread.
const TITLE_UPDATE_MIN_INTERVAL: Duration = Duration::from_millis(100);

/// Automatic & manual reconnection lifecycle for an SSH terminal pane.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SshReconnectState {
    /// Connected (or initial connection still in flight before any error).
    Idle,
    /// Unexpected disconnect detected — counting down before attempting automatic reconnect.
    Countdown {
        attempt: u8,
        max_attempts: u8,
        seconds_left: u8,
        reason: String,
    },
    /// Actively dialing & authenticating a reconnection attempt in-place.
    Reconnecting {
        attempt: u8,
        max_attempts: u8,
    },
    /// Automatic reconnection exhausted, initial connection failed, or hit a non-retryable
    /// auth/host-key error. Displays the Connection Failed card with connection logs unless
    /// dismissed to inspect scrollback.
    Failed {
        reason: String,
        attempts_made: u8,
        dismissed_to_scrollback: bool,
    },
    /// User cancelled the automatic reconnect countdown while keeping the terminal open.
    Paused {
        reason: String,
    },
}

/// Interactive GPUI entity owning one terminal session.
pub struct TerminalView {
    id: Uuid,
    kind: SessionKind,
    ssh_config: Option<SshConfig>,
    terminal: Terminal,
    title: SharedString,
    exited: Option<SessionExit>,
    ever_connected: bool,
    ssh_reconnect: SshReconnectState,
    ssh_connection_log: Vec<String>,
    ssh_log_scroll: ScrollHandle,
    _reconnect_timer_task: Option<Task<()>>,
    focus_handle: FocusHandle,
    theme: Theme,
    font_config: TerminalFontConfig,
    cached_fonts: [Font; 4],
    cached_metrics: Option<(MetricsKey, Pixels, Pixels, bool)>,
    cached_frame: Option<CachedFrame>,
    gpu_images: HashMap<u32, Arc<RenderImage>>,
    cell_width: Pixels,
    line_height: Pixels,
    grid_origin: Point<Pixels>,
    view_origin: Point<Pixels>,
    view_size: gpui::Size<Pixels>,
    context_menu: Option<Point<Pixels>>,
    is_selecting: bool,
    alt_click_pending: Option<(usize, usize)>,
    drag_select_pos: Option<Point<Pixels>>,
    _drag_scroll_task: Option<Task<()>>,
    mouse_reported_button: Option<TermMouseButton>,
    last_mouse_cell: Option<(usize, usize)>,
    last_mouse_pos: Option<Point<Pixels>>,
    shift_held: bool,
    hovered_url: Option<UrlMatch>,
    scroll_pixel_remainder: f32,
    scroll_pixel_remainder_x: f32,
    scroll_line_remainder: f32,
    scroll_line_remainder_x: f32,
    last_scroll_at: Option<Instant>,
    display_offset: usize,
    history_size: usize,
    scrollbar_hovered: bool,
    scrollbar_dragging: Option<f32>,
    option_as_alt: OptionAsAlt,
    ime_marked_text: Option<String>,
    ime_selected_range: Option<Range<usize>>,
    last_cursor_bounds: Bounds<Pixels>,
    search_open: bool,
    search_focus_handle: FocusHandle,
    search_query: TextFieldState,
    search_case_sensitive: bool,
    search_regex: bool,
    search_matches: Vec<SearchMatch>,
    search_active_idx: usize,
    search_error: Option<String>,
    is_focused: bool,
    broadcast_enabled: bool,
    confirm_multiline_paste: bool,
    ssh_auto_reconnect: bool,
    copy_on_select: bool,
    right_click_copy_paste: bool,
    cursor_blink: bool,
    cursor_blink_visible: bool,
    last_input_at: Instant,
    _cursor_blink_task: Option<Task<()>>,
    bell_flash_active: bool,
    _bell_flash_task: Option<Task<()>>,
    host_color: Option<String>,
    scheme_override: Option<String>,
    env_badge: Option<SharedString>,
    toast_message: Option<SharedString>,
    _toast_task: Option<Task<()>>,
    progress: ProgressState,
    cached_foreground_app: Option<String>,
    cached_cwd_display: Option<String>,
    last_output_at: Option<Instant>,
    last_redraw_at: Instant,
    last_activity_emit: Instant,
    last_title_emit_at: Instant,
    pending_title_emit: bool,
    _title_flush_task: Option<Task<()>>,
    deferred_flush_deadline: Option<Instant>,
    deferred_flush_task: Option<Task<()>>,
    _menu_task: Option<Task<()>>,
    _event_task: Task<()>,
    _metadata_task: Task<()>,
}

impl EventEmitter<TerminalViewEvent> for TerminalView {}

impl Focusable for TerminalView {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl EntityInputHandler for TerminalView {
    fn text_for_range(
        &mut self,
        range_utf16: Range<usize>,
        adjusted_range: &mut Option<Range<usize>>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<String> {
        let marked = self.ime_marked_text.as_deref()?;
        let (utf8_range, adj_utf16) = utf16_range_to_utf8(marked, range_utf16);
        *adjusted_range = Some(adj_utf16);
        Some(marked[utf8_range].to_string())
    }

    fn selected_text_range(
        &mut self,
        _ignore_disabled_input: bool,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        let len = self
            .ime_marked_text
            .as_deref()
            .map_or(0, |s| s.encode_utf16().count());
        let range = self
            .ime_selected_range
            .as_ref()
            .map(|r| {
                let s = r.start.min(len);
                let e = r.end.min(len).max(s);
                s..e
            })
            .unwrap_or(len..len);
        Some(UTF16Selection {
            range,
            reversed: false,
        })
    }

    fn marked_text_range(
        &self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Range<usize>> {
        self.ime_marked_text
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|s| 0..s.encode_utf16().count())
    }

    fn unmark_text(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        self.ime_selected_range = None;
        if self.ime_marked_text.take().is_some() {
            cx.notify();
        }
    }

    fn replace_text_in_range(
        &mut self,
        _range_utf16: Option<Range<usize>>,
        new_text: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.ime_marked_text = None;
        self.ime_selected_range = None;
        if self.exited.is_some()
            || !matches!(self.ssh_reconnect, SshReconnectState::Idle)
            || new_text.is_empty()
        {
            cx.notify();
            return;
        }
        self.reset_cursor_blink();
        if let Some((title, detail)) = unsafe_paste_summary(new_text) {
            if self.confirm_multiline_paste {
                let text = new_text.to_string();
                let prompt = window.prompt(
                    PromptLevel::Warning,
                    &title,
                    Some(&detail),
                    &[PromptButton::cancel("Cancel"), PromptButton::ok("Paste")],
                    cx,
                );
                cx.spawn_in(window, async move |weak, cx| {
                    if matches!(prompt.await, Ok(1)) {
                        let _ = weak.update(cx, |this, cx| {
                            this.perform_paste(text, cx);
                        });
                    }
                })
                .detach();
                return;
            }
            self.perform_paste(new_text.to_string(), cx);
            return;
        }
        let bytes = new_text.as_bytes().to_vec();
        self.terminal.write_bytes(&bytes);
        if self.broadcast_enabled {
            cx.emit(TerminalViewEvent::BroadcastBytes(bytes));
        }
        cx.notify();
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        _range_utf16: Option<Range<usize>>,
        new_text: &str,
        new_selected_range: Option<Range<usize>>,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.exited.is_some() || !matches!(self.ssh_reconnect, SshReconnectState::Idle) {
            self.ime_marked_text = None;
            self.ime_selected_range = None;
            return;
        }
        if new_text.is_empty() {
            self.ime_marked_text = None;
            self.ime_selected_range = None;
        } else {
            let u16_len = new_text.encode_utf16().count();
            self.ime_selected_range = new_selected_range.map(|r| {
                let s = r.start.min(u16_len);
                let e = r.end.min(u16_len).max(s);
                s..e
            });
            self.ime_marked_text = Some(new_text.to_string());
        }
        cx.notify();
    }

    fn bounds_for_range(
        &mut self,
        _range_utf16: Range<usize>,
        _element_bounds: Bounds<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        Some(self.last_cursor_bounds)
    }

    fn character_index_for_point(
        &mut self,
        _point: Point<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        Some(0)
    }
}

fn make_event_sink(
    tx: async_channel::Sender<TerminalEvent>,
) -> impl Fn(TerminalEvent) + Send + Sync + 'static {
    // Reserve the top 25% of the 512-slot event queue exclusively for critical lifecycle
    // events (`Exit`, `Connected`, `CommandFinished`, `Notification`, etc.) so a flood of
    // wakeups or OSC window-title updates can never drop a session exit event.
    const NON_CRITICAL_QUEUE_LIMIT: usize = 384;
    move |event| {
        let is_droppable = matches!(
            event,
            TerminalEvent::Wakeup
                | TerminalEvent::OutputActivity
                | TerminalEvent::DeferredWakeup(_)
                | TerminalEvent::Title(_)
                | TerminalEvent::ResetTitle
        );
        if is_droppable {
            if tx.len() < NON_CRITICAL_QUEUE_LIMIT {
                let _ = tx.try_send(event);
            }
        } else if tx.try_send(event).is_err() {
            warn!("terminal event channel saturated; dropping non-wakeup event");
        }
    }
}

impl TerminalView {
    /// Spawn a new local PTY terminal view entity, returning `Err` cleanly instead of panicking.
    pub fn spawn_local_entity(
        font_config: TerminalFontConfig,
        theme: Theme,
        cursor_style: &str,
        scrollback_lines: usize,
        working_dir: Option<std::path::PathBuf>,
        shell: Option<String>,
        cx: &mut App,
    ) -> anyhow::Result<Entity<Self>> {
        let (tx, rx) = async_channel::bounded::<TerminalEvent>(512);
        let pty_cfg = LocalPtyConfig {
            program: shell,
            cwd: working_dir,
            ..LocalPtyConfig::default()
        };
        let terminal = Terminal::spawn_local(pty_cfg, make_event_sink(tx))?;
        terminal.set_dark_theme(theme.is_dark());
        terminal.set_palette(theme.terminal_palette.clone());
        let cursor = cursor_style.to_string();
        Ok(cx.new(|cx| {
            let mut view = Self::from_terminal(
                SessionKind::Local,
                None,
                terminal,
                rx,
                font_config,
                theme,
                cx,
            );
            if scrollback_lines != 10_000 {
                view.set_scrollback_lines(scrollback_lines);
            }
            if cursor != "block" {
                view.set_cursor_style(&cursor, cx);
            }
            view
        }))
    }

    /// Spawn a new native SSH terminal view entity without retaining plaintext passwords in memory.
    pub fn spawn_ssh_entity(
        config: SshConfig,
        font_config: TerminalFontConfig,
        theme: Theme,
        cursor_style: &str,
        scrollback_lines: usize,
        cx: &mut App,
    ) -> anyhow::Result<Entity<Self>> {
        // Strip any plaintext password from the long-lived view metadata; the SSH session task
        // zeroizes its own copy immediately after authentication completes.
        let saved_cfg = config.without_password();
        let (tx, rx) = async_channel::bounded::<TerminalEvent>(512);
        let terminal = Terminal::spawn_ssh(config, make_event_sink(tx))?;
        terminal.set_dark_theme(theme.is_dark());
        terminal.set_palette(theme.terminal_palette.clone());
        let cursor = cursor_style.to_string();
        Ok(cx.new(|cx| {
            let mut view = Self::from_terminal(
                SessionKind::Ssh,
                Some(saved_cfg),
                terminal,
                rx,
                font_config,
                theme,
                cx,
            );
            if scrollback_lines != 10_000 {
                view.set_scrollback_lines(scrollback_lines);
            }
            if cursor != "block" {
                view.set_cursor_style(&cursor, cx);
            }
            view
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn from_terminal(
        kind: SessionKind,
        ssh_config: Option<SshConfig>,
        terminal: Terminal,
        rx: async_channel::Receiver<TerminalEvent>,
        font_config: TerminalFontConfig,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> Self {
        let initial_title: SharedString = sanitize_terminal_text(terminal.default_label()).into();
        let focus_handle = cx.focus_handle();
        let search_focus_handle = cx.focus_handle();

        let event_task = cx.spawn(async move |weak_view, cx| {
            while let Ok(first_event) = rx.recv().await {
                let mut pending = vec![first_event];
                while let Ok(next) = rx.try_recv() {
                    pending.push(next);
                }

                let should_continue = cx.update(|cx| {
                    let Some(view) = weak_view.upgrade() else {
                        return false;
                    };
                    view.update(cx, |this, cx| {
                        let mut saw_wakeup = false;
                        let mut needs_chrome_redraw = false;
                        let mut saw_output = false;
                        let mut title_changed = false;
                        let mut urgent_title_change = false;
                        let mut deferred_delay: Option<Duration> = None;
                        for event in pending {
                            match event {
                                TerminalEvent::Wakeup => {
                                    saw_wakeup = true;
                                }
                                TerminalEvent::OutputActivity => {
                                    saw_output = true;
                                }
                                TerminalEvent::DeferredWakeup(delay) => {
                                    deferred_delay = Some(match deferred_delay {
                                        Some(prev) => prev.max(delay),
                                        None => delay,
                                    });
                                }
                                TerminalEvent::Title(new_title) => {
                                    // Strip control chars, Bidi overrides, and bound length from untrusted OSC titles.
                                    let sanitized: String = sanitize_terminal_text(&new_title)
                                        .chars()
                                        .take(128)
                                        .collect();
                                    let trimmed = sanitized.trim();
                                    if !trimmed.is_empty() && this.title.as_ref() != trimmed {
                                        this.title = trimmed.to_string().into();
                                        title_changed = true;
                                    }
                                }
                                TerminalEvent::ResetTitle => {
                                    let reset =
                                        sanitize_terminal_text(this.terminal.default_label());
                                    if this.title.as_ref() != reset.as_str() {
                                        this.title = reset.into();
                                        title_changed = true;
                                    }
                                }
                                TerminalEvent::CwdChanged(path) => {
                                    if this.kind == SessionKind::Local {
                                        let next = Some(shorten_home_path(&path.display().to_string()));
                                        if this.cached_cwd_display != next {
                                            this.cached_cwd_display = next;
                                            urgent_title_change = true;
                                        }
                                    }
                                }
                                TerminalEvent::ClipboardStore(text) => {
                                    // Only allow OSC 52 clipboard writes from the currently focused
                                    // terminal pane so background SSH tabs cannot silently poison
                                    // the system clipboard.
                                    if this.is_focused {
                                        cx.write_to_clipboard(ClipboardItem::new_string(text));
                                    }
                                }
                                TerminalEvent::Bell => {
                                    cx.emit(TerminalViewEvent::Bell);
                                }
                                TerminalEvent::Progress(progress) => {
                                    this.progress = progress;
                                    cx.emit(TerminalViewEvent::ProgressChanged(progress));
                                }
                                TerminalEvent::Notification(note) => {
                                    cx.emit(TerminalViewEvent::Notification(note));
                                }
                                TerminalEvent::CommandFinished {
                                    exit_code,
                                    duration_secs,
                                } => {
                                    cx.emit(TerminalViewEvent::CommandFinished {
                                        exit_code,
                                        duration_secs,
                                    });
                                }
                                TerminalEvent::TriggerMatched(ev) => {
                                    cx.emit(TerminalViewEvent::TriggerMatched(ev));
                                }
                                TerminalEvent::Connected => {
                                    this.ever_connected = true;
                                    this.exited = None;
                                    this.ssh_reconnect = SshReconnectState::Idle;
                                    this._reconnect_timer_task = None;
                                    urgent_title_change = true;
                                }
                                TerminalEvent::Exit(exit) => {
                                    if this.kind == SessionKind::Ssh {
                                        this.handle_ssh_exit(exit, cx);
                                        needs_chrome_redraw = true;
                                    } else {
                                        // Interactive local shells return the last command's status
                                        // (e.g. 130 after Ctrl+C) on Ctrl+D / exit; close immediately.
                                        this.exited = Some(exit);
                                        cx.emit(TerminalViewEvent::RequestClose);
                                    }
                                }
                            }
                        }
                        if urgent_title_change {
                            this.last_title_emit_at = Instant::now();
                            this.pending_title_emit = false;
                            this._title_flush_task = None;
                            cx.emit(TerminalViewEvent::TitleChanged);
                            needs_chrome_redraw = true;
                        } else if title_changed {
                            let elapsed = this.last_title_emit_at.elapsed();
                            if elapsed >= TITLE_UPDATE_MIN_INTERVAL {
                                this.last_title_emit_at = Instant::now();
                                this.pending_title_emit = false;
                                this._title_flush_task = None;
                                cx.emit(TerminalViewEvent::TitleChanged);
                                needs_chrome_redraw = true;
                            } else {
                                this.pending_title_emit = true;
                                this.schedule_title_flush(TITLE_UPDATE_MIN_INTERVAL - elapsed, cx);
                            }
                        }
                        if saw_output {
                            this.last_output_at = Some(Instant::now());
                            if this.last_activity_emit.elapsed() >= Duration::from_millis(400) {
                                this.last_activity_emit = Instant::now();
                                cx.emit(TerminalViewEvent::Activity);
                            }
                        }
                        if saw_wakeup {
                            // First wakeup after idle paints immediately (0 ms latency). Back-to-back
                            // output bursts coalesce so fragmented ConPTY / SSH reads paint one crisp
                            // frame without cursor jitter.
                            const BURST_COALESCE: Duration = if cfg!(windows) {
                                Duration::from_millis(8)
                            } else {
                                Duration::from_millis(4)
                            };
                            let elapsed = this.last_redraw_at.elapsed();
                            if elapsed >= BURST_COALESCE {
                                this.deferred_flush_task = None;
                                this.deferred_flush_deadline = None;
                                if let Some(remaining) = this.terminal.flush_deferred() {
                                    this.schedule_deferred_flush(remaining, cx);
                                } else {
                                    this.last_redraw_at = Instant::now();
                                    cx.notify();
                                }
                            } else {
                                this.schedule_deferred_flush(BURST_COALESCE - elapsed, cx);
                            }
                        } else {
                            if needs_chrome_redraw {
                                // Repaint tab/pane chrome without prematurely flushing a deferred
                                // terminal redraw (canvas keeps rendering its clean cached frame).
                                cx.notify();
                            }
                            if let Some(delay) = deferred_delay {
                                this.schedule_deferred_flush(delay, cx);
                            }
                        }
                    });
                    true
                });

                if !should_continue {
                    break;
                }
            }
        });

        let cached_fonts = build_font_variants(&font_config);
        let pad_x = theme.terminal_pad_x;
        let pad_y = theme.terminal_pad_y;
        let approx_cell_w = (font_config.size * 0.6).round().max(4.0);
        let approx_line_h = (font_config.size * 1.2 * font_config.line_height).ceil().max(10.0);

        let probe = terminal.metadata_probe();
        let metadata_task = cx.spawn(async move |weak_view, cx| {
            if kind != SessionKind::Local {
                return;
            }
            // Brief startup delay so the initial shell process and CWD settle.
            cx.background_executor()
                .timer(Duration::from_millis(250))
                .await;
            loop {
                let sample_probe = probe.clone();
                let (fg_app, cwd) = cx
                    .background_executor()
                    .spawn(async move { sample_probe.sample() })
                    .await;
                let cwd_display = cwd.map(|p| shorten_home_path(&p.display().to_string()));
                let keep_running = cx.update(|cx| {
                    let Some(view) = weak_view.upgrade() else {
                        return false;
                    };
                    view.update(cx, |this, cx| {
                        if this.exited.is_some() {
                            return false;
                        }
                        let mut changed = false;
                        if this.cached_foreground_app != fg_app {
                            this.cached_foreground_app = fg_app;
                            changed = true;
                        }
                        if cwd_display.is_some() && this.cached_cwd_display != cwd_display {
                            this.cached_cwd_display = cwd_display;
                            changed = true;
                        }
                        if changed {
                            cx.emit(TerminalViewEvent::TitleChanged);
                            cx.notify();
                        }
                        true
                    })
                });
                if !keep_running {
                    break;
                }
                cx.background_executor()
                    .timer(Duration::from_millis(1200))
                    .await;
            }
        });

        let initial_cwd_display = if kind == SessionKind::Local {
            terminal
                .current_working_dir()
                .map(|p| shorten_home_path(&p.display().to_string()))
        } else {
            None
        };

        Self {
            id: Uuid::new_v4(),
            kind,
            ssh_config,
            terminal,
            title: initial_title,
            exited: None,
            ever_connected: false,
            ssh_reconnect: SshReconnectState::Idle,
            ssh_connection_log: Vec::new(),
            ssh_log_scroll: ScrollHandle::new(),
            _reconnect_timer_task: None,
            focus_handle,
            theme,
            font_config,
            cached_fonts,
            cached_metrics: None,
            cached_frame: None,
            gpu_images: HashMap::new(),
            cell_width: px(approx_cell_w),
            line_height: px(approx_line_h),
            grid_origin: point(px(pad_x), px(pad_y)),
            view_origin: point(px(0.0), px(0.0)),
            view_size: size(px(0.0), px(0.0)),
            context_menu: None,
            is_selecting: false,
            alt_click_pending: None,
            drag_select_pos: None,
            _drag_scroll_task: None,
            mouse_reported_button: None,
            last_mouse_cell: None,
            last_mouse_pos: None,
            shift_held: false,
            hovered_url: None,
            scroll_pixel_remainder: 0.0,
            scroll_pixel_remainder_x: 0.0,
            scroll_line_remainder: 0.0,
            scroll_line_remainder_x: 0.0,
            last_scroll_at: None,
            display_offset: 0,
            history_size: 0,
            scrollbar_hovered: false,
            scrollbar_dragging: None,
            option_as_alt: OptionAsAlt::Smart,
            ime_marked_text: None,
            ime_selected_range: None,
            last_cursor_bounds: Bounds::new(
                point(px(pad_x), px(pad_y)),
                size(px(approx_cell_w), px(approx_line_h)),
            ),
            search_open: false,
            is_focused: false,
            search_focus_handle,
            search_query: TextFieldState::new(),
            search_case_sensitive: false,
            search_regex: false,
            search_matches: Vec::new(),
            search_active_idx: 0,
            search_error: None,
            broadcast_enabled: false,
            confirm_multiline_paste: true,
            ssh_auto_reconnect: true,
            copy_on_select: false,
            right_click_copy_paste: false,
            cursor_blink: false,
            cursor_blink_visible: true,
            last_input_at: Instant::now() - Duration::from_secs(1),
            _cursor_blink_task: None,
            bell_flash_active: false,
            _bell_flash_task: None,
            host_color: None,
            scheme_override: None,
            env_badge: None,
            toast_message: None,
            _toast_task: None,
            progress: ProgressState::None,
            cached_foreground_app: None,
            cached_cwd_display: initial_cwd_display,
            last_output_at: None,
            last_redraw_at: Instant::now() - Duration::from_secs(1),
            last_activity_emit: Instant::now() - Duration::from_secs(1),
            last_title_emit_at: Instant::now() - Duration::from_secs(1),
            pending_title_emit: false,
            _title_flush_task: None,
            deferred_flush_deadline: None,
            deferred_flush_task: None,
            _menu_task: None,
            _event_task: event_task,
            _metadata_task: metadata_task,
        }
    }

    fn schedule_title_flush(&mut self, delay: Duration, cx: &mut Context<Self>) {
        if self._title_flush_task.is_some() {
            return;
        }
        let task = cx.spawn(async move |weak, cx| {
            cx.background_executor().timer(delay).await;
            cx.update(|cx| {
                if let Some(view) = weak.upgrade() {
                    view.update(cx, |this, cx| {
                        this._title_flush_task = None;
                        if this.pending_title_emit {
                            this.pending_title_emit = false;
                            this.last_title_emit_at = Instant::now();
                            cx.emit(TerminalViewEvent::TitleChanged);
                            cx.notify();
                        }
                    });
                }
            });
        });
        self._title_flush_task = Some(task);
    }

    fn schedule_deferred_flush(&mut self, delay: Duration, cx: &mut Context<Self>) {
        let target = Instant::now() + delay;
        if let Some(existing) = self.deferred_flush_deadline
            && existing >= target
            && existing.saturating_duration_since(target) < Duration::from_millis(2)
        {
            return;
        }
        self.deferred_flush_deadline = Some(target);
        let task = cx.spawn(async move |weak, cx| {
            cx.background_executor().timer(delay).await;
            cx.update(|cx| {
                if let Some(view) = weak.upgrade() {
                    view.update(cx, |this, cx| {
                        this.deferred_flush_deadline = None;
                        this.deferred_flush_task = None;
                        if let Some(remaining) = this.terminal.flush_deferred() {
                            // A newer mid-redraw chunk extended the coalesce deadline; keep
                            // waiting so we never paint a torn cursor position.
                            this.schedule_deferred_flush(remaining, cx);
                        } else {
                            this.last_redraw_at = Instant::now();
                            cx.notify();
                        }
                    });
                }
            });
        });
        self.deferred_flush_task = Some(task);
    }

    pub fn id(&self) -> Uuid {
        self.id
    }

    pub fn kind(&self) -> SessionKind {
        self.kind
    }

    pub fn ssh_config(&self) -> Option<&SshConfig> {
        self.ssh_config.as_ref()
    }

    pub fn session_kind(&self) -> SessionKind {
        self.kind
    }

    pub fn mcp_handle(&self) -> fjord_term::TerminalMcpHandle {
        self.terminal.mcp_handle()
    }

    pub fn is_exited(&self) -> bool {
        self.exited.is_some()
            && !matches!(self.ssh_reconnect, SshReconnectState::Reconnecting { .. })
    }

    fn append_ssh_log_lines(&mut self, lines: &[String]) {
        for line in lines {
            if !line.is_empty() {
                if self.ssh_connection_log.len() >= MAX_SSH_LOG_LINES {
                    self.ssh_connection_log.remove(0);
                }
                self.ssh_connection_log.push(line.clone());
            }
        }
    }

    fn handle_ssh_exit(&mut self, exit: SessionExit, cx: &mut Context<Self>) {
        match exit.kind {
            SessionExitKind::Clean | SessionExitKind::ClosedByUser => {
                self._reconnect_timer_task = None;
                self.ssh_reconnect = SshReconnectState::Idle;
                self.exited = Some(exit);
                cx.emit(TerminalViewEvent::RequestClose);
            }
            SessionExitKind::Disconnected => {
                self.ssh_connection_log.clear();
                self.append_ssh_log_lines(&exit.log_lines);
                let reason = exit
                    .error_summary
                    .clone()
                    .unwrap_or_else(|| "Connection closed by remote host".to_string());
                self.exited = Some(exit);
                if self.ssh_config.is_some() && self.ssh_auto_reconnect {
                    let max_attempts = AUTO_RECONNECT_BACKOFF_SECS.len() as u8;
                    self.start_reconnect_countdown(1, max_attempts, reason, cx);
                } else if self.ssh_config.is_some() {
                    self.ssh_reconnect = SshReconnectState::Paused { reason };
                } else {
                    self.ssh_reconnect = SshReconnectState::Failed {
                        reason,
                        attempts_made: 0,
                        dismissed_to_scrollback: false,
                    };
                }
                cx.emit(TerminalViewEvent::Exited);
            }
            SessionExitKind::ConnectionFailed => {
                self.append_ssh_log_lines(&exit.log_lines);
                let reason = exit
                    .error_summary
                    .clone()
                    .unwrap_or_else(|| "Connection failed".to_string());
                self.exited = Some(exit);
                if let SshReconnectState::Reconnecting {
                    attempt,
                    max_attempts,
                } = self.ssh_reconnect
                {
                    if attempt < max_attempts {
                        self.start_reconnect_countdown(attempt + 1, max_attempts, reason, cx);
                    } else {
                        self._reconnect_timer_task = None;
                        self.ssh_reconnect = SshReconnectState::Failed {
                            reason,
                            attempts_made: attempt,
                            dismissed_to_scrollback: false,
                        };
                    }
                } else {
                    // Initial connection failed before ever establishing a session.
                    self._reconnect_timer_task = None;
                    self.ssh_reconnect = SshReconnectState::Failed {
                        reason,
                        attempts_made: 1,
                        dismissed_to_scrollback: false,
                    };
                }
                cx.emit(TerminalViewEvent::Exited);
            }
            SessionExitKind::AuthOrPolicyFailed => {
                self.append_ssh_log_lines(&exit.log_lines);
                let reason = exit
                    .error_summary
                    .clone()
                    .unwrap_or_else(|| "Authentication or host verification failed".to_string());
                let attempts_made = match self.ssh_reconnect {
                    SshReconnectState::Reconnecting { attempt, .. } => attempt,
                    _ => 1,
                };
                self._reconnect_timer_task = None;
                self.exited = Some(exit);
                self.ssh_reconnect = SshReconnectState::Failed {
                    reason,
                    attempts_made,
                    dismissed_to_scrollback: false,
                };
                cx.emit(TerminalViewEvent::Exited);
            }
        }
    }

    fn start_reconnect_countdown(
        &mut self,
        attempt: u8,
        max_attempts: u8,
        reason: String,
        cx: &mut Context<Self>,
    ) {
        let idx = (attempt.saturating_sub(1) as usize)
            .min(AUTO_RECONNECT_BACKOFF_SECS.len().saturating_sub(1));
        let seconds = AUTO_RECONNECT_BACKOFF_SECS[idx];
        self.ssh_reconnect = SshReconnectState::Countdown {
            attempt,
            max_attempts,
            seconds_left: seconds,
            reason,
        };
        let task = cx.spawn(async move |weak, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_secs(1))
                    .await;
                let keep_ticking = cx.update(|cx| {
                    let Some(view) = weak.upgrade() else {
                        return false;
                    };
                    view.update(cx, |this, cx| {
                        let next_action = match &mut this.ssh_reconnect {
                            SshReconnectState::Countdown {
                                attempt: cur_attempt,
                                max_attempts: cur_max,
                                seconds_left,
                                ..
                            } if *cur_attempt == attempt => {
                                if *seconds_left > 1 {
                                    *seconds_left -= 1;
                                    None
                                } else {
                                    Some((*cur_attempt, *cur_max))
                                }
                            }
                            _ => return false,
                        };
                        if let Some((a, max_a)) = next_action {
                            this._reconnect_timer_task = None;
                            this.ssh_reconnect = SshReconnectState::Reconnecting {
                                attempt: a,
                                max_attempts: max_a,
                            };
                            cx.emit(TerminalViewEvent::RequestReconnect { quiet: true });
                            cx.notify();
                            false
                        } else {
                            cx.notify();
                            true
                        }
                    })
                });
                if !keep_ticking {
                    break;
                }
            }
        });
        self._reconnect_timer_task = Some(task);
        cx.notify();
    }

    /// Force an immediate in-place restart of this SSH pane (works even while connected).
    pub fn restart_ssh_now(&mut self, cx: &mut Context<Self>) {
        if self.kind != SessionKind::Ssh || self.ssh_config.is_none() {
            return;
        }
        self._reconnect_timer_task = None;
        self.exited = None;
        self.ssh_connection_log.clear();
        self.ssh_reconnect = SshReconnectState::Reconnecting {
            attempt: 1,
            max_attempts: AUTO_RECONNECT_BACKOFF_SECS.len() as u8,
        };
        cx.emit(TerminalViewEvent::RequestReconnect { quiet: false });
        cx.notify();
    }

    /// Combined live protocol event log and any reconnect/disconnect log lines for this SSH pane.
    pub fn ssh_event_log(&self) -> Vec<String> {
        let mut live = self.terminal.ssh_event_log();
        if live.is_empty() && !self.ssh_connection_log.is_empty() {
            live = self.ssh_connection_log.clone();
        }
        live
    }

    pub fn trigger_ssh_rekey(&mut self, cx: &mut Context<Self>) {
        match self.terminal.request_rekey() {
            Ok(()) => self.show_toast("Requested SSH transport rekey", cx),
            Err(err) => self.show_toast(format!("Could not trigger rekey: {err}"), cx),
        }
    }

    pub fn scheme_override(&self) -> Option<&str> {
        self.scheme_override.as_deref()
    }

    pub fn set_scheme_override(
        &mut self,
        scheme_name: Option<String>,
        theme: Theme,
        cx: &mut Context<Self>,
    ) {
        self.scheme_override = scheme_name;
        self.set_theme(theme, cx);
    }

    /// Trigger an immediate reconnection attempt (e.g. user clicked Reconnect / pressed Enter).
    pub fn trigger_manual_reconnect(&mut self, cx: &mut Context<Self>) {
        if self.kind != SessionKind::Ssh || self.ssh_config.is_none() {
            return;
        }
        self._reconnect_timer_task = None;
        let max_attempts = AUTO_RECONNECT_BACKOFF_SECS.len() as u8;
        let (attempt, quiet) = match &self.ssh_reconnect {
            SshReconnectState::Countdown { attempt, .. } => (*attempt, true),
            SshReconnectState::Reconnecting { .. } => return,
            SshReconnectState::Failed { .. } | SshReconnectState::Paused { .. } | SshReconnectState::Idle => {
                self.ssh_connection_log.clear();
                (1, self.ever_connected)
            }
        };
        self.ssh_reconnect = SshReconnectState::Reconnecting {
            attempt,
            max_attempts,
        };
        cx.emit(TerminalViewEvent::RequestReconnect { quiet });
        cx.notify();
    }

    /// Cancel automatic reconnection while keeping the pane open so scrollback remains readable.
    pub fn cancel_auto_reconnect(&mut self, cx: &mut Context<Self>) {
        self._reconnect_timer_task = None;
        let reason = match &self.ssh_reconnect {
            SshReconnectState::Countdown { reason, .. }
            | SshReconnectState::Failed { reason, .. }
            | SshReconnectState::Paused { reason } => reason.clone(),
            _ => "Session disconnected".to_string(),
        };
        self.ssh_reconnect = SshReconnectState::Paused { reason };
        cx.notify();
    }

    /// Reconnect this SSH pane in-place using freshly resolved credentials/config, preserving
    /// all terminal scrollback and screen state.
    pub fn reconnect_in_place(
        &mut self,
        config: SshConfig,
        quiet_connecting: bool,
        cx: &mut Context<Self>,
    ) {
        self.ssh_config = Some(config.without_password());
        if let Err(err) = self.terminal.reconnect_ssh(config, quiet_connecting) {
            let reason = format!("Failed to start SSH reconnect: {err}");
            self.append_ssh_log_lines(std::slice::from_ref(&reason));
            self._reconnect_timer_task = None;
            self.ssh_reconnect = SshReconnectState::Failed {
                reason,
                attempts_made: 1,
                dismissed_to_scrollback: false,
            };
        }
        cx.notify();
    }

    /// Returns a concise, human-friendly tab title when the user has not set a custom tab name.
    pub fn default_tab_title(&self) -> SharedString {
        if self.kind == SessionKind::Ssh {
            if let Some(cfg) = &self.ssh_config {
                return format!("{}@{}", cfg.username, cfg.host).into();
            }
            return self.title.clone();
        }
        // Prefer the current directory's leaf folder name (e.g. `fjord` or `gpu_worker`) when
        // available; otherwise fall back to the clean running app / shell name so Windows does
        // not display raw `C:\WINDOWS\System32\WindowsPowerShell\...` paths in the tab bar.
        if let Some(cwd) = &self.cached_cwd_display {
            let trimmed = cwd.trim_end_matches(['/', '\\']);
            if trimmed == "~" {
                return self.pane_header_info().app_name;
            }
            if let Some(leaf) = trimmed.rsplit(['/', '\\']).next()
                && !leaf.is_empty()
            {
                return leaf.to_string().into();
            }
        }
        let info = self.pane_header_info();
        info.app_name
    }

    /// Returns cached O(1) metadata for rendering this pane's rounded card header.
    pub fn pane_header_info(&self) -> PaneHeaderInfo {
        let is_reconnecting =
            matches!(self.ssh_reconnect, SshReconnectState::Reconnecting { .. });
        let is_exited = self.exited.is_some() && !is_reconnecting;
        let default_label = sanitize_terminal_text(self.terminal.default_label());
        let raw_title = self.title.as_ref();

        let (app_name, subtitle) = match self.kind {
            SessionKind::Ssh => {
                let host_label = self
                    .ssh_config
                    .as_ref()
                    .map(|c| format!("{}@{}", c.username, c.host))
                    .unwrap_or_else(|| default_label.clone());
                let (remote_app, remote_sub) = parse_ssh_header(raw_title, &host_label);
                (remote_app, Some(remote_sub))
            }
            SessionKind::Local => {
                let app = self
                    .cached_foreground_app
                    .clone()
                    .or_else(|| infer_app_from_title(raw_title))
                    .unwrap_or_else(|| {
                        if default_label.is_empty() {
                            "shell".to_string()
                        } else {
                            default_label.clone()
                        }
                    });
                let sub = self.cached_cwd_display.clone().or_else(|| {
                    let trimmed = raw_title.trim();
                    if !trimmed.is_empty()
                        && !trimmed.eq_ignore_ascii_case(&app)
                        && !is_windows_exe_path(trimmed)
                    {
                        Some(shorten_home_path(trimmed))
                    } else {
                        None
                    }
                });
                (app, sub)
            }
        };

        let recent_output = self
            .last_output_at
            .is_some_and(|t| t.elapsed() < Duration::from_millis(1600));
        let is_busy = !is_exited
            && (is_reconnecting
                || self.terminal.is_command_running()
                || self.progress != ProgressState::None
                || (!is_idle_shell(&app_name) && recent_output));

        let app_icon = app_badge_icon(&app_name, self.kind);
        PaneHeaderInfo {
            app_icon,
            app_name: app_name.into(),
            subtitle: subtitle.map(SharedString::from),
            is_busy,
            is_exited,
        }
    }

    pub fn is_busy(&self) -> bool {
        self.pane_header_info().is_busy
    }

    pub fn set_broadcast_enabled(&mut self, enabled: bool) {
        self.broadcast_enabled = enabled;
    }

    pub fn set_confirm_multiline_paste(&mut self, enabled: bool) {
        self.confirm_multiline_paste = enabled;
    }

    pub fn set_ssh_auto_reconnect(&mut self, enabled: bool) {
        self.ssh_auto_reconnect = enabled;
    }

    pub fn set_copy_on_select(&mut self, enabled: bool) {
        self.copy_on_select = enabled;
    }

    pub fn set_right_click_copy_paste(&mut self, enabled: bool) {
        self.right_click_copy_paste = enabled;
    }

    pub fn set_option_as_alt(&mut self, mode: OptionAsAlt) {
        self.option_as_alt = mode;
    }

    pub fn set_minimum_contrast(&mut self, ratio: f32, cx: &mut Context<Self>) {
        self.terminal.set_minimum_contrast(ratio);
        self.cached_frame = None;
        cx.notify();
    }

    pub fn set_word_selection_mode(&mut self, mode: &str) {
        self.terminal.set_word_selection_mode(mode);
    }

    pub fn set_cursor_blink(&mut self, enabled: bool, cx: &mut Context<Self>) {
        if self.cursor_blink == enabled {
            return;
        }
        self.cursor_blink = enabled;
        self.cursor_blink_visible = true;
        if !enabled {
            self._cursor_blink_task = None;
            self.cached_frame = None;
            cx.notify();
            return;
        }
        let task = cx.spawn(async move |weak, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(530))
                    .await;
                let keep_running = cx.update(|cx| {
                    let Some(view) = weak.upgrade() else {
                        return false;
                    };
                    view.update(cx, |this, cx| {
                        if !this.cursor_blink {
                            return false;
                        }
                        if this.is_focused
                            && this.exited.is_none()
                            && this.last_input_at.elapsed() >= Duration::from_millis(450)
                        {
                            this.cursor_blink_visible = !this.cursor_blink_visible;
                            cx.notify();
                        } else if !this.cursor_blink_visible {
                            this.cursor_blink_visible = true;
                            cx.notify();
                        }
                        true
                    })
                });
                if !keep_running {
                    break;
                }
            }
        });
        self._cursor_blink_task = Some(task);
        cx.notify();
    }

    pub(super) fn reset_cursor_blink(&mut self) {
        self.last_input_at = Instant::now();
        self.cursor_blink_visible = true;
    }

    pub fn trigger_visual_bell(&mut self, cx: &mut Context<Self>) {
        self.bell_flash_active = true;
        let task = cx.spawn(async move |weak, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(120))
                .await;
            cx.update(|cx| {
                if let Some(view) = weak.upgrade() {
                    view.update(cx, |this, cx| {
                        this.bell_flash_active = false;
                        this._bell_flash_task = None;
                        cx.notify();
                    });
                }
            });
        });
        self._bell_flash_task = Some(task);
        cx.notify();
    }

    pub fn is_bell_flash_active(&self) -> bool {
        self.bell_flash_active
    }

    pub fn set_host_environment(
        &mut self,
        color: Option<String>,
        tags: &[String],
        cx: &mut Context<Self>,
    ) {
        let env_badge = derive_env_badge(color.as_deref(), tags);
        self.host_color = color.filter(|c| !c.trim().is_empty());
        self.env_badge = env_badge.map(SharedString::from);
        cx.notify();
    }

    pub fn host_color(&self) -> Option<&str> {
        self.host_color.as_deref()
    }

    pub fn env_badge(&self) -> Option<&SharedString> {
        self.env_badge.as_ref()
    }

    pub fn show_toast(&mut self, msg: impl Into<SharedString>, cx: &mut Context<Self>) {
        self.toast_message = Some(msg.into());
        let task = cx.spawn(async move |weak, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(2400))
                .await;
            cx.update(|cx| {
                if let Some(view) = weak.upgrade() {
                    view.update(cx, |this, cx| {
                        this.toast_message = None;
                        this._toast_task = None;
                        cx.notify();
                    });
                }
            });
        });
        self._toast_task = Some(task);
        cx.notify();
    }

    pub fn is_logging(&self) -> bool {
        self.terminal.session_log_path().is_some()
    }

    pub fn start_session_log(
        &mut self,
        path: std::path::PathBuf,
        timestamps: bool,
        cx: &mut Context<Self>,
    ) -> std::io::Result<()> {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        self.terminal
            .start_session_log_with_timestamps(path, timestamps)?;
        self.show_toast(format!("Logging session to {name}"), cx);
        Ok(())
    }

    pub fn send_ssh_signal(&mut self, signal: fjord_ssh::SshSignal, cx: &mut Context<Self>) {
        match self.terminal.send_signal(signal) {
            Ok(()) => self.show_toast(format!("Sent {} to remote SSH session", signal.as_name()), cx),
            Err(err) => self.show_toast(format!("Could not send {}: {err}", signal.as_name()), cx),
        }
    }

    pub fn stop_session_log(&mut self, cx: &mut Context<Self>) -> Option<std::path::PathBuf> {
        let stopped = self.terminal.stop_session_log();
        if stopped.is_some() {
            self.show_toast("Session logging stopped", cx);
        }
        stopped
    }

    pub fn set_triggers(&mut self, rules: &[TriggerRuleSpec], cx: &mut Context<Self>) {
        self.terminal.set_triggers(rules);
        self.cached_frame = None;
        cx.notify();
    }

    pub fn copy_last_command_output_to_clipboard(&mut self, cx: &mut Context<Self>) {
        if let Some(output) = self.terminal.last_command_output_text() {
            cx.write_to_clipboard(ClipboardItem::new_string(output));
            self.show_toast("Copied last command output", cx);
        } else {
            self.show_toast("No command output captured yet", cx);
        }
    }

    /// Immediately propagate OS window activation changes into `DEC 1004` focus reporting
    /// (`\x1b[I` / `\x1b[O`) without waiting for the next paint frame.
    pub fn sync_window_focus(
        &mut self,
        window_active: bool,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        let focused = window_active && self.focus_handle.is_focused(window);
        let focus_changed = self.is_focused != focused;
        self.is_focused = focused;
        self.terminal.set_focused(focused);
        if focus_changed {
            self.cursor_blink_visible = true;
        }
        let mut ui_cleared = false;
        if !focused {
            self.is_selecting = false;
            self.drag_select_pos = None;
            self._drag_scroll_task = None;
            self.alt_click_pending = None;
            self.mouse_reported_button = None;
            self.last_mouse_cell = None;
            self.last_mouse_pos = None;
            if self.shift_held {
                self.shift_held = false;
                ui_cleared = true;
            }
            if self.hovered_url.take().is_some() {
                ui_cleared = true;
            }
            if self.scrollbar_dragging.take().is_some() || self.scrollbar_hovered {
                self.scrollbar_hovered = false;
                ui_cleared = true;
            }
        }
        if (!focused && (self.ime_marked_text.take().is_some() || self.ime_selected_range.take().is_some()))
            || focus_changed
            || ui_cleared
        {
            cx.notify();
        }
    }

    pub fn write_broadcast_bytes(&self, bytes: &[u8]) {
        if self.exited.is_none() {
            self.terminal.write_bytes(bytes);
        }
    }

    pub fn write_broadcast_paste(&self, text: &str) {
        if self.exited.is_none() {
            self.terminal.paste_text(text);
        }
    }

    pub fn export_scrollback_text(&self) -> String {
        self.terminal.export_scrollback_text()
    }

    /// Latest local working directory reported via `OSC 7` (for local sessions only).
    pub fn current_working_dir(&self) -> Option<std::path::PathBuf> {
        if self.kind == SessionKind::Local {
            self.terminal.current_working_dir()
        } else {
            None
        }
    }

    pub fn set_font_size(&mut self, font_size: f32, cx: &mut Context<Self>) {
        self.font_config.size = font_size;
        self.cached_metrics = None;
        self.cached_frame = None;
        cx.notify();
    }

    pub fn set_font_config(&mut self, font_config: TerminalFontConfig, cx: &mut Context<Self>) {
        self.cached_fonts = build_font_variants(&font_config);
        self.font_config = font_config;
        self.cached_metrics = None;
        self.cached_frame = None;
        cx.notify();
    }

    pub fn set_theme(&mut self, theme: Theme, cx: &mut Context<Self>) {
        self.terminal.set_dark_theme(theme.is_dark());
        self.terminal.set_palette(theme.terminal_palette.clone());
        self.theme = theme;
        self.cached_frame = None;
        cx.notify();
    }

    pub fn set_cursor_style(&mut self, style: &str, cx: &mut Context<Self>) {
        let shape = match style {
            "beam" => TermCursorShape::Beam,
            "underline" => TermCursorShape::Underline,
            _ => TermCursorShape::Block,
        };
        self.terminal.set_cursor_shape(shape);
        self.cached_frame = None;
        cx.notify();
    }

    pub fn set_scrollback_lines(&mut self, lines: usize) {
        self.terminal.set_scrollback_lines(lines);
    }

    /// Explicitly release cached GPU textures from the window's sprite atlas before this
    /// terminal pane/tab is removed so closed inline-image sessions never leak VRAM.
    pub fn release_gpu_images(&mut self, window: &mut Window) {
        for (_, img) in self.gpu_images.drain() {
            let _ = window.drop_image(img);
        }
    }

    pub fn focus(&self, window: &mut Window, cx: &mut Context<Self>) {
        self.focus_handle.focus(window, cx);
        self.terminal.set_focused(window.is_window_active());
    }
}

impl Render for TerminalView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let _perf = crate::perf::span("terminal.render");
        self.is_focused = window.is_window_active() && self.focus_handle.is_focused(window);
        let theme = self.theme.clone();
        let display_offset = self.display_offset;
        let exited = self.exited.clone();
        let context_menu = self.context_menu;
        let has_selection = context_menu.is_some() && self.terminal.has_selection();
        let hovered_url = self.hovered_url.clone();
        let entity = cx.entity().clone();

        div()
            .id(("terminal-pane", self.id.as_u128() as usize))
            .relative()
            .size_full()
            .overflow_hidden()
            .bg(theme.terminal_bg)
            .child(
                div()
                    .id(("terminal-view", self.id.as_u128() as usize))
                    .key_context("Terminal")
                    .track_focus(&self.focus_handle)
                    .size_full()
                    .cursor(if context_menu.is_some()
                        || self.scrollbar_hovered
                        || self.scrollbar_dragging.is_some()
                    {
                        CursorStyle::Arrow
                    } else if hovered_url.is_some() {
                        CursorStyle::PointingHand
                    } else if self.is_selecting {
                        CursorStyle::IBeam
                    } else if self.terminal.mouse_reporting_active() && !self.shift_held {
                        CursorStyle::Arrow
                    } else {
                        CursorStyle::IBeam
                    })
                    .on_action(cx.listener(Self::copy))
                    .on_action(cx.listener(Self::copy_last_command_output))
                    .on_action(cx.listener(Self::paste))
                    .on_action(cx.listener(Self::select_all))
                    .on_action(cx.listener(Self::clear_terminal))
                    .on_action(cx.listener(Self::reset_terminal))
                    .on_action(cx.listener(Self::scroll_page_up))
                    .on_action(cx.listener(Self::scroll_page_down))
                    .on_action(cx.listener(Self::scroll_to_top))
                    .on_action(cx.listener(Self::scroll_to_bottom))
                    .on_action(cx.listener(Self::prev_prompt))
                    .on_action(cx.listener(Self::next_prompt))
                    .on_key_down(cx.listener(Self::on_key_down))
                    .on_key_up(cx.listener(Self::on_key_up))
                    .on_modifiers_changed(cx.listener(Self::on_modifiers_changed))
                    .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
                    .on_mouse_down(MouseButton::Middle, cx.listener(Self::on_middle_mouse_down))
                    .on_mouse_down(MouseButton::Right, cx.listener(Self::on_right_mouse_down))
                    .on_mouse_move(cx.listener(Self::on_mouse_move))
                    .on_hover(cx.listener(|this, hovered: &bool, _, cx| {
                        if !*hovered {
                            let mut changed = false;
                            this.last_mouse_pos = None;
                            if this.hovered_url.take().is_some() {
                                changed = true;
                            }
                            if this.scrollbar_hovered && this.scrollbar_dragging.is_none() {
                                this.scrollbar_hovered = false;
                                changed = true;
                            }
                            if changed {
                                cx.notify();
                            }
                        }
                    }))
                    .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
                    .on_mouse_up(MouseButton::Middle, cx.listener(Self::on_mouse_up))
                    .on_mouse_up(MouseButton::Right, cx.listener(Self::on_mouse_up))
                    .on_mouse_up_out(MouseButton::Left, cx.listener(Self::on_mouse_up))
                    .on_mouse_up_out(MouseButton::Middle, cx.listener(Self::on_mouse_up))
                    .on_mouse_up_out(MouseButton::Right, cx.listener(Self::on_mouse_up))
                    .on_scroll(cx.listener(Self::on_scroll))
                    .on_drop(cx.listener(Self::on_drop_paths))
                    .child(TerminalElement { view: entity }),
            )
            .when_some(context_menu, |this, pos| {
                const MENU_W: f32 = 208.0;
                const MENU_H: f32 = 344.0;
                let max_x = (f32::from(self.view_size.width) - MENU_W - 6.0).max(4.0);
                let max_y = (f32::from(self.view_size.height) - MENU_H - 6.0).max(4.0);
                let menu_x = px(f32::from(pos.x).clamp(4.0, max_x));
                let menu_y = px(f32::from(pos.y).clamp(4.0, max_y));
                let menu_id_seed = self.id.as_u128() as usize;
                let menu_theme = theme.clone();
                this.child(
                    div()
                        .id(("terminal-context-menu-backdrop", menu_id_seed))
                        .occlude()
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
                            cx.listener(|this, event: &MouseDownEvent, window, cx| {
                                this.on_right_mouse_down(event, window, cx);
                            }),
                        )
                        .child(
                            div()
                                .id(("terminal-context-menu", menu_id_seed))
                                .occlude()
                                .absolute()
                                .left(menu_x)
                                .top(menu_y)
                                .w(px(MENU_W))
                                .p(px(4.0))
                                .rounded(px(7.0))
                                .bg(menu_theme.tab_active_bg)
                                .border_1()
                                .border_color(menu_theme.tab_border)
                                .shadow_lg()
                                .flex()
                                .flex_col()
                                .gap(px(2.0))
                                .text_size(px(12.0))
                                .whitespace_nowrap()
                                .cursor_default()
                                .on_mouse_down_out(cx.listener(|this, _, _, cx| {
                                    if this.context_menu.take().is_some() {
                                        cx.notify();
                                    }
                                }))
                                .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                    cx.stop_propagation();
                                })
                                .on_mouse_down(MouseButton::Right, |_, _, cx| {
                                    cx.stop_propagation();
                                })
                                .child(
                                    div()
                                        .id("ctx-copy")
                                        .px(px(9.0))
                                        .py(px(5.0))
                                        .rounded(px(4.0))
                                        .text_color(if has_selection {
                                            menu_theme.text_primary
                                        } else {
                                            menu_theme.text_muted
                                        })
                                        .cursor_default()
                                        .hover(|h| h.bg(menu_theme.button_hover_bg))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, window, cx| {
                                                this.context_menu = None;
                                                this.copy(&Copy, window, cx);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("Copy"),
                                )
                                .child(
                                    div()
                                        .id("ctx-copy-last-output")
                                        .px(px(9.0))
                                        .py(px(5.0))
                                        .rounded(px(4.0))
                                        .text_color(menu_theme.text_primary)
                                        .cursor_default()
                                        .hover(|h| h.bg(menu_theme.button_hover_bg))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                this.context_menu = None;
                                                this.copy_last_command_output_to_clipboard(cx);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("Copy Last Output"),
                                )
                                .child(
                                    div()
                                        .id("ctx-paste")
                                        .px(px(9.0))
                                        .py(px(5.0))
                                        .rounded(px(4.0))
                                        .text_color(menu_theme.text_primary)
                                        .cursor_default()
                                        .hover(|h| h.bg(menu_theme.button_hover_bg))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, window, cx| {
                                                this.context_menu = None;
                                                this.paste(&Paste, window, cx);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("Paste"),
                                )
                                .child(
                                    div()
                                        .id("ctx-select-all")
                                        .px(px(9.0))
                                        .py(px(5.0))
                                        .rounded(px(4.0))
                                        .text_color(menu_theme.text_primary)
                                        .cursor_default()
                                        .hover(|h| h.bg(menu_theme.button_hover_bg))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, window, cx| {
                                                this.context_menu = None;
                                                this.select_all(&SelectAll, window, cx);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("Select All"),
                                )
                                .child(
                                    div()
                                        .id("ctx-clear")
                                        .px(px(9.0))
                                        .py(px(5.0))
                                        .rounded(px(4.0))
                                        .text_color(menu_theme.text_primary)
                                        .cursor_default()
                                        .hover(|h| h.bg(menu_theme.button_hover_bg))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, window, cx| {
                                                this.context_menu = None;
                                                this.clear_terminal(&ClearTerminal, window, cx);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("Clear Terminal"),
                                )
                                .child(
                                    div()
                                        .my(px(2.0))
                                        .h(px(1.0))
                                        .w_full()
                                        .bg(menu_theme.chrome_border),
                                )
                                .child(
                                    div()
                                        .id("ctx-connect-ssh-pane")
                                        .px(px(9.0))
                                        .py(px(5.0))
                                        .rounded(px(4.0))
                                        .text_color(menu_theme.text_primary)
                                        .cursor_default()
                                        .hover(|h| h.bg(menu_theme.button_hover_bg))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                this.context_menu = None;
                                                cx.emit(TerminalViewEvent::RequestConnectSsh);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("Connect SSH in This Pane…"),
                                )
                                .child(
                                    div()
                                        .id("ctx-quick-connect-pane")
                                        .px(px(9.0))
                                        .py(px(5.0))
                                        .rounded(px(4.0))
                                        .text_color(menu_theme.text_primary)
                                        .cursor_default()
                                        .hover(|h| h.bg(menu_theme.button_hover_bg))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                this.context_menu = None;
                                                cx.emit(TerminalViewEvent::RequestQuickConnectSsh);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("Quick Connect SSH…"),
                                )
                                .child(
                                    div()
                                        .id("ctx-restart-session")
                                        .px(px(9.0))
                                        .py(px(5.0))
                                        .rounded(px(4.0))
                                        .text_color(menu_theme.text_primary)
                                        .cursor_default()
                                        .hover(|h| h.bg(menu_theme.button_hover_bg))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                this.context_menu = None;
                                                cx.emit(TerminalViewEvent::RequestRestartSession);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("Restart Session"),
                                )
                                .child(
                                    div()
                                        .id("ctx-toggle-mcp-share")
                                        .px(px(9.0))
                                        .py(px(5.0))
                                        .rounded(px(4.0))
                                        .text_color(menu_theme.accent)
                                        .cursor_default()
                                        .hover(|h| h.bg(menu_theme.button_hover_bg))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                this.context_menu = None;
                                                cx.emit(TerminalViewEvent::RequestToggleShareMcp);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child(
                                            if crate::mcp::broker::global_broker()
                                                .shared_session_info(self.id)
                                                .is_some()
                                            {
                                                "Revoke MCP Access"
                                            } else {
                                                "Share Pane with MCP…"
                                            },
                                        ),
                                )
                                .when(self.kind == SessionKind::Ssh, |menu| {
                                    menu.child(
                                        div()
                                            .id("ctx-ssh-event-log")
                                            .px(px(9.0))
                                            .py(px(5.0))
                                            .rounded(px(4.0))
                                            .text_color(menu_theme.text_primary)
                                            .cursor_default()
                                            .hover(|h| h.bg(menu_theme.button_hover_bg))
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _, cx| {
                                                    this.context_menu = None;
                                                    cx.emit(TerminalViewEvent::RequestShowSshEventLog);
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("SSH Event Log…"),
                                    )
                                    .child(
                                        div()
                                            .id("ctx-ssh-rekey")
                                            .px(px(9.0))
                                            .py(px(5.0))
                                            .rounded(px(4.0))
                                            .text_color(menu_theme.text_primary)
                                            .cursor_default()
                                            .hover(|h| h.bg(menu_theme.button_hover_bg))
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _, cx| {
                                                    this.context_menu = None;
                                                    cx.emit(TerminalViewEvent::RequestTriggerSshRekey);
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("Trigger SSH Rekey"),
                                    )
                                    .child(
                                        div()
                                            .id("ctx-ssh-sigint")
                                            .px(px(9.0))
                                            .py(px(5.0))
                                            .rounded(px(4.0))
                                            .text_color(menu_theme.text_secondary)
                                            .cursor_default()
                                            .hover(|h| h.bg(menu_theme.button_hover_bg))
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _, cx| {
                                                    this.context_menu = None;
                                                    this.send_ssh_signal(fjord_ssh::SshSignal::Int, cx);
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("Send Signal: SIGINT"),
                                    )
                                    .child(
                                        div()
                                            .id("ctx-ssh-sigterm")
                                            .px(px(9.0))
                                            .py(px(5.0))
                                            .rounded(px(4.0))
                                            .text_color(menu_theme.text_secondary)
                                            .cursor_default()
                                            .hover(|h| h.bg(menu_theme.button_hover_bg))
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _, cx| {
                                                    this.context_menu = None;
                                                    this.send_ssh_signal(fjord_ssh::SshSignal::Term, cx);
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("Send Signal: SIGTERM"),
                                    )
                                    .child(
                                        div()
                                            .id("ctx-ssh-sigkill")
                                            .px(px(9.0))
                                            .py(px(5.0))
                                            .rounded(px(4.0))
                                            .text_color(menu_theme.text_secondary)
                                            .cursor_default()
                                            .hover(|h| h.bg(menu_theme.button_hover_bg))
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _, cx| {
                                                    this.context_menu = None;
                                                    this.send_ssh_signal(fjord_ssh::SshSignal::Kill, cx);
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("Send Signal: SIGKILL"),
                                    )
                                })
                                .child(
                                    div()
                                        .my(px(2.0))
                                        .h(px(1.0))
                                        .w_full()
                                        .bg(menu_theme.chrome_border),
                                )
                                .child(
                                    div()
                                        .id("ctx-split-right")
                                        .px(px(9.0))
                                        .py(px(5.0))
                                        .rounded(px(4.0))
                                        .text_color(menu_theme.text_primary)
                                        .cursor_default()
                                        .hover(|h| h.bg(menu_theme.button_hover_bg))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                this.context_menu = None;
                                                cx.emit(TerminalViewEvent::SplitRight);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("Split Right"),
                                )
                                .child(
                                    div()
                                        .id("ctx-split-down")
                                        .px(px(9.0))
                                        .py(px(5.0))
                                        .rounded(px(4.0))
                                        .text_color(menu_theme.text_primary)
                                        .cursor_default()
                                        .hover(|h| h.bg(menu_theme.button_hover_bg))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                this.context_menu = None;
                                                cx.emit(TerminalViewEvent::SplitDown);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("Split Down"),
                                )
                                .child(
                                    div()
                                        .id("ctx-close-pane")
                                        .px(px(9.0))
                                        .py(px(5.0))
                                        .rounded(px(4.0))
                                        .text_color(menu_theme.text_secondary)
                                        .cursor_default()
                                        .hover(|h| h.bg(menu_theme.button_hover_bg))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                this.context_menu = None;
                                                cx.emit(TerminalViewEvent::RequestClose);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("Close Pane"),
                                )
                                .child(
                                    div()
                                        .id("ctx-bottom")
                                        .px(px(9.0))
                                        .py(px(5.0))
                                        .rounded(px(4.0))
                                        .text_color(menu_theme.text_secondary)
                                        .cursor_default()
                                        .hover(|h| h.bg(menu_theme.button_hover_bg))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, window, cx| {
                                                this.context_menu = None;
                                                this.scroll_to_bottom(&ScrollToBottom, window, cx);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("Scroll to Bottom"),
                                )
                                .child(
                                    div()
                                        .id("ctx-reset-terminal")
                                        .px(px(9.0))
                                        .py(px(5.0))
                                        .rounded(px(4.0))
                                        .text_color(menu_theme.text_secondary)
                                        .cursor_default()
                                        .hover(|h| {
                                            h.bg(menu_theme.button_hover_bg)
                                                .text_color(menu_theme.text_primary)
                                        })
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                this.context_menu = None;
                                                this.reset_terminal_state(cx);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("Reset Terminal"),
                                )
                                .child(
                                    div()
                                        .id("ctx-export-log")
                                        .px(px(9.0))
                                        .py(px(5.0))
                                        .rounded(px(4.0))
                                        .text_color(menu_theme.text_secondary)
                                        .cursor_default()
                                        .hover(|h| {
                                            h.bg(menu_theme.button_hover_bg)
                                                .text_color(menu_theme.text_primary)
                                        })
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                this.context_menu = None;
                                                cx.emit(TerminalViewEvent::RequestExportScrollback);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("Export Scrollback…"),
                                )
                                .child({
                                    let logging = self.is_logging();
                                    div()
                                        .id("ctx-toggle-session-log")
                                        .px(px(9.0))
                                        .py(px(5.0))
                                        .rounded(px(4.0))
                                        .text_color(if logging {
                                            rgb(0xe06c75).into()
                                        } else {
                                            menu_theme.text_secondary
                                        })
                                        .cursor_default()
                                        .hover(|h| {
                                            h.bg(menu_theme.button_hover_bg)
                                                .text_color(menu_theme.text_primary)
                                        })
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                this.context_menu = None;
                                                cx.emit(TerminalViewEvent::RequestToggleSessionLog);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child(if logging {
                                            "Stop Session Logging"
                                        } else {
                                            "Start Session Logging…"
                                        })
                                }),
                        ),
                )
            })
            .when(self.search_open, |this| {
                this.child(self.render_search_bar(window, cx))
            })
            .when_some(self.toast_message.clone(), |this, toast| {
                let t = theme.clone();
                this.child(
                    div()
                        .absolute()
                        .bottom(px(12.0))
                        .right(px(14.0))
                        .px(px(10.0))
                        .py(px(5.0))
                        .rounded(px(6.0))
                        .bg(t.badge_bg)
                        .border_1()
                        .border_color(t.accent)
                        .text_size(px(11.5))
                        .text_color(t.text_primary)
                        .child(toast),
                )
            })
            .when_some(hovered_url, |this, link| {
                let t = theme.clone();
                let hint = if cfg!(target_os = "macos") {
                    "Cmd+Click"
                } else {
                    "Ctrl+Click"
                };
                this.child(
                    div()
                        .absolute()
                        .bottom(px(8.0))
                        .left(px(10.0))
                        .max_w(px(520.0))
                        .px(px(8.0))
                        .py(px(4.0))
                        .rounded(px(5.0))
                        .bg(t.badge_bg)
                        .border_1()
                        .border_color(t.tab_border)
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_ellipsis()
                        .text_size(px(11.0))
                        .text_color(t.text_secondary)
                        .child(format!(
                            "{hint}: {}",
                            fjord_ssh::sanitize_terminal_text(&link.url)
                        )),
                )
            })
            .when(display_offset > 0 && !self.search_open, |this| {
                this.child(
                    div()
                        .id("scrollback-badge")
                        .absolute()
                        .top(px(10.0))
                        .right(px(20.0))
                        .px(px(10.0))
                        .py(px(4.0))
                        .rounded(px(6.0))
                        .bg(theme.badge_bg)
                        .border_1()
                        .border_color(theme.tab_border)
                        .text_size(px(11.5))
                        .text_color(theme.text_secondary)
                        .cursor_pointer()
                        .hover(|s| s.text_color(theme.text_primary).bg(theme.button_hover_bg))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.terminal.scroll_to_bottom();
                            cx.notify();
                        }))
                        .child(format!("↑ {display_offset} lines · Bottom")),
                )
            })
            .when_some(self.render_ssh_reconnect_overlay(cx), |this, ov| this.child(ov))
            .when_some(
                exited.filter(|_| self.kind != SessionKind::Ssh),
                |this, exit| {
                    let msg = format!("Session {exit}. Press Enter to close.");
                    this.child(
                        div()
                            .absolute()
                            .bottom(px(12.0))
                            .left(px(12.0))
                            .right(px(12.0))
                            .px(px(12.0))
                            .py(px(8.0))
                            .rounded(px(7.0))
                            .bg(theme.badge_bg)
                            .border_1()
                            .border_color(theme.tab_border)
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(8.0))
                            .text_size(px(12.0))
                            .text_color(theme.text_secondary)
                            .child(msg)
                            .child(
                                div()
                                    .id("close-exited-tab")
                                    .px(px(8.0))
                                    .py(px(3.0))
                                    .rounded(px(4.0))
                                    .bg(theme.button_hover_bg)
                                    .text_color(theme.text_primary)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|_, _, _, cx| {
                                        cx.emit(TerminalViewEvent::RequestClose);
                                    }))
                                    .child("Close"),
                            ),
                    )
                },
            )
    }
}

impl TerminalView {
    fn render_ssh_reconnect_overlay(&self, cx: &mut Context<Self>) -> Option<gpui::AnyElement> {
        if self.kind != SessionKind::Ssh {
            return None;
        }
        let theme = self.theme.clone();
        let id_seed = self.id.as_u128() as usize;

        match &self.ssh_reconnect {
            SshReconnectState::Idle => None,
            SshReconnectState::Countdown {
                attempt,
                max_attempts,
                seconds_left,
                ..
            } => {
                let attempt = *attempt;
                let max_attempts = *max_attempts;
                let seconds_left = *seconds_left;
                let amber: gpui::Hsla = rgb(0xf0a040).into();
                let host_label = self
                    .ssh_config
                    .as_ref()
                    .map(|c| sanitize_terminal_text(&c.display_target()))
                    .unwrap_or_else(|| self.title.to_string());
                Some(
                    div()
                        .id(("ssh-reconnect-bar", id_seed))
                        .occlude()
                        .absolute()
                        .bottom(px(12.0))
                        .left(px(12.0))
                        .right(px(12.0))
                        .rounded(px(8.0))
                        .bg(theme.modal_bg())
                        .border_1()
                        .border_color(theme.modal_border())
                        .shadow_lg()
                        .overflow_hidden()
                        .cursor_default()
                        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                        .child(div().h(px(2.0)).w_full().bg(amber.opacity(0.75)))
                        .child(
                            div()
                                .px(px(12.0))
                                .py(px(9.0))
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap(px(10.0))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .flex()
                                        .items_center()
                                        .gap(px(10.0))
                                        .child(
                                            div()
                                                .flex_none()
                                                .px(px(7.0))
                                                .py(px(2.0))
                                                .rounded(px(4.0))
                                                .bg(amber.opacity(0.16))
                                                .border_1()
                                                .border_color(amber.opacity(0.45))
                                                .flex()
                                                .items_center()
                                                .gap(px(5.0))
                                                .child(
                                                    div()
                                                        .w(px(6.0))
                                                        .h(px(6.0))
                                                        .rounded_full()
                                                        .bg(amber),
                                                )
                                                .child(
                                                    div()
                                                        .text_size(px(10.0))
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(amber)
                                                        .child("OFFLINE"),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .overflow_hidden()
                                                .whitespace_nowrap()
                                                .text_ellipsis()
                                                .text_size(px(12.0))
                                                .text_color(theme.text_primary)
                                                .child(format!(
                                                    "{host_label} — retrying in {seconds_left}s ({attempt}/{max_attempts})"
                                                )),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex_none()
                                        .flex()
                                        .items_center()
                                        .gap(px(6.0))
                                        .child(
                                            div()
                                                .id(("ssh-reconnect-now", id_seed))
                                                .px(px(10.0))
                                                .py(px(4.0))
                                                .rounded(px(5.0))
                                                .bg(theme.accent)
                                                .text_size(px(11.5))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(theme.accent_fg)
                                                .cursor_pointer()
                                                .hover(|h| h.opacity(0.92))
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(|this, _, _, cx| {
                                                        this.trigger_manual_reconnect(cx);
                                                        cx.stop_propagation();
                                                    }),
                                                )
                                                .child("Retry now"),
                                        )
                                        .child(
                                            div()
                                                .id(("ssh-reconnect-pause", id_seed))
                                                .px(px(9.0))
                                                .py(px(4.0))
                                                .rounded(px(5.0))
                                                .bg(theme.modal_card_bg())
                                                .border_1()
                                                .border_color(theme.modal_border())
                                                .text_size(px(11.5))
                                                .text_color(theme.text_secondary)
                                                .cursor_pointer()
                                                .hover(|h| {
                                                    h.bg(theme.button_hover_bg)
                                                        .text_color(theme.text_primary)
                                                })
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(|this, _, _, cx| {
                                                        this.cancel_auto_reconnect(cx);
                                                        cx.stop_propagation();
                                                    }),
                                                )
                                                .child("Pause"),
                                        )
                                        .child(
                                            div()
                                                .id(("ssh-reconnect-close", id_seed))
                                                .px(px(9.0))
                                                .py(px(4.0))
                                                .rounded(px(5.0))
                                                .bg(theme.modal_card_bg())
                                                .border_1()
                                                .border_color(theme.modal_border())
                                                .text_size(px(11.5))
                                                .text_color(theme.text_secondary)
                                                .cursor_pointer()
                                                .hover(|h| {
                                                    h.bg(theme.button_hover_bg)
                                                        .text_color(theme.text_primary)
                                                })
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(|_, _, _, cx| {
                                                        cx.emit(TerminalViewEvent::RequestClose);
                                                        cx.stop_propagation();
                                                    }),
                                                )
                                                .child("Close"),
                                        ),
                                ),
                        )
                        .into_any_element(),
                )
            }
            SshReconnectState::Reconnecting {
                attempt,
                max_attempts,
            } => {
                let attempt = *attempt;
                let max_attempts = *max_attempts;
                let host_label = self
                    .ssh_config
                    .as_ref()
                    .map(|c| sanitize_terminal_text(&c.display_target()))
                    .unwrap_or_else(|| self.title.to_string());
                Some(
                    div()
                        .id(("ssh-reconnecting-bar", id_seed))
                        .occlude()
                        .absolute()
                        .bottom(px(12.0))
                        .left(px(12.0))
                        .right(px(12.0))
                        .rounded(px(8.0))
                        .bg(theme.modal_bg())
                        .border_1()
                        .border_color(theme.modal_border())
                        .shadow_lg()
                        .overflow_hidden()
                        .cursor_default()
                        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                        .child(div().h(px(2.0)).w_full().bg(theme.accent.opacity(0.85)))
                        .child(
                            div()
                                .px(px(12.0))
                                .py(px(9.0))
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap(px(10.0))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .flex()
                                        .items_center()
                                        .gap(px(10.0))
                                        .child(
                                            div()
                                                .flex_none()
                                                .px(px(7.0))
                                                .py(px(2.0))
                                                .rounded(px(4.0))
                                                .bg(theme.accent.opacity(0.16))
                                                .border_1()
                                                .border_color(theme.accent.opacity(0.45))
                                                .flex()
                                                .items_center()
                                                .gap(px(5.0))
                                                .child(
                                                    div()
                                                        .w(px(6.0))
                                                        .h(px(6.0))
                                                        .rounded_full()
                                                        .bg(theme.accent),
                                                )
                                                .child(
                                                    div()
                                                        .text_size(px(10.0))
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(theme.accent)
                                                        .child("CONNECTING"),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .overflow_hidden()
                                                .whitespace_nowrap()
                                                .text_ellipsis()
                                                .text_size(px(12.0))
                                                .text_color(theme.text_primary)
                                                .child(format!(
                                                    "Establishing SSH session to {host_label} ({attempt}/{max_attempts})…"
                                                )),
                                        ),
                                )
                                .child(
                                    div()
                                        .id(("ssh-reconnecting-cancel", id_seed))
                                        .flex_none()
                                        .px(px(9.0))
                                        .py(px(4.0))
                                        .rounded(px(5.0))
                                        .bg(theme.modal_card_bg())
                                        .border_1()
                                        .border_color(theme.modal_border())
                                        .text_size(px(11.5))
                                        .text_color(theme.text_secondary)
                                        .cursor_pointer()
                                        .hover(|h| {
                                            h.bg(theme.button_hover_bg)
                                                .text_color(theme.text_primary)
                                        })
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|_, _, _, cx| {
                                                cx.emit(TerminalViewEvent::RequestClose);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("Close"),
                                ),
                        )
                        .into_any_element(),
                )
            }
            SshReconnectState::Failed {
                reason,
                attempts_made,
                dismissed_to_scrollback,
            } => {
                let reason_text = reason.clone();
                let attempts_made = *attempts_made;
                if *dismissed_to_scrollback {
                    return Some(self.render_disconnected_bottom_bar(
                        &reason_text,
                        true,
                        id_seed,
                        &theme,
                        cx,
                    ));
                }
                let target_spec = self
                    .ssh_config
                    .as_ref()
                    .map(|c| {
                        format!(
                            "{}@{}:{}",
                            sanitize_terminal_text(&c.username),
                            sanitize_terminal_text(&c.host),
                            c.port
                        )
                    })
                    .unwrap_or_else(|| self.title.to_string());
                let badge_label = if self.ever_connected {
                    "CONNECTION LOST"
                } else {
                    "UNREACHABLE"
                };
                let headline = if attempts_made > 1 {
                    format!("Could not reconnect after {attempts_made} attempts")
                } else {
                    "SSH session could not be established".to_string()
                };
                let log_lines: Vec<String> = if self.ssh_connection_log.is_empty() {
                    vec![reason_text.clone()]
                } else {
                    self.ssh_connection_log.clone()
                };
                let copy_payload = log_lines.join("\n");
                let err_red: gpui::Hsla = rgb(0xe06c75).into();
                let show_view_output = self.ever_connected;
                let mono_font = self.font_config.family.clone();

                Some(
                    div()
                        .id(("ssh-failed-backdrop", id_seed))
                        .occlude()
                        .absolute()
                        .inset_0()
                        .bg(theme.overlay_backdrop)
                        .flex()
                        .items_center()
                        .justify_center()
                        .p(px(20.0))
                        .cursor_default()
                        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                        .child(
                            div()
                                .id(("ssh-failed-card", id_seed))
                                .w(px(504.0))
                                .max_w(relative(0.95))
                                .rounded(px(10.0))
                                .bg(theme.modal_bg())
                                .border_1()
                                .border_color(theme.modal_border())
                                .shadow_lg()
                                .overflow_hidden()
                                .flex()
                                .flex_col()
                                // Top crimson hairline accent
                                .child(div().h(px(2.0)).w_full().bg(err_red.opacity(0.85)))
                                // Header strip matching Fjord modal/view chrome
                                .child(
                                    div()
                                        .px(px(18.0))
                                        .py(px(12.0))
                                        .bg(theme.modal_sidebar_bg())
                                        .border_b_1()
                                        .border_color(theme.modal_border())
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .gap(px(10.0))
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .flex()
                                                .items_center()
                                                .gap(px(8.0))
                                                .child(
                                                    div()
                                                        .flex_none()
                                                        .px(px(6.0))
                                                        .py(px(2.0))
                                                        .rounded(px(4.0))
                                                        .bg(err_red.opacity(0.16))
                                                        .border_1()
                                                        .border_color(err_red.opacity(0.45))
                                                        .text_size(px(10.0))
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(err_red)
                                                        .child(badge_label),
                                                )
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .min_w_0()
                                                        .font_family(mono_font.clone())
                                                        .overflow_hidden()
                                                        .whitespace_nowrap()
                                                        .text_ellipsis()
                                                        .text_size(px(12.0))
                                                        .text_color(theme.text_primary)
                                                        .child(target_spec),
                                                ),
                                        )
                                        .when(attempts_made > 1, |row| {
                                            row.child(
                                                div()
                                                    .flex_none()
                                                    .text_size(px(11.0))
                                                    .text_color(theme.text_muted)
                                                    .child(format!("{attempts_made} attempts")),
                                            )
                                        }),
                                )
                                // Body: summary + monospace diagnostic transcript
                                .child(
                                    div()
                                        .p(px(18.0))
                                        .flex()
                                        .flex_col()
                                        .gap(px(12.0))
                                        .child(
                                            div()
                                                .flex()
                                                .flex_col()
                                                .gap(px(4.0))
                                                .child(
                                                    div()
                                                        .text_size(px(13.5))
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(theme.text_primary)
                                                        .child(headline),
                                                )
                                                .child(
                                                    div()
                                                        .text_size(px(11.5))
                                                        .text_color(theme.text_secondary)
                                                        .child(reason_text),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .rounded(px(8.0))
                                                .bg(theme.modal_input_bg())
                                                .border_1()
                                                .border_color(theme.chrome_border)
                                                .overflow_hidden()
                                                .flex()
                                                .flex_col()
                                                .child(
                                                    div()
                                                        .px(px(10.0))
                                                        .py(px(6.0))
                                                        .bg(theme.modal_sidebar_bg())
                                                        .border_b_1()
                                                        .border_color(theme.modal_border())
                                                        .flex()
                                                        .items_center()
                                                        .justify_between()
                                                        .child(
                                                            div()
                                                                .text_size(px(10.0))
                                                                .font_weight(FontWeight::MEDIUM)
                                                                .text_color(theme.text_muted)
                                                                .child("SESSION DIAGNOSTICS"),
                                                        )
                                                        .child(
                                                            div()
                                                                .id((
                                                                    "ssh-failed-copy-logs",
                                                                    id_seed,
                                                                ))
                                                                .px(px(7.0))
                                                                .py(px(2.0))
                                                                .rounded(px(4.0))
                                                                .bg(theme.modal_card_bg())
                                                                .border_1()
                                                                .border_color(theme.modal_border())
                                                                .text_size(px(10.5))
                                                                .text_color(theme.text_secondary)
                                                                .cursor_pointer()
                                                                .hover(|h| {
                                                                    h.bg(theme.button_hover_bg)
                                                                        .text_color(
                                                                            theme.text_primary,
                                                                        )
                                                                })
                                                                .on_mouse_down(
                                                                    MouseButton::Left,
                                                                    cx.listener(
                                                                        move |this, _, _, cx| {
                                                                            cx.write_to_clipboard(
                                                                                ClipboardItem::new_string(
                                                                                    copy_payload.clone(),
                                                                                ),
                                                                            );
                                                                            this.show_toast(
                                                                                "Diagnostic log copied",
                                                                                cx,
                                                                            );
                                                                            cx.stop_propagation();
                                                                        },
                                                                    ),
                                                                )
                                                                .child("Copy"),
                                                        ),
                                                )
                                                .child(
                                                    div()
                                                        .id(("ssh-failed-log-scroll", id_seed))
                                                        .track_scroll(&self.ssh_log_scroll)
                                                        .overflow_y_scroll()
                                                        .max_h(px(196.0))
                                                        .p(px(10.0))
                                                        .font_family(mono_font)
                                                        .flex()
                                                        .flex_col()
                                                        .gap(px(4.0))
                                                        .children(
                                                            log_lines.into_iter().enumerate().map(
                                                                |(idx, line)| {
                                                                    let lower =
                                                                        line.to_ascii_lowercase();
                                                                    let is_err = lower
                                                                        .contains("failed")
                                                                        || lower.contains("error")
                                                                        || lower
                                                                            .contains("timed out")
                                                                        || lower
                                                                            .contains("refused")
                                                                        || lower.contains("closed")
                                                                        || lower
                                                                            .contains("terminated")
                                                                        || lower.contains("denied");
                                                                    let bar_color: gpui::Hsla =
                                                                        if is_err {
                                                                            err_red
                                                                        } else {
                                                                            theme.chrome_border
                                                                        };
                                                                    div()
                                                                        .flex()
                                                                        .items_start()
                                                                        .gap(px(8.0))
                                                                        .pl(px(6.0))
                                                                        .border_l_2()
                                                                        .border_color(bar_color)
                                                                        .child(
                                                                            div()
                                                                                .flex_none()
                                                                                .text_size(px(10.5))
                                                                                .text_color(
                                                                                    theme.text_muted,
                                                                                )
                                                                                .child(format!(
                                                                                    "{:02}",
                                                                                    idx + 1
                                                                                )),
                                                                        )
                                                                        .child(
                                                                            div()
                                                                                .flex_1()
                                                                                .min_w_0()
                                                                                .text_size(px(11.0))
                                                                                .text_color(
                                                                                    if is_err {
                                                                                        err_red
                                                                                    } else {
                                                                                        theme.text_secondary
                                                                                    },
                                                                                )
                                                                                .child(line),
                                                                        )
                                                                },
                                                            ),
                                                        ),
                                                ),
                                        ),
                                )
                                // Footer strip matching Settings & Connection Editor
                                .child(
                                    div()
                                        .px(px(18.0))
                                        .py(px(11.0))
                                        .bg(theme.modal_sidebar_bg())
                                        .border_t_1()
                                        .border_color(theme.modal_border())
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .gap(px(8.0))
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap(px(8.0))
                                                .child(
                                                    div()
                                                        .id(("ssh-failed-close", id_seed))
                                                        .px(px(11.0))
                                                        .py(px(5.0))
                                                        .rounded(px(6.0))
                                                        .bg(theme.modal_card_bg())
                                                        .border_1()
                                                        .border_color(theme.modal_border())
                                                        .text_size(px(12.0))
                                                        .text_color(theme.text_secondary)
                                                        .cursor_pointer()
                                                        .hover(|h| {
                                                            h.bg(theme.button_hover_bg)
                                                                .text_color(theme.text_primary)
                                                        })
                                                        .on_mouse_down(
                                                            MouseButton::Left,
                                                            cx.listener(|_, _, _, cx| {
                                                                cx.emit(
                                                                    TerminalViewEvent::RequestClose,
                                                                );
                                                                cx.stop_propagation();
                                                            }),
                                                        )
                                                        .child("Close"),
                                                )
                                                .child(
                                                    div()
                                                        .id(("ssh-failed-edit-host", id_seed))
                                                        .px(px(11.0))
                                                        .py(px(5.0))
                                                        .rounded(px(6.0))
                                                        .bg(theme.modal_card_bg())
                                                        .border_1()
                                                        .border_color(theme.modal_border())
                                                        .text_size(px(12.0))
                                                        .text_color(theme.text_secondary)
                                                        .cursor_pointer()
                                                        .hover(|h| {
                                                            h.bg(theme.button_hover_bg)
                                                                .text_color(theme.text_primary)
                                                        })
                                                        .on_mouse_down(
                                                            MouseButton::Left,
                                                            cx.listener(|_, _, _, cx| {
                                                                cx.emit(
                                                                    TerminalViewEvent::RequestEditHost,
                                                                );
                                                                cx.stop_propagation();
                                                            }),
                                                        )
                                                        .child("Host settings…"),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap(px(8.0))
                                                .when(show_view_output, |row| {
                                                    row.child(
                                                        div()
                                                            .id(("ssh-failed-view-output", id_seed))
                                                            .px(px(10.0))
                                                            .py(px(5.0))
                                                            .rounded(px(6.0))
                                                            .text_size(px(12.0))
                                                            .text_color(theme.text_secondary)
                                                            .cursor_pointer()
                                                            .hover(|h| {
                                                                h.bg(theme.button_hover_bg)
                                                                    .text_color(theme.text_primary)
                                                            })
                                                            .on_mouse_down(
                                                                MouseButton::Left,
                                                                cx.listener(|this, _, _, cx| {
                                                                    if let SshReconnectState::Failed {
                                                                        dismissed_to_scrollback,
                                                                        ..
                                                                    } = &mut this.ssh_reconnect
                                                                    {
                                                                        *dismissed_to_scrollback =
                                                                            true;
                                                                    }
                                                                    cx.notify();
                                                                    cx.stop_propagation();
                                                                }),
                                                            )
                                                            .child("Show output"),
                                                    )
                                                })
                                                .child(
                                                    div()
                                                        .id(("ssh-failed-retry", id_seed))
                                                        .px(px(14.0))
                                                        .py(px(5.0))
                                                        .rounded(px(6.0))
                                                        .bg(theme.accent)
                                                        .text_size(px(12.0))
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(theme.accent_fg)
                                                        .cursor_pointer()
                                                        .hover(|h| h.opacity(0.92))
                                                        .on_mouse_down(
                                                            MouseButton::Left,
                                                            cx.listener(|this, _, _, cx| {
                                                                this.trigger_manual_reconnect(cx);
                                                                cx.stop_propagation();
                                                            }),
                                                        )
                                                        .child("Reconnect"),
                                                ),
                                        ),
                                ),
                        )
                        .into_any_element(),
                )
            }
            SshReconnectState::Paused { reason } => Some(self.render_disconnected_bottom_bar(
                reason,
                !self.ssh_connection_log.is_empty(),
                id_seed,
                &theme,
                cx,
            )),
        }
    }

    fn render_disconnected_bottom_bar(
        &self,
        reason: &str,
        can_show_log: bool,
        id_seed: usize,
        theme: &Theme,
        cx: &mut Context<Self>,
    ) -> gpui::AnyElement {
        div()
            .id(("ssh-paused-bar", id_seed))
            .occlude()
            .absolute()
            .bottom(px(12.0))
            .left(px(12.0))
            .right(px(12.0))
            .px(px(12.0))
            .py(px(8.0))
            .rounded(px(7.0))
            .bg(theme.modal_bg())
            .border_1()
            .border_color(theme.modal_border())
            .shadow_md()
            .flex()
            .items_center()
            .justify_between()
            .gap(px(8.0))
            .text_size(px(12.0))
            .text_color(theme.text_secondary)
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .child(format!("{reason} · Press Enter or R to reconnect.")),
            )
            .child(
                div()
                    .flex_none()
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .when(can_show_log, |row| {
                        row.child(
                            div()
                                .id(("ssh-paused-show-log", id_seed))
                                .px(px(9.0))
                                .py(px(3.0))
                                .rounded(px(4.0))
                                .bg(theme.button_hover_bg)
                                .text_color(theme.text_secondary)
                                .cursor_pointer()
                                .hover(|h| h.text_color(theme.text_primary))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        let r = match &this.ssh_reconnect {
                                            SshReconnectState::Paused { reason }
                                            | SshReconnectState::Failed { reason, .. } => {
                                                reason.clone()
                                            }
                                            _ => "Connection failed".to_string(),
                                        };
                                        this.ssh_reconnect = SshReconnectState::Failed {
                                            reason: r,
                                            attempts_made: 1,
                                            dismissed_to_scrollback: false,
                                        };
                                        cx.notify();
                                        cx.stop_propagation();
                                    }),
                                )
                                .child("Log"),
                        )
                    })
                    .child(
                        div()
                            .id(("ssh-paused-reconnect", id_seed))
                            .px(px(10.0))
                            .py(px(3.0))
                            .rounded(px(4.0))
                            .bg(theme.accent)
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme.accent_fg)
                            .cursor_pointer()
                            .hover(|h| h.opacity(0.92))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.trigger_manual_reconnect(cx);
                                    cx.stop_propagation();
                                }),
                            )
                            .child("Reconnect"),
                    )
                    .child(
                        div()
                            .id(("ssh-paused-close", id_seed))
                            .px(px(8.0))
                            .py(px(3.0))
                            .rounded(px(4.0))
                            .bg(theme.button_hover_bg)
                            .text_color(theme.text_primary)
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|_, _, _, cx| {
                                    cx.emit(TerminalViewEvent::RequestClose);
                                    cx.stop_propagation();
                                }),
                            )
                            .child("Close"),
                    ),
            )
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::make_event_sink;
    use fjord_ssh::SessionExit;
    use fjord_term::TerminalEvent;

    #[test]
    fn event_sink_reserves_capacity_for_exit_under_title_flood() {
        let (tx, rx) = async_channel::bounded::<TerminalEvent>(512);
        let sink = make_event_sink(tx);

        // Simulate a hostile or runaway remote program flooding OSC title updates.
        for i in 0..600 {
            sink(TerminalEvent::Title(format!("flood-{i}")));
        }
        // Critical lifecycle event must still be accepted without being dropped.
        sink(TerminalEvent::Exit(SessionExit::from_code(Some(0))));

        let mut saw_exit = false;
        let mut title_count = 0usize;
        while let Ok(ev) = rx.try_recv() {
            match ev {
                TerminalEvent::Title(_) => title_count += 1,
                TerminalEvent::Exit(exit) if exit.code == Some(0) => saw_exit = true,
                _ => {}
            }
        }
        assert!(title_count <= 384);
        assert!(saw_exit, "TerminalEvent::Exit must not be starved by OSC title floods");
    }
}

