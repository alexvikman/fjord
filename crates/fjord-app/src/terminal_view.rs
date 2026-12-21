//! GPU-accelerated GPUI view and custom `Element` for rendering a `fjord_term::Terminal`.

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::Arc;
use std::time::{Duration, Instant};

use fjord_ssh::pty::LocalPtyConfig;
use fjord_ssh::ssh::{SshConfig, sanitize_terminal_text};
use fjord_ssh::{SessionExit, SessionSize};
use fjord_term::input::{OptionAsAlt, encode_key_with_options};
use fjord_term::{
    CellSide, KeyModifiers, MouseButton as TermMouseButton, MouseEventKind, ProgressState,
    RenderCell, RenderSnapshot, SearchMatch, TermCursorShape, TermSelectionType, Terminal,
    TerminalEvent, TerminalNotification, UnderlineKind, UnderlineSpan, UrlMatch,
    suspicious_url_reason,
};
use gpui::{
    App, BorderStyle, Bounds, ClipboardItem, Context, Corners, CursorStyle, Edges, Element,
    ElementId, ElementInputHandler, Entity, EntityInputHandler, EventEmitter, ExternalPaths,
    FocusHandle, Focusable, Font, FontFeatures, FontStyle, FontWeight, GlobalElementId,
    KeyDownEvent, LayoutId, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent,
    PathBuilder, Pixels, Point, PromptButton, PromptLevel, RenderImage, ScrollDelta, ScrollEvent,
    ShapedLine, SharedString, StrikethroughStyle, Style, Task, TextAlign, TextRun, UTF16Selection,
    UnderlineStyle, Window, div, fill, point, prelude::*, px, quad, relative, rgb, rgba, size,
    transparent_black,
};
use tracing::warn;
use uuid::Uuid;

use crate::actions::{
    ClearTerminal, Copy, NextPrompt, Paste, PrevPrompt, ResetTerminal, ScrollPageDown,
    ScrollPageUp, ScrollToBottom,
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
fn snap_px(value: Pixels, scale_factor: f32) -> Pixels {
    let scale = scale_factor.max(1.0);
    px((f32::from(value) * scale).round() / scale)
}

/// Events emitted by `TerminalView` up to the `Workspace`.
#[derive(Debug, Clone)]
pub enum TerminalViewEvent {
    Focused,
    TitleChanged,
    Exited,
    RequestClose,
    RequestReconnect,
    RequestExportScrollback,
    SplitRight,
    SplitDown,
    Bell,
    Activity,
    CommandFinished {
        exit_code: Option<i32>,
        duration_secs: u64,
    },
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
    snapshot: Arc<RenderSnapshot>,
    shaped_rows: Arc<Vec<CachedRow>>,
}

/// Interactive GPUI entity owning one terminal session.
pub struct TerminalView {
    id: Uuid,
    kind: SessionKind,
    ssh_config: Option<SshConfig>,
    terminal: Terminal,
    title: SharedString,
    exited: Option<SessionExit>,
    focus_handle: FocusHandle,
    theme: Theme,
    font_config: TerminalFontConfig,
    cached_fonts: [Font; 4],
    cached_metrics: Option<(MetricsKey, Pixels, Pixels)>,
    cached_frame: Option<CachedFrame>,
    gpu_images: HashMap<u32, Arc<RenderImage>>,
    cell_width: Pixels,
    line_height: Pixels,
    grid_origin: Point<Pixels>,
    view_origin: Point<Pixels>,
    context_menu: Option<Point<Pixels>>,
    is_selecting: bool,
    drag_select_pos: Option<Point<Pixels>>,
    _drag_scroll_task: Option<Task<()>>,
    mouse_reported_button: Option<TermMouseButton>,
    last_mouse_cell: Option<(usize, usize)>,
    hovered_url: Option<UrlMatch>,
    scroll_pixel_remainder: f32,
    scroll_pixel_remainder_x: f32,
    display_offset: usize,
    option_as_alt: OptionAsAlt,
    ime_marked_text: Option<String>,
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
    copy_on_select: bool,
    progress: ProgressState,
    cached_foreground_app: Option<String>,
    cached_cwd_display: Option<String>,
    last_output_at: Option<Instant>,
    last_redraw_at: Instant,
    last_activity_emit: Instant,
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
        let utf16_units: Vec<u16> = marked.encode_utf16().collect();
        let start = range_utf16.start.min(utf16_units.len());
        let end = range_utf16.end.min(utf16_units.len()).max(start);
        *adjusted_range = Some(start..end);
        String::from_utf16(&utf16_units[start..end]).ok()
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
        Some(UTF16Selection {
            range: len..len,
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
        if self.ime_marked_text.take().is_some() {
            cx.notify();
        }
    }

    fn replace_text_in_range(
        &mut self,
        _range_utf16: Option<Range<usize>>,
        new_text: &str,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.ime_marked_text = None;
        if self.exited.is_some() || new_text.is_empty() {
            cx.notify();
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
        _new_selected_range: Option<Range<usize>>,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.exited.is_some() {
            self.ime_marked_text = None;
            return;
        }
        self.ime_marked_text = (!new_text.is_empty()).then(|| new_text.to_string());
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
    move |event| {
        // Wakeup bursts can safely coalesce when the channel is already full.
        if matches!(
            event,
            TerminalEvent::Wakeup | TerminalEvent::DeferredWakeup(_)
        ) {
            let _ = tx.try_send(event);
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
        cx: &mut App,
    ) -> anyhow::Result<Entity<Self>> {
        let (tx, rx) = async_channel::bounded::<TerminalEvent>(512);
        let pty_cfg = LocalPtyConfig {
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
                        let mut deferred_delay: Option<Duration> = None;
                        for event in pending {
                            match event {
                                TerminalEvent::Wakeup => {
                                    saw_wakeup = true;
                                    saw_output = true;
                                }
                                TerminalEvent::DeferredWakeup(delay) => {
                                    saw_output = true;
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
                                    if !trimmed.is_empty() {
                                        this.title = trimmed.to_string().into();
                                        cx.emit(TerminalViewEvent::TitleChanged);
                                        needs_chrome_redraw = true;
                                    }
                                }
                                TerminalEvent::ResetTitle => {
                                    this.title =
                                        sanitize_terminal_text(this.terminal.default_label()).into();
                                    cx.emit(TerminalViewEvent::TitleChanged);
                                    needs_chrome_redraw = true;
                                }
                                TerminalEvent::CwdChanged(path) => {
                                    if this.kind == SessionKind::Local {
                                        let next = Some(shorten_home_path(&path.display().to_string()));
                                        if this.cached_cwd_display != next {
                                            this.cached_cwd_display = next;
                                            cx.emit(TerminalViewEvent::TitleChanged);
                                            needs_chrome_redraw = true;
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
                                TerminalEvent::Exit(exit) => {
                                    let keep_open_for_ssh_error = this.kind == SessionKind::Ssh
                                        && (exit.code == Some(255) || exit.signal.is_some());
                                    this.exited = Some(exit);
                                    if keep_open_for_ssh_error {
                                        // Keep SSH transport/auth failures visible so the error can be read.
                                        cx.emit(TerminalViewEvent::Exited);
                                        needs_chrome_redraw = true;
                                    } else {
                                        // Interactive shells return the last command's status (e.g. 130 after Ctrl+C)
                                        // on Ctrl+D / exit; close the pane/tab immediately.
                                        cx.emit(TerminalViewEvent::RequestClose);
                                    }
                                }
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
            context_menu: None,
            is_selecting: false,
            drag_select_pos: None,
            _drag_scroll_task: None,
            mouse_reported_button: None,
            last_mouse_cell: None,
            hovered_url: None,
            scroll_pixel_remainder: 0.0,
            scroll_pixel_remainder_x: 0.0,
            display_offset: 0,
            option_as_alt: OptionAsAlt::Smart,
            ime_marked_text: None,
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
            copy_on_select: false,
            progress: ProgressState::None,
            cached_foreground_app: None,
            cached_cwd_display: initial_cwd_display,
            last_output_at: None,
            last_redraw_at: Instant::now() - Duration::from_secs(1),
            last_activity_emit: Instant::now() - Duration::from_secs(1),
            deferred_flush_deadline: None,
            deferred_flush_task: None,
            _menu_task: None,
            _event_task: event_task,
            _metadata_task: metadata_task,
        }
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

    pub fn is_exited(&self) -> bool {
        self.exited.is_some()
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
        let is_exited = self.exited.is_some();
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
            && (self.terminal.is_command_running()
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

    pub fn set_copy_on_select(&mut self, enabled: bool) {
        self.copy_on_select = enabled;
    }

    pub fn set_option_as_alt(&mut self, mode: OptionAsAlt) {
        self.option_as_alt = mode;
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
        self.is_focused = focused;
        self.terminal.set_focused(focused);
        if !focused && self.ime_marked_text.take().is_some() {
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

    pub fn focus(&self, window: &mut Window, cx: &mut Context<Self>) {
        self.focus_handle.focus(window, cx);
        self.terminal.set_focused(true);
    }

    pub fn send_text(&self, text: &str) {
        self.terminal.write_bytes(text.as_bytes());
    }

    /// Open and focus the inline scrollback search bar (`Cmd+F` / `Ctrl+Shift+F`), pre-filling
    /// from any single-line terminal selection.
    pub fn open_search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.search_open = true;
        self.context_menu = None;
        if let Some(selected) = self.terminal.selection_text() {
            let trimmed = selected.trim();
            if !trimmed.is_empty() && !trimmed.contains('\n') && trimmed.chars().count() <= 200 {
                self.search_query.set_text(trimmed.to_string());
                self.search_query.select_all();
            }
        }
        self.search_focus_handle.focus(window, cx);
        if !self.search_query.is_empty() {
            self.run_search(true);
        }
        cx.notify();
    }

    fn close_search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.search_open = false;
        self.search_matches.clear();
        self.search_error = None;
        self.focus_handle.focus(window, cx);
        self.terminal.set_focused(true);
        cx.notify();
    }

    fn run_search(&mut self, jump_to_latest: bool) {
        if self.search_query.is_empty() {
            self.search_matches.clear();
            self.search_active_idx = 0;
            self.search_error = None;
            return;
        }
        let query = self.search_query.text();
        match self.terminal.search(
            &query,
            self.search_case_sensitive,
            self.search_regex,
        ) {
            Ok(matches) => {
                self.search_error = None;
                self.search_matches = matches;
                if self.search_matches.is_empty() {
                    self.search_active_idx = 0;
                } else {
                    if jump_to_latest || self.search_active_idx >= self.search_matches.len() {
                        // Start at the most recent (bottom-most) match.
                        self.search_active_idx = self.search_matches.len() - 1;
                    }
                    let line = self.search_matches[self.search_active_idx].line;
                    self.terminal.scroll_to_line(line);
                }
            }
            Err(err) => {
                self.search_matches.clear();
                self.search_active_idx = 0;
                self.search_error = Some(err);
            }
        }
    }

    fn step_search(&mut self, forward: bool, cx: &mut Context<Self>) {
        if self.search_matches.is_empty() {
            self.run_search(true);
            cx.notify();
            return;
        }
        let len = self.search_matches.len();
        self.search_active_idx = if forward {
            (self.search_active_idx + 1) % len
        } else if self.search_active_idx == 0 {
            len - 1
        } else {
            self.search_active_idx - 1
        };
        let line = self.search_matches[self.search_active_idx].line;
        self.terminal.scroll_to_line(line);
        cx.notify();
    }

    fn on_search_key_down(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let key = event.keystroke.key.as_str();
        let mods = event.keystroke.modifiers;

        match key {
            "escape" => {
                self.close_search(window, cx);
                cx.stop_propagation();
                return;
            }
            "enter" => {
                // Enter steps down (next match), Shift+Enter steps up (previous match).
                self.step_search(!mods.shift, cx);
                cx.stop_propagation();
                return;
            }
            _ => {}
        }

        if mods.control && key == "u" {
            self.search_query.clear();
            self.run_search(true);
            cx.notify();
            cx.stop_propagation();
            return;
        }

        let outcome = self.search_query.handle_key_down(event, false, cx);
        if outcome.handled {
            if outcome.text_changed {
                self.run_search(true);
            }
            cx.notify();
            cx.stop_propagation();
        }
    }

    fn render_search_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = self.theme.clone();
        let query_empty = self.search_query.is_empty();
        let count_text: SharedString = if self.search_error.is_some() {
            "Invalid regex".into()
        } else if query_empty {
            "".into()
        } else if self.search_matches.is_empty() {
            "0 / 0".into()
        } else {
            format!("{} / {}", self.search_active_idx + 1, self.search_matches.len()).into()
        };
        let case_on = self.search_case_sensitive;
        let regex_on = self.search_regex;
        let search_weak = cx.entity().downgrade();

        div()
            .id(("term-search-bar", self.id.as_u128() as usize))
            .occlude()
            .track_focus(&self.search_focus_handle)
            .on_key_down(cx.listener(Self::on_search_key_down))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, window, cx| {
                    this.search_focus_handle.focus(window, cx);
                    cx.stop_propagation();
                }),
            )
            .absolute()
            .top(px(10.0))
            .right(px(14.0))
            .w(px(360.0))
            .px(px(8.0))
            .py(px(6.0))
            .rounded(px(8.0))
            .bg(theme.tab_active_bg)
            .border_1()
            .border_color(if self.search_error.is_some() {
                rgb(0xe06c75).into()
            } else {
                theme.accent
            })
            .flex()
            .items_center()
            .gap(px(5.0))
            .cursor_default()
            // Search input field
            .child(div().flex_1().min_w_0().child(render_text_field(
                ("term-search-input", self.id.as_u128() as usize),
                &self.search_query,
                "Find in scrollback…",
                true,
                TextFieldStyle {
                    font_family: self.font_config.family.clone(),
                    font_size: px(12.0),
                    height: px(24.0),
                    padding_x: px(7.0),
                    radius: px(5.0),
                    bg: theme.chrome_bg,
                    border: theme.tab_border,
                    focused_border: theme.tab_border,
                    text_color: theme.text_primary,
                    placeholder_color: theme.text_muted,
                    caret_color: theme.accent,
                    selection_bg: theme.accent.opacity(0.32),
                    masked: false,
                },
                move |window, cx| {
                    if let Some(entity) = search_weak.upgrade() {
                        entity.update(cx, |this, cx| {
                            this.search_focus_handle.focus(window, cx);
                            cx.notify();
                        });
                    }
                },
            )))
            // Match count
            .when(!count_text.is_empty(), |el| {
                el.child(
                    div()
                        .flex_none()
                        .text_size(px(10.5))
                        .text_color(if self.search_error.is_some() {
                            rgb(0xe06c75).into()
                        } else {
                            theme.text_muted
                        })
                        .child(count_text),
                )
            })
            // Case-sensitive toggle (Aa)
            .child(
                div()
                    .id(("search-case", self.id.as_u128() as usize))
                    .flex_none()
                    .px(px(5.0))
                    .py(px(2.0))
                    .rounded(px(4.0))
                    .bg(if case_on {
                        theme.accent
                    } else {
                        theme.chrome_bg
                    })
                    .border_1()
                    .border_color(if case_on {
                        theme.accent
                    } else {
                        theme.tab_border
                    })
                    .text_size(px(10.5))
                    .text_color(if case_on {
                        theme.accent_fg
                    } else {
                        theme.text_secondary
                    })
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.search_case_sensitive = !this.search_case_sensitive;
                            this.run_search(true);
                            cx.notify();
                            cx.stop_propagation();
                        }),
                    )
                    .child("Aa"),
            )
            // Regex toggle (.*)
            .child(
                div()
                    .id(("search-regex", self.id.as_u128() as usize))
                    .flex_none()
                    .px(px(5.0))
                    .py(px(2.0))
                    .rounded(px(4.0))
                    .bg(if regex_on {
                        theme.accent
                    } else {
                        theme.chrome_bg
                    })
                    .border_1()
                    .border_color(if regex_on {
                        theme.accent
                    } else {
                        theme.tab_border
                    })
                    .text_size(px(10.5))
                    .text_color(if regex_on {
                        theme.accent_fg
                    } else {
                        theme.text_secondary
                    })
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.search_regex = !this.search_regex;
                            this.run_search(true);
                            cx.notify();
                            cx.stop_propagation();
                        }),
                    )
                    .child(".*"),
            )
            // Previous match (↑)
            .child(
                div()
                    .id(("search-prev", self.id.as_u128() as usize))
                    .flex_none()
                    .px(px(5.0))
                    .py(px(2.0))
                    .rounded(px(4.0))
                    .text_size(px(11.0))
                    .text_color(theme.text_secondary)
                    .cursor_pointer()
                    .hover(|h| h.bg(theme.button_hover_bg).text_color(theme.text_primary))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.step_search(false, cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child("↑"),
            )
            // Next match (↓)
            .child(
                div()
                    .id(("search-next", self.id.as_u128() as usize))
                    .flex_none()
                    .px(px(5.0))
                    .py(px(2.0))
                    .rounded(px(4.0))
                    .text_size(px(11.0))
                    .text_color(theme.text_secondary)
                    .cursor_pointer()
                    .hover(|h| h.bg(theme.button_hover_bg).text_color(theme.text_primary))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.step_search(true, cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child("↓"),
            )
            // Close (×)
            .child(
                div()
                    .id(("search-close", self.id.as_u128() as usize))
                    .flex_none()
                    .px(px(5.0))
                    .py(px(2.0))
                    .rounded(px(4.0))
                    .text_size(px(12.0))
                    .text_color(theme.text_muted)
                    .cursor_pointer()
                    .hover(|h| h.bg(theme.button_hover_bg).text_color(theme.text_primary))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, window, cx| {
                            this.close_search(window, cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child("×"),
            )
    }

    fn pixel_to_cell(&self, position: Point<Pixels>) -> (usize, usize, CellSide) {
        let cell_w = f32::from(self.cell_width).max(1.0);
        let cell_h = f32::from(self.line_height).max(1.0);

        let rel_x = (f32::from(position.x) - f32::from(self.grid_origin.x)).max(0.0);
        let rel_y = (f32::from(position.y) - f32::from(self.grid_origin.y)).max(0.0);

        let col = (rel_x / cell_w).floor() as usize;
        let row = (rel_y / cell_h).floor() as usize;
        let frac_x = (rel_x / cell_w) - col as f32;
        let side = if frac_x < 0.5 {
            CellSide::Left
        } else {
            CellSide::Right
        };

        (col, row, side)
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        if self.context_menu.is_some() {
            if event.keystroke.key == "escape" {
                self.context_menu = None;
                cx.notify();
                cx.stop_propagation();
                return;
            }
            self.context_menu = None;
        }

        if self.exited.is_some() {
            if cfg!(target_os = "windows")
                && event.keystroke.modifiers.alt
                && !event.keystroke.modifiers.control
                && !event.keystroke.modifiers.shift
                && event.keystroke.key.eq_ignore_ascii_case("f4")
            {
                return;
            }
            if self.kind == SessionKind::Ssh
                && event.keystroke.key.eq_ignore_ascii_case("r")
                && !event.keystroke.modifiers.platform
                && !event.keystroke.modifiers.control
            {
                cx.emit(TerminalViewEvent::RequestReconnect);
            } else if event.keystroke.key == "enter" || event.keystroke.key == "escape" {
                cx.emit(TerminalViewEvent::RequestClose);
            }
            cx.stop_propagation();
            return;
        }

        // While an IME / dead-key composition is active, let the OS input handler process the
        // keystroke (unless it's a platform shortcut like Cmd+Q/Cmd+W).
        if self.ime_marked_text.is_some() && !event.keystroke.modifiers.platform {
            return;
        }

        let modifiers = KeyModifiers {
            shift: event.keystroke.modifiers.shift,
            control: event.keystroke.modifiers.control,
            alt: event.keystroke.modifiers.alt,
            platform: event.keystroke.modifiers.platform,
        };

        let mode = self.terminal.mode();
        if let Some(bytes) = encode_key_with_options(
            &event.keystroke.key,
            event.keystroke.key_char.as_deref(),
            modifiers,
            mode,
            self.option_as_alt,
        ) {
            self.terminal.write_bytes(&bytes);
            if self.broadcast_enabled {
                cx.emit(TerminalViewEvent::BroadcastBytes(bytes));
            }
            cx.stop_propagation();
        }
    }

    fn gpui_modifiers_to_term(mods: gpui::Modifiers) -> KeyModifiers {
        KeyModifiers {
            shift: mods.shift,
            control: mods.control,
            alt: mods.alt,
            platform: mods.platform,
        }
    }

    fn on_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let was_focused = self.is_focused && self.focus_handle.is_focused(window);
        self.focus_handle.focus(window, cx);
        self.is_focused = true;
        self.terminal.set_focused(true);
        self.context_menu = None;
        cx.emit(TerminalViewEvent::Focused);

        if event.button != MouseButton::Left {
            return;
        }

        let (col, row, side) = self.pixel_to_cell(event.position);
        let link_mod = (cfg!(target_os = "macos") && event.modifiers.platform)
            || (!cfg!(target_os = "macos") && event.modifiers.control);
        if link_mod && let Some(url_match) = self.terminal.url_at_viewport(col, row) {
            self.hovered_url = None;
            if let Some(reason) = suspicious_url_reason(&url_match) {
                let target_url = url_match.url.clone();
                let safe_display_url = fjord_ssh::sanitize_terminal_text(&target_url);
                let detail = format!("{reason}\n\nDestination:\n{safe_display_url}");
                let prompt = window.prompt(
                    PromptLevel::Warning,
                    "Open suspicious link?",
                    Some(&detail),
                    &[PromptButton::ok("Open Anyway"), PromptButton::cancel("Cancel")],
                    cx,
                );
                cx.spawn_in(window, async move |_weak, cx| {
                    if matches!(prompt.await, Ok(0)) {
                        let _ = cx.update(|_window, cx| cx.open_url(&target_url));
                    }
                })
                .detach();
            } else {
                cx.open_url(&url_match.url);
            }
            cx.notify();
            cx.stop_propagation();
            return;
        }

        if self.terminal.mouse_reporting_active() && !event.modifiers.shift {
            // Do not pass the very first click into an unfocused mouse-reporting TUI pane
            // so clicking a split pane to focus it never triggers an accidental TUI action.
            if !was_focused {
                cx.notify();
                cx.stop_propagation();
                return;
            }
            let mods = Self::gpui_modifiers_to_term(event.modifiers);
            if self.terminal.send_mouse(
                TermMouseButton::Left,
                MouseEventKind::Press,
                col,
                row,
                mods,
            ) {
                self.mouse_reported_button = Some(TermMouseButton::Left);
                self.last_mouse_cell = Some((col, row));
                cx.stop_propagation();
                return;
            }
        }

        self.is_selecting = true;
        if event.modifiers.shift && event.click_count == 1 && self.terminal.has_selection() {
            self.terminal.update_selection(col, row, side);
        } else {
            let selection_type = match event.click_count {
                2 => TermSelectionType::Semantic,
                3 => TermSelectionType::Lines,
                _ => TermSelectionType::Simple,
            };
            self.terminal.start_selection(col, row, side, selection_type);
        }
        cx.notify();
    }

    fn on_middle_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let was_focused = self.is_focused && self.focus_handle.is_focused(window);
        self.focus_handle.focus(window, cx);
        self.is_focused = true;
        self.terminal.set_focused(true);
        self.context_menu = None;
        cx.emit(TerminalViewEvent::Focused);

        if self.terminal.mouse_reporting_active() && !event.modifiers.shift {
            if !was_focused {
                cx.notify();
                cx.stop_propagation();
                return;
            }
            let (col, row, _) = self.pixel_to_cell(event.position);
            let mods = Self::gpui_modifiers_to_term(event.modifiers);
            if self.terminal.send_mouse(
                TermMouseButton::Middle,
                MouseEventKind::Press,
                col,
                row,
                mods,
            ) {
                self.mouse_reported_button = Some(TermMouseButton::Middle);
                self.last_mouse_cell = Some((col, row));
                cx.stop_propagation();
            }
        }
    }

    fn on_right_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let was_focused = self.is_focused && self.focus_handle.is_focused(window);
        self.focus_handle.focus(window, cx);
        self.is_focused = true;
        self.terminal.set_focused(true);
        cx.emit(TerminalViewEvent::Focused);

        // Forward right-click to mouse-aware TUIs unless Shift is held to open the context menu.
        if self.terminal.mouse_reporting_active() && !event.modifiers.shift {
            if !was_focused {
                cx.notify();
                cx.stop_propagation();
                return;
            }
            let (col, row, _) = self.pixel_to_cell(event.position);
            let mods = Self::gpui_modifiers_to_term(event.modifiers);
            if self.terminal.send_mouse(
                TermMouseButton::Right,
                MouseEventKind::Press,
                col,
                row,
                mods,
            ) {
                self.context_menu = None;
                self.mouse_reported_button = Some(TermMouseButton::Right);
                self.last_mouse_cell = Some((col, row));
                cx.stop_propagation();
                return;
            }
        }

        if native_menu::is_supported() {
            let has_selection = self.terminal.has_selection();
            let items = vec![
                NativeMenuItem::action_enabled(0, "Copy", has_selection),
                NativeMenuItem::action(1, "Paste"),
                NativeMenuItem::action(2, "Clear Terminal"),
                NativeMenuItem::Separator,
                NativeMenuItem::action(3, "Split Right"),
                NativeMenuItem::action(4, "Split Down"),
                NativeMenuItem::action(5, "Close Pane"),
                NativeMenuItem::Separator,
                NativeMenuItem::action(6, "Scroll to Bottom"),
                NativeMenuItem::action(7, "Reset Terminal"),
                NativeMenuItem::action(8, "Export Scrollback…"),
            ];
            if let Some(menu_task) = native_menu::popup_context_menu(
                window,
                event.position,
                self.theme.is_ui_dark(),
                items,
                cx,
            ) {
                self.context_menu = None;
                self._menu_task = Some(cx.spawn_in(window, async move |weak, cx| {
                    let Some(choice) = menu_task.await else {
                        return;
                    };
                    let _ = weak.update_in(cx, |this, window, cx| match choice {
                        0 => this.copy(&Copy, window, cx),
                        1 => this.paste(&Paste, window, cx),
                        2 => this.clear_terminal(&ClearTerminal, window, cx),
                        3 => cx.emit(TerminalViewEvent::SplitRight),
                        4 => cx.emit(TerminalViewEvent::SplitDown),
                        5 => cx.emit(TerminalViewEvent::RequestClose),
                        6 => this.scroll_to_bottom(&ScrollToBottom, window, cx),
                        7 => this.reset_terminal_state(cx),
                        8 => cx.emit(TerminalViewEvent::RequestExportScrollback),
                        _ => {}
                    });
                }));
                cx.notify();
                cx.stop_propagation();
                return;
            }
        }

        let local = point(
            (event.position.x - self.view_origin.x).max(px(4.0)),
            (event.position.y - self.view_origin.y).max(px(4.0)),
        );
        self.context_menu = Some(local);
        cx.notify();
        cx.stop_propagation();
    }

    fn on_mouse_move(
        &mut self,
        event: &MouseMoveEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.is_selecting {
            if event.pressed_button != Some(MouseButton::Left) {
                self.is_selecting = false;
                self.drag_select_pos = None;
                self._drag_scroll_task = None;
                return;
            }
            self.drag_select_pos = Some(event.position);
            let (col, row, side) = self.pixel_to_cell(event.position);
            self.terminal.update_selection(col, row, side);
            self.update_drag_autoscroll(cx);
            cx.notify();
            return;
        }

        let (col, row, _) = self.pixel_to_cell(event.position);

        if self.terminal.mouse_reporting_active()
            && !event.modifiers.shift
            && self.last_mouse_cell != Some((col, row))
        {
            let mods = Self::gpui_modifiers_to_term(event.modifiers);
            let sent = if let Some(btn) = self.mouse_reported_button {
                self.terminal
                    .send_mouse(btn, MouseEventKind::Drag, col, row, mods)
            } else {
                self.terminal.send_mouse(
                    TermMouseButton::None,
                    MouseEventKind::Move,
                    col,
                    row,
                    mods,
                )
            };
            if sent {
                self.last_mouse_cell = Some((col, row));
            }
        }

        let link_mod = (cfg!(target_os = "macos") && event.modifiers.platform)
            || (!cfg!(target_os = "macos") && event.modifiers.control);
        let next_hover = if link_mod {
            self.terminal.url_at_viewport(col, row)
        } else {
            None
        };
        if next_hover != self.hovered_url {
            self.hovered_url = next_hover;
            cx.notify();
        }
    }

    fn on_mouse_up(
        &mut self,
        event: &MouseUpEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let was_selecting = self.is_selecting;
        self.is_selecting = false;
        self.drag_select_pos = None;
        self._drag_scroll_task = None;
        if was_selecting
            && self.copy_on_select
            && let Some(selected) = self.terminal.selection_text()
        {
            cx.write_to_clipboard(ClipboardItem::new_string(selected));
        }
        if let Some(btn) = self.mouse_reported_button.take() {
            let (col, row, _) = self.pixel_to_cell(event.position);
            let mods = Self::gpui_modifiers_to_term(event.modifiers);
            self.terminal
                .send_mouse(btn, MouseEventKind::Release, col, row, mods);
            self.last_mouse_cell = None;
        }
    }

    fn update_drag_autoscroll(&mut self, cx: &mut Context<Self>) {
        let Some(pos) = self.drag_select_pos else {
            self._drag_scroll_task = None;
            return;
        };
        let rows = self.terminal.size().rows as f32;
        let top_y = f32::from(self.grid_origin.y);
        let bottom_y = top_y + rows * f32::from(self.line_height).max(1.0);
        let y = f32::from(pos.y);

        if y >= top_y && y <= bottom_y {
            self._drag_scroll_task = None;
            return;
        }
        if self._drag_scroll_task.is_some() {
            return;
        }

        let task = cx.spawn(async move |weak, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(45))
                    .await;
                let keep_going = cx
                    .update(|cx| {
                        let Some(entity) = weak.upgrade() else {
                            return false;
                        };
                        entity.update(cx, |this, cx| {
                            if !this.is_selecting {
                                this._drag_scroll_task = None;
                                return false;
                            }
                            let Some(pos) = this.drag_select_pos else {
                                this._drag_scroll_task = None;
                                return false;
                            };
                            let line_h = f32::from(this.line_height).max(1.0);
                            let rows = this.terminal.size().rows as f32;
                            let top_y = f32::from(this.grid_origin.y);
                            let bottom_y = top_y + rows * line_h;
                            let y = f32::from(pos.y);
                            let delta = if y < top_y {
                                ((top_y - y) / line_h).ceil().clamp(1.0, 4.0) as i32
                            } else if y > bottom_y {
                                -(((y - bottom_y) / line_h).ceil().clamp(1.0, 4.0) as i32)
                            } else {
                                this._drag_scroll_task = None;
                                return false;
                            };
                            this.terminal.scroll_lines(delta);
                            let (col, row, side) = this.pixel_to_cell(pos);
                            this.terminal.update_selection(col, row, side);
                            cx.notify();
                            true
                        })
                    });
                if !keep_going {
                    break;
                }
            }
        });
        self._drag_scroll_task = Some(task);
    }

    fn on_scroll(
        &mut self,
        event: &ScrollEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (lines_x, lines_y) = match event.delta {
            ScrollDelta::Lines(delta) => (delta.x.round() as i32, delta.y.round() as i32),
            ScrollDelta::Pixels(delta) => {
                let line_px = f32::from(self.line_height).max(1.0);
                let col_px = (f32::from(self.cell_width) * 2.0).max(8.0);
                self.scroll_pixel_remainder += f32::from(delta.y);
                let step_y = (self.scroll_pixel_remainder / line_px).trunc() as i32;
                self.scroll_pixel_remainder -= step_y as f32 * line_px;

                self.scroll_pixel_remainder_x += f32::from(delta.x);
                let step_x = (self.scroll_pixel_remainder_x / col_px).trunc() as i32;
                self.scroll_pixel_remainder_x -= step_x as f32 * col_px;
                (step_x, step_y)
            }
        };

        if lines_y != 0 || lines_x != 0 {
            self.hovered_url = None;
            if self.terminal.mouse_reporting_active() && !event.modifiers.shift {
                let (col, row, _) = self.pixel_to_cell(event.position);
                let mods = Self::gpui_modifiers_to_term(event.modifiers);
                if lines_y != 0 {
                    let btn = if lines_y > 0 {
                        TermMouseButton::WheelUp
                    } else {
                        TermMouseButton::WheelDown
                    };
                    for _ in 0..lines_y.unsigned_abs().min(10) {
                        self.terminal
                            .send_mouse(btn, MouseEventKind::Press, col, row, mods);
                    }
                }
                if lines_x != 0 {
                    let btn = if lines_x > 0 {
                        TermMouseButton::WheelLeft
                    } else {
                        TermMouseButton::WheelRight
                    };
                    for _ in 0..lines_x.unsigned_abs().min(10) {
                        self.terminal
                            .send_mouse(btn, MouseEventKind::Press, col, row, mods);
                    }
                }
                cx.stop_propagation();
                return;
            }
            if lines_y != 0 {
                self.terminal.scroll_lines(lines_y);
                cx.notify();
            }
        }
    }

    fn on_drop_paths(
        &mut self,
        paths: &ExternalPaths,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.exited.is_some() {
            return;
        }
        let is_windows_local = cfg!(windows) && self.kind == SessionKind::Local;
        let Some(formatted) = format_dropped_paths(paths.paths(), is_windows_local) else {
            return;
        };
        self.focus_handle.focus(window, cx);
        self.terminal.set_focused(true);
        cx.emit(TerminalViewEvent::Focused);
        self.perform_paste(formatted, cx);
    }

    fn copy(&mut self, _: &Copy, _window: &mut Window, cx: &mut Context<Self>) {
        if let Some(selected) = self.terminal.selection_text() {
            cx.write_to_clipboard(ClipboardItem::new_string(selected));
            self.terminal.clear_selection();
            cx.notify();
        }
    }

    fn perform_paste(&mut self, text: String, cx: &mut Context<Self>) {
        self.terminal.paste_text(&text);
        if self.broadcast_enabled {
            cx.emit(TerminalViewEvent::BroadcastPaste(text));
        }
        cx.notify();
    }

    fn paste(&mut self, _: &Paste, window: &mut Window, cx: &mut Context<Self>) {
        let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) else {
            return;
        };
        if self.confirm_multiline_paste
            && let Some((title, detail)) = unsafe_paste_summary(&text)
        {
            let prompt = window.prompt(
                PromptLevel::Warning,
                &title,
                Some(&detail),
                &[PromptButton::ok("Paste"), PromptButton::cancel("Cancel")],
                cx,
            );
            cx.spawn_in(window, async move |weak, cx| {
                if matches!(prompt.await, Ok(0)) {
                    let _ = weak.update(cx, |this, cx| {
                        this.perform_paste(text, cx);
                    });
                }
            })
            .detach();
            return;
        }
        self.perform_paste(text, cx);
    }

    pub fn clear_terminal_and_scrollback(&mut self, cx: &mut Context<Self>) {
        self.terminal.clear_scrollback_and_screen();
        cx.notify();
    }

    fn clear_terminal(&mut self, _: &ClearTerminal, _window: &mut Window, cx: &mut Context<Self>) {
        self.clear_terminal_and_scrollback(cx);
    }

    pub fn reset_terminal_state(&mut self, cx: &mut Context<Self>) {
        self.terminal.reset_terminal();
        self.gpu_images.clear();
        self.progress = ProgressState::None;
        self.ime_marked_text = None;
        self.mouse_reported_button = None;
        self.last_mouse_cell = None;
        self.cached_frame = None;
        cx.notify();
    }

    fn reset_terminal(&mut self, _: &ResetTerminal, _window: &mut Window, cx: &mut Context<Self>) {
        self.reset_terminal_state(cx);
    }

    fn scroll_page_up(&mut self, _: &ScrollPageUp, _window: &mut Window, cx: &mut Context<Self>) {
        self.terminal.scroll_page_up();
        cx.notify();
    }

    fn scroll_page_down(
        &mut self,
        _: &ScrollPageDown,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.terminal.scroll_page_down();
        cx.notify();
    }

    fn scroll_to_bottom(
        &mut self,
        _: &ScrollToBottom,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.terminal.scroll_to_bottom();
        cx.notify();
    }

    fn prev_prompt(&mut self, _: &PrevPrompt, _window: &mut Window, cx: &mut Context<Self>) {
        self.terminal.scroll_to_prev_prompt();
        cx.notify();
    }

    fn next_prompt(&mut self, _: &NextPrompt, _window: &mut Window, cx: &mut Context<Self>) {
        self.terminal.scroll_to_next_prompt();
        cx.notify();
    }
}

impl Render for TerminalView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.is_focused = window.is_window_active() && self.focus_handle.is_focused(window);
        let theme = self.theme.clone();
        let display_offset = self.display_offset;
        let exited = self.exited.clone();
        let context_menu = self.context_menu;
        let has_selection = context_menu.is_some() && self.terminal.has_selection();
        let hovered_url = self.hovered_url.clone();
        let entity = cx.entity().clone();

        div()
            .id(("terminal-view", self.id.as_u128() as usize))
            .key_context("Terminal")
            .track_focus(&self.focus_handle)
            .relative()
            .size_full()
            .overflow_hidden()
            .bg(theme.terminal_bg)
            .cursor(if context_menu.is_some() {
                CursorStyle::Arrow
            } else if hovered_url.is_some() {
                CursorStyle::PointingHand
            } else if self.terminal.mouse_reporting_active() {
                CursorStyle::Arrow
            } else {
                CursorStyle::IBeam
            })
            .on_action(cx.listener(Self::copy))
            .on_action(cx.listener(Self::paste))
            .on_action(cx.listener(Self::clear_terminal))
            .on_action(cx.listener(Self::reset_terminal))
            .on_action(cx.listener(Self::scroll_page_up))
            .on_action(cx.listener(Self::scroll_page_down))
            .on_action(cx.listener(Self::scroll_to_bottom))
            .on_action(cx.listener(Self::prev_prompt))
            .on_action(cx.listener(Self::next_prompt))
            .on_key_down(cx.listener(Self::on_key_down))
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
            .on_mouse_down(MouseButton::Middle, cx.listener(Self::on_middle_mouse_down))
            .on_mouse_down(MouseButton::Right, cx.listener(Self::on_right_mouse_down))
            .on_mouse_move(cx.listener(Self::on_mouse_move))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_up(MouseButton::Middle, cx.listener(Self::on_mouse_up))
            .on_mouse_up(MouseButton::Right, cx.listener(Self::on_mouse_up))
            .on_scroll(cx.listener(Self::on_scroll))
            .on_drop(cx.listener(Self::on_drop_paths))
            .child(TerminalElement { view: entity })
            .when_some(context_menu, |this, pos| {
                let menu_theme = theme.clone();
                this.child(
                    div()
                        .id("terminal-context-menu-backdrop")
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
                                .id("terminal-context-menu")
                                .occlude()
                                .absolute()
                                .left(pos.x)
                                .top(pos.y)
                                .w(px(164.0))
                                .p(px(4.0))
                                .rounded(px(7.0))
                                .bg(menu_theme.tab_active_bg)
                                .border_1()
                                .border_color(menu_theme.tab_border)
                                .flex()
                                .flex_col()
                                .gap(px(2.0))
                                .text_size(px(12.0))
                                .cursor_default()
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
                                ),
                        ),
                )
            })
            .when(self.search_open, |this| this.child(self.render_search_bar(cx)))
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
                        .right(px(14.0))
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
            .when_some(exited, |this, exit| {
                let can_reconnect = self.kind == SessionKind::Ssh && self.ssh_config.is_some();
                let msg = if can_reconnect {
                    format!("Session {exit}. Press R to reconnect or Enter to close.")
                } else {
                    format!("Session {exit}. Press Enter to close.")
                };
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
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(6.0))
                                .when(can_reconnect, |el| {
                                    el.child(
                                        div()
                                            .id("reconnect-exited-tab")
                                            .px(px(10.0))
                                            .py(px(3.0))
                                            .rounded(px(4.0))
                                            .bg(theme.accent)
                                            .text_color(rgb(0x0b0e14))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|_, _, _, cx| {
                                                cx.emit(TerminalViewEvent::RequestReconnect);
                                            }))
                                            .child("Reconnect"),
                                    )
                                })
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
                        ),
                )
            })
    }
}

struct TerminalElement {
    view: Entity<TerminalView>,
}

struct ShapedChunk {
    row: usize,
    start_col: usize,
    line: ShapedLine,
}

struct PaintedImage {
    image: Arc<RenderImage>,
    row: i32,
    col: usize,
    cols: usize,
    rows: usize,
    z_index: i32,
}

struct TerminalPrepaint {
    origin: Point<Pixels>,
    cell_width: Pixels,
    line_height: Pixels,
    snapshot: Arc<RenderSnapshot>,
    shaped_rows: Arc<Vec<CachedRow>>,
    images: Vec<PaintedImage>,
}

impl Element for TerminalElement {
    type RequestLayoutState = ();
    type PrepaintState = TerminalPrepaint;

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let mut style = Style::default();
        style.size.width = relative(1.0).into();
        style.size.height = relative(1.0).into();
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) -> Self::PrepaintState {
        let (font_size_f32, line_height_ratio, cached_metrics, fonts, palette_fg, pad_x, pad_y, focused) = {
            let view = self.view.read(cx);
            let focused = view.focus_handle.is_focused(window);
            (
                view.font_config.size,
                view.font_config.line_height.clamp(1.0, 1.8),
                view.cached_metrics,
                view.cached_fonts.clone(),
                view.theme.terminal_palette.foreground,
                view.theme.terminal_pad_x,
                view.theme.terminal_pad_y,
                focused,
            )
        };

        let scale = window.scale_factor().max(1.0);
        let metrics_key = MetricsKey {
            font_size_bits: font_size_f32.to_bits(),
            line_height_bits: line_height_ratio.to_bits(),
            scale_bits: scale.to_bits(),
        };
        let font_size = px(font_size_f32);

        let (cell_width, line_height) = match cached_metrics {
            Some((key, cw, lh)) if key == metrics_key => (cw, lh),
            _ => {
                let measure_run = TextRun {
                    len: 1,
                    font: fonts[0].clone(),
                    color: rgb_to_hsla(palette_fg),
                    background_color: None,
                    underline: None,
                    strikethrough: None,
                };
                let shaped_m =
                    window
                        .text_system()
                        .shape_line("M".into(), font_size, &[measure_run], None);
                // Snap cell width to physical device pixels so grid columns never drift onto
                // arbitrary fractional subpixels.
                let cw = snap_px(shaped_m.width.max(px(4.0)), scale).max(px(4.0));
                // Derive natural line height from the font's ascent + descent, scaled by the
                // user's line_height multiplier and snapped to whole logical pixels for crisp rows.
                let natural_h =
                    (f32::from(shaped_m.ascent) + f32::from(shaped_m.descent).abs())
                        .max(font_size_f32 * 1.15);
                let lh = px((natural_h * line_height_ratio).ceil()).max(px(10.0));
                (cw, lh)
            }
        };

        // Snap terminal grid origin to physical device pixels for razor-sharp glyph alignment.
        let origin = point(
            snap_px(bounds.origin.x + px(pad_x), scale),
            snap_px(bounds.origin.y + px(pad_y), scale),
        );
        let inner_w = (f32::from(bounds.size.width) - pad_x * 2.0).max(0.0);
        let inner_h = (f32::from(bounds.size.height) - pad_y * 2.0).max(0.0);

        let cols = ((inner_w / f32::from(cell_width)).floor() as u16).max(2);
        let rows = ((inner_h / f32::from(line_height)).floor() as u16).max(1);

        enum FrameLookup {
            Hit(Arc<RenderSnapshot>, Arc<Vec<CachedRow>>),
            Miss {
                revision: u64,
                snapshot: Arc<RenderSnapshot>,
                prev_rows: Option<Arc<Vec<CachedRow>>>,
            },
        }

        let lookup = self.view.update(cx, |view, _| {
            view.cached_metrics = Some((metrics_key, cell_width, line_height));
            view.cell_width = cell_width;
            view.line_height = line_height;
            view.view_origin = bounds.origin;
            view.grid_origin = origin;
            view.terminal.set_focused(focused);
            view.terminal.resize(SessionSize::with_pixels(
                cols,
                rows,
                inner_w.round().clamp(0.0, u16::MAX as f32) as u16,
                inner_h.round().clamp(0.0, u16::MAX as f32) as u16,
            ));

            let revision = view.terminal.generation();
            let defer_snapshot = view.terminal.is_redraw_deferred();
            if let Some(cached) = &view.cached_frame
                && (cached.generation == revision || defer_snapshot)
                && cached.cols == cols
                && cached.rows == rows
                && cached.metrics_key == metrics_key
            {
                if !defer_snapshot {
                    view.terminal.acknowledge_wakeup(revision);
                }
                return FrameLookup::Hit(
                    Arc::clone(&cached.snapshot),
                    Arc::clone(&cached.shaped_rows),
                );
            }

            let prev_frame = view.cached_frame.take();
            let (prev_rows, mut snap_buf) = match prev_frame {
                Some(prev) => {
                    let keep_rows = if prev.metrics_key == metrics_key && prev.cols == cols {
                        Some(prev.shaped_rows)
                    } else {
                        None
                    };
                    // Reuse the previous frame's snapshot Vec capacities when uniquely owned
                    // (the common case once the prior frame's paint finished) for zero heap allocs.
                    let reused = Arc::try_unwrap(prev.snapshot).unwrap_or_default();
                    (keep_rows, reused)
                }
                None => (None, RenderSnapshot::default()),
            };
            view.terminal
                .snapshot_into(&view.theme.terminal_palette, &mut snap_buf);
            view.display_offset = snap_buf.display_offset;
            FrameLookup::Miss {
                revision,
                snapshot: Arc::new(snap_buf),
                prev_rows,
            }
        });

        let (snapshot, shaped_rows) = match lookup {
            FrameLookup::Hit(snap, rows_cache) => (snap, rows_cache),
            FrameLookup::Miss {
                revision,
                snapshot: snap,
                prev_rows,
            } => {
                // Dirty-row GPU text shaping: reuse cached ShapedLines for unchanged rows in O(1),
                // and only invoke CoreText/DirectWrite shaping on rows whose content hash changed.
                let empty_chunks = Arc::new(Vec::new());
                let mut next_rows = Vec::with_capacity(snap.rows);
                let mut scratch_text = String::with_capacity(snap.cols);
                let mut scratch_runs = Vec::with_capacity(16);

                for row_idx in 0..snap.rows {
                    let row_hash = snap.row_hash(row_idx);
                    if let Some(prev) = prev_rows.as_ref().and_then(|r| r.get(row_idx))
                        && prev.hash == row_hash
                    {
                        next_rows.push(CachedRow {
                            hash: row_hash,
                            chunks: Arc::clone(&prev.chunks),
                        });
                        continue;
                    }

                    let row_cells = snap.row_cells(row_idx);
                    if row_cells.is_empty() {
                        next_rows.push(CachedRow {
                            hash: row_hash,
                            chunks: Arc::clone(&empty_chunks),
                        });
                        continue;
                    }

                    let mut row_chunks = Vec::with_capacity(4);
                    shape_row_chunks(
                        row_idx,
                        row_cells,
                        font_size,
                        cell_width,
                        &fonts[0],
                        &fonts[1],
                        &fonts[2],
                        &fonts[3],
                        window,
                        &mut scratch_text,
                        &mut scratch_runs,
                        &mut row_chunks,
                    );
                    next_rows.push(CachedRow {
                        hash: row_hash,
                        chunks: Arc::new(row_chunks),
                    });
                }

                let next_rows = Arc::new(next_rows);
                self.view.update(cx, |view, _| {
                    view.cached_frame = Some(CachedFrame {
                        generation: revision,
                        cols,
                        rows,
                        metrics_key,
                        snapshot: Arc::clone(&snap),
                        shaped_rows: Arc::clone(&next_rows),
                    });
                });
                (snap, next_rows)
            }
        };

        let painted_images = self.view.update(cx, |view, _| {
            if snapshot.images.is_empty() && view.gpu_images.is_empty() {
                return Vec::new();
            }

            // Release VRAM textures for images evicted or deleted from the terminal store.
            if !view.gpu_images.is_empty() {
                let live_ids: HashSet<u32> = view.terminal.live_image_ids().into_iter().collect();
                let stale_ids: Vec<u32> = view
                    .gpu_images
                    .keys()
                    .copied()
                    .filter(|id| !live_ids.contains(id))
                    .collect();
                for stale_id in stale_ids {
                    if let Some(stale_img) = view.gpu_images.remove(&stale_id) {
                        let _ = window.drop_image(stale_img);
                    }
                }
            }

            let mut out = Vec::with_capacity(snapshot.images.len());
            for pl in &snapshot.images {
                let gpu_img = view
                    .gpu_images
                    .entry(pl.image.id)
                    .or_insert_with(|| {
                        let raw = (*pl.image.bgra).clone();
                        let buf = image::RgbaImage::from_raw(pl.image.width, pl.image.height, raw)
                            .unwrap_or_else(|| image::RgbaImage::new(1, 1));
                        Arc::new(RenderImage::new(vec![image::Frame::new(buf)]))
                    })
                    .clone();
                out.push(PaintedImage {
                    image: gpu_img,
                    row: pl.row,
                    col: pl.col,
                    cols: pl.cols,
                    rows: pl.rows,
                    z_index: pl.z_index,
                });
            }
            out
        });

        TerminalPrepaint {
            origin,
            cell_width,
            line_height,
            snapshot,
            shaped_rows,
            images: painted_images,
        }
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let (
            cursor_color,
            accent_color,
            fg_color,
            bg_color,
            hovered_url,
            search_highlights,
            focus_handle,
            ime_marked_text,
            ime_font,
            ime_font_size,
        ) = {
            let view = self.view.read(cx);
            let cursor_color = rgb_to_hsla(view.theme.terminal_palette.cursor);
            let accent_color = view.theme.accent;
            let fg_color = rgb_to_hsla(view.theme.terminal_palette.foreground);
            let bg_color = rgb_to_hsla(view.theme.terminal_palette.background);
            let hovered_url = view.hovered_url.clone();
            let focus_handle = view.focus_handle.clone();
            let ime_marked_text = view.ime_marked_text.clone();
            let ime_font = view.cached_fonts[0].clone();
            let ime_font_size = px(view.font_config.size);
            let highlights = if view.search_open && !view.search_matches.is_empty() {
                let offset = prepaint.snapshot.display_offset as i32;
                let rows = prepaint.snapshot.rows as i32;
                let active_idx = view.search_active_idx;
                let min_line = -offset;
                let max_line = rows - offset;
                // Binary search into sorted matches for O(log M + visible) highlight painting.
                let start_idx = view.search_matches.partition_point(|m| m.line < min_line);
                let mut out = Vec::new();
                for (idx, m) in view.search_matches.iter().enumerate().skip(start_idx) {
                    if m.line >= max_line {
                        break;
                    }
                    let vp_row = (m.line + offset) as usize;
                    out.push((vp_row, m.start_col, m.end_col, idx == active_idx));
                }
                out
            } else {
                Vec::new()
            };
            (
                cursor_color,
                accent_color,
                fg_color,
                bg_color,
                hovered_url,
                highlights,
                focus_handle,
                ime_marked_text,
                ime_font,
                ime_font_size,
            )
        };

        // Register IME / dead-key input handler for the focused terminal.
        window.handle_input(
            &focus_handle,
            ElementInputHandler::new(bounds, self.view.clone()),
            cx,
        );
        let origin = prepaint.origin;
        let cell_w = prepaint.cell_width;
        let line_h = prepaint.line_height;

        // Paint base terminal background.
        window.paint_quad(fill(bounds, rgb_to_hsla(prepaint.snapshot.background)));

        // Paint coalesced cell background rectangles (ANSI backgrounds & selection).
        for rect in &prepaint.snapshot.bg_rects {
            let x = origin.x + cell_w * rect.start_col as f32;
            let y = origin.y + line_h * rect.row as f32;
            let width = cell_w * rect.col_span as f32;
            window.paint_quad(fill(
                Bounds::new(point(x, y), size(width, line_h)),
                rgb_to_hsla(rect.color),
            ));
        }

        // Paint scrollback search highlights behind text glyphs.
        for (row, start_col, end_col, is_active) in search_highlights {
            let x = origin.x + cell_w * start_col as f32;
            let y = origin.y + line_h * row as f32;
            let width = cell_w * end_col.saturating_sub(start_col).max(1) as f32;
            let bg: gpui::Hsla = if is_active {
                rgba(0xfacc1599).into()
            } else {
                rgba(0xe0d56144).into()
            };
            window.paint_quad(fill(Bounds::new(point(x, y), size(width, line_h)), bg));
            if is_active {
                window.paint_quad(quad(
                    Bounds::new(point(x, y), size(width, line_h)),
                    Corners::default(),
                    transparent_black(),
                    Edges::all(px(1.0)),
                    gpui::Hsla::from(rgb(0xfacc15)),
                    BorderStyle::default(),
                ));
            }
        }

        // Paint cursor beneath text when filled block, or on top for beam/underline/hollow.
        let cursor = prepaint.snapshot.cursor;
        if let Some(cursor) = cursor
            && cursor.focused && cursor.shape == TermCursorShape::Block {
                let x = origin.x + cell_w * cursor.col as f32;
                let y = origin.y + line_h * cursor.row as f32;
                window.paint_quad(fill(
                    Bounds::new(point(x, y), size(cell_w, line_h)),
                    cursor_color,
                ));
            }

        // Paint inline terminal images with z_index < 0 behind text glyphs.
        for img in prepaint.images.iter().filter(|i| i.z_index < 0) {
            let x = origin.x + cell_w * img.col as f32;
            let y = origin.y + line_h * img.row as f32;
            let img_bounds = Bounds::new(
                point(x, y),
                size(cell_w * img.cols as f32, line_h * img.rows as f32),
            );
            let _ = window.paint_image(
                bounds,
                img_bounds,
                Corners::default(),
                Arc::clone(&img.image),
                0,
                false,
            );
        }

        // Paint shaped text runs from per-row cache.
        for cached_row in prepaint.shaped_rows.iter() {
            for chunk in cached_row.chunks.iter() {
                let x = origin.x + cell_w * chunk.start_col as f32;
                let y = origin.y + line_h * chunk.row as f32;
                let _ = chunk
                    .line
                    .paint(point(x, y), line_h, TextAlign::Left, None, window, cx);
            }
        }

        // Paint styled underlines (single, double, curly undercurl, dotted, dashed + CSI 58 color).
        for span in &prepaint.snapshot.underline_spans {
            paint_underline_span(span, origin, cell_w, line_h, window);
        }

        // Paint inline terminal images with z_index >= 0 above text glyphs.
        for img in prepaint.images.iter().filter(|i| i.z_index >= 0) {
            let x = origin.x + cell_w * img.col as f32;
            let y = origin.y + line_h * img.row as f32;
            let img_bounds = Bounds::new(
                point(x, y),
                size(cell_w * img.cols as f32, line_h * img.rows as f32),
            );
            let _ = window.paint_image(
                bounds,
                img_bounds,
                Corners::default(),
                Arc::clone(&img.image),
                0,
                false,
            );
        }

        // Paint accent underline beneath a Cmd/Ctrl-hovered URL.
        if let Some(link) = hovered_url {
            let x = origin.x + cell_w * link.start_col as f32;
            let y = origin.y + line_h * (link.row as f32 + 1.0) - px(2.0);
            let width = cell_w * link.end_col.saturating_sub(link.start_col).max(1) as f32;
            window.paint_quad(fill(
                Bounds::new(point(x, y), size(width, px(1.5))),
                accent_color,
            ));
        }

        // Paint non-block or unfocused cursor overlay, update IME anchor bounds, and paint IME preedit.
        if let Some(cursor) = cursor {
            let x = origin.x + cell_w * cursor.col as f32;
            let y = origin.y + line_h * cursor.row as f32;
            let cursor_bounds = Bounds::new(point(x, y), size(cell_w, line_h));
            self.view.update(cx, |view, _| {
                view.last_cursor_bounds = cursor_bounds;
            });

            match cursor.shape {
                TermCursorShape::Block if !cursor.focused => {
                    window.paint_quad(quad(
                        cursor_bounds,
                        Corners::default(),
                        transparent_black(),
                        Edges::all(px(1.0)),
                        cursor_color,
                        BorderStyle::default(),
                    ));
                }
                TermCursorShape::HollowBlock => {
                    window.paint_quad(quad(
                        cursor_bounds,
                        Corners::default(),
                        transparent_black(),
                        Edges::all(px(1.0)),
                        cursor_color,
                        BorderStyle::default(),
                    ));
                }
                TermCursorShape::Beam => {
                    window.paint_quad(fill(
                        Bounds::new(point(x, y), size(px(2.0), line_h)),
                        cursor_color,
                    ));
                }
                TermCursorShape::Underline => {
                    window.paint_quad(fill(
                        Bounds::new(point(x, y + line_h - px(2.0)), size(cell_w, px(2.0))),
                        cursor_color,
                    ));
                }
                TermCursorShape::Block | TermCursorShape::Hidden => {}
            }

            // Inline underlined IME / dead-key composition preview right over the active cursor.
            if let Some(ref preedit) = ime_marked_text
                && !preedit.is_empty()
            {
                let run = TextRun {
                    len: preedit.len(),
                    font: ime_font,
                    color: fg_color,
                    background_color: Some(bg_color),
                    underline: Some(UnderlineStyle {
                        thickness: px(1.5),
                        color: Some(accent_color),
                        wavy: false,
                    }),
                    strikethrough: None,
                };
                let shaped = window
                    .text_system()
                    .shape_line(SharedString::from(preedit.clone()), ime_font_size, &[run], None);
                let pill_w = shaped.width.max(cell_w);
                window.paint_quad(fill(
                    Bounds::new(point(x, y), size(pill_w, line_h)),
                    bg_color,
                ));
                let _ = shaped.paint(point(x, y), line_h, TextAlign::Left, None, window, cx);
            }
        }
    }
}

fn paint_underline_span(
    span: &UnderlineSpan,
    origin: Point<Pixels>,
    cell_w: Pixels,
    line_h: Pixels,
    window: &mut Window,
) {
    let x0 = f32::from(origin.x) + f32::from(cell_w) * span.start_col as f32;
    let width = (f32::from(cell_w) * span.col_span as f32).max(1.0);
    let y_bottom = f32::from(origin.y) + f32::from(line_h) * (span.row as f32 + 1.0);
    let color = rgb_to_hsla(span.color);

    match span.kind {
        UnderlineKind::Single => {
            window.paint_quad(fill(
                Bounds::new(point(px(x0), px(y_bottom - 2.0)), size(px(width), px(1.0))),
                color,
            ));
        }
        UnderlineKind::Double => {
            window.paint_quad(fill(
                Bounds::new(point(px(x0), px(y_bottom - 3.0)), size(px(width), px(1.0))),
                color,
            ));
            window.paint_quad(fill(
                Bounds::new(point(px(x0), px(y_bottom - 1.0)), size(px(width), px(1.0))),
                color,
            ));
        }
        UnderlineKind::Dotted => {
            let y = px(y_bottom - 2.0);
            let mut x = x0;
            let x_end = x0 + width;
            while x < x_end {
                let seg = (x_end - x).min(2.0);
                window.paint_quad(fill(Bounds::new(point(px(x), y), size(px(seg), px(1.0))), color));
                x += 4.0;
            }
        }
        UnderlineKind::Dashed => {
            let y = px(y_bottom - 2.0);
            let mut x = x0;
            let x_end = x0 + width;
            while x < x_end {
                let seg = (x_end - x).min(4.0);
                window.paint_quad(fill(Bounds::new(point(px(x), y), size(px(seg), px(1.0))), color));
                x += 7.0;
            }
        }
        UnderlineKind::Curly => {
            let y_mid = y_bottom - 2.0;
            let amp = 1.4f32;
            let half_wave = 3.0f32;
            let x_end = x0 + width;
            let mut builder = PathBuilder::stroke(px(1.2));
            builder.move_to(point(px(x0), px(y_mid)));
            let mut x = x0;
            let mut up = true;
            while x < x_end {
                let next_x = (x + half_wave).min(x_end);
                let mid_x = (x + next_x) * 0.5;
                let peak_y = if up { y_mid - amp } else { y_mid + amp };
                builder.line_to(point(px(mid_x), px(peak_y)));
                builder.line_to(point(px(next_x), px(y_mid)));
                x = next_x;
                up = !up;
            }
            if let Ok(path) = builder.build() {
                window.paint_path(path, color);
            }
        }
    }
}

fn build_font_variants(cfg: &TerminalFontConfig) -> [Font; 4] {
    let base_weight = parse_font_weight(&cfg.weight);
    let bold_weight = bold_weight_for(base_weight);
    let features = if cfg.ligatures {
        FontFeatures::default()
    } else {
        FontFeatures::disable_ligatures()
    };
    [
        make_font(&cfg.family, base_weight, false, features.clone()),
        make_font(&cfg.family, bold_weight, false, features.clone()),
        make_font(&cfg.family, base_weight, true, features.clone()),
        make_font(&cfg.family, bold_weight, true, features),
    ]
}

fn make_font(
    family: &SharedString,
    weight: FontWeight,
    italic: bool,
    features: FontFeatures,
) -> Font {
    Font {
        family: family.clone(),
        features,
        fallbacks: None,
        weight,
        style: if italic {
            FontStyle::Italic
        } else {
            FontStyle::Normal
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn shape_row_chunks(
    row_idx: usize,
    cells: &[RenderCell],
    font_size: Pixels,
    cell_width: Pixels,
    regular_font: &Font,
    bold_font: &Font,
    italic_font: &Font,
    bold_italic_font: &Font,
    window: &mut Window,
    text: &mut String,
    runs: &mut Vec<TextRun>,
    out: &mut Vec<ShapedChunk>,
) {
    let mut i = 0;
    while i < cells.len() {
        let start_col = cells[i].col_usize();
        let mut expected_col = start_col;
        text.clear();
        runs.clear();
        let mut is_wide_chunk = false;

        while i < cells.len() {
            let cell = cells[i];
            let cell_col = cell.col_usize();
            let cell_wide = cell.wide();
            // Break into a new grid-aligned chunk when there is a column gap or wide glyph boundary.
            if cell_col != expected_col {
                break;
            }
            if cell_wide && !text.is_empty() {
                break;
            }

            let ch_len = cell.ch.len_utf8();
            text.push(cell.ch);

            let fg = rgb_to_hsla(cell.fg);
            let font = match (cell.bold(), cell.italic()) {
                (false, false) => regular_font,
                (true, false) => bold_font,
                (false, true) => italic_font,
                (true, true) => bold_italic_font,
            };
            let strikethrough = cell.strikethrough().then_some(StrikethroughStyle {
                color: Some(fg),
                thickness: px(1.0),
            });

            if let Some(last) = runs.last_mut() {
                if last.color == fg
                    && last.font.weight == font.weight
                    && last.font.style == font.style
                    && last.strikethrough == strikethrough
                {
                    last.len += ch_len;
                } else {
                    runs.push(TextRun {
                        len: ch_len,
                        font: font.clone(),
                        color: fg,
                        background_color: None,
                        underline: None,
                        strikethrough,
                    });
                }
            } else {
                runs.push(TextRun {
                    len: ch_len,
                    font: font.clone(),
                    color: fg,
                    background_color: None,
                    underline: None,
                    strikethrough,
                });
            }

            expected_col = cell_col + if cell_wide { 2 } else { 1 };
            i += 1;

            // Isolate wide characters so the next column starts at an exact grid coordinate.
            if cell_wide {
                is_wide_chunk = true;
                break;
            }
        }

        if !text.is_empty() {
            // Lock single-width runs to exact pixel-snapped cell widths so every glyph aligns
            // crisply to the monospace grid without horizontal drift.
            let force_width = if is_wide_chunk { None } else { Some(cell_width) };
            let shaped =
                window
                    .text_system()
                    .shape_line(text.clone().into(), font_size, runs, force_width);
            out.push(ShapedChunk {
                row: row_idx,
                start_col,
                line: shaped,
            });
        }
    }
}

fn is_windows_exe_path(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    (lower.contains('\\') || lower.contains('/'))
        && (lower.ends_with(".exe") || lower.ends_with(".com") || lower.ends_with(".bat"))
}

fn shorten_home_path(raw: &str) -> String {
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

fn infer_app_from_title(raw_title: &str) -> Option<String> {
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

fn parse_ssh_header(raw_title: &str, host_label: &str) -> (String, String) {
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

fn is_idle_shell(app: &str) -> bool {
    matches!(
        app.to_ascii_lowercase().as_str(),
        "zsh" | "bash" | "sh" | "fish" | "pwsh" | "powershell" | "cmd" | "nushell" | "nu" | "shell" | "ssh"
    )
}

fn app_badge_icon(app: &str, kind: SessionKind) -> &'static str {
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

/// Safely shell-escape dropped filesystem paths for insertion at a terminal prompt.
fn format_dropped_paths(paths: &[std::path::PathBuf], is_windows_local: bool) -> Option<String> {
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
}
