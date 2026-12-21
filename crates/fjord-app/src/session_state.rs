//! Persisted multi-window geometry (display UUID, size, position, maximized/fullscreen state)
//! and optional local session layout restoration (tabs, custom names, split trees, zoomed pane,
//! sidebar state, and working directories).

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use fjord_vault::{read_bounded_regular_file, window_state_file_path, write_private_file_atomic};
use gpui::{App, Bounds, DisplayId, Pixels, WindowBounds, point, px, size};
use serde::{Deserialize, Serialize};
use tracing::warn;
use uuid::Uuid;

use crate::pane_tree::{MAX_SPLIT_RATIO, MIN_SPLIT_RATIO, SplitAxis};

const MAX_STATE_BYTES: u64 = 256 * 1024;
const MAX_SAVED_WINDOWS: usize = 8;
const MAX_SAVED_TABS: usize = 32;
const MAX_SAVED_PANES_PER_TAB: usize = 16;
const MIN_WINDOW_WIDTH: f32 = 480.0;
const MIN_WINDOW_HEIGHT: f32 = 300.0;
const MAX_WINDOW_DIM: f32 = 8192.0;
const DEFAULT_WINDOW_WIDTH: f32 = 1120.0;
const DEFAULT_WINDOW_HEIGHT: f32 = 720.0;
const CASCADE_OFFSET_PX: f32 = 28.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SavedWindowMode {
    #[default]
    Windowed,
    Maximized,
    Fullscreen,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SavedSplitAxis {
    Vertical,
    Horizontal,
}

impl From<SplitAxis> for SavedSplitAxis {
    fn from(axis: SplitAxis) -> Self {
        match axis {
            SplitAxis::Vertical => Self::Vertical,
            SplitAxis::Horizontal => Self::Horizontal,
        }
    }
}

impl From<SavedSplitAxis> for SplitAxis {
    fn from(axis: SavedSplitAxis) -> Self {
        match axis {
            SavedSplitAxis::Vertical => Self::Vertical,
            SavedSplitAxis::Horizontal => Self::Horizontal,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum SavedPaneNode {
    Leaf {
        #[serde(default)]
        cwd: Option<String>,
    },
    Split {
        axis: SavedSplitAxis,
        ratio: f32,
        first: Box<SavedPaneNode>,
        second: Box<SavedPaneNode>,
    },
}

impl SavedPaneNode {
    pub fn pane_count(&self) -> usize {
        match self {
            Self::Leaf { .. } => 1,
            Self::Split { first, second, .. } => first.pane_count() + second.pane_count(),
        }
    }

    fn sanitize(&mut self, depth: usize) -> bool {
        if depth > 8 {
            return false;
        }
        match self {
            Self::Leaf { cwd } => {
                if let Some(raw) = cwd.as_deref() {
                    let trimmed = raw.trim();
                    if trimmed.is_empty()
                        || trimmed.len() > 2048
                        || trimmed.contains('\0')
                        || trimmed.chars().any(char::is_control)
                    {
                        *cwd = None;
                    }
                }
                true
            }
            Self::Split {
                ratio,
                first,
                second,
                ..
            } => {
                if !ratio.is_finite() {
                    *ratio = 0.5;
                } else {
                    *ratio = ratio.clamp(MIN_SPLIT_RATIO, MAX_SPLIT_RATIO);
                }
                first.sanitize(depth + 1) && second.sanitize(depth + 1)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SavedTab {
    #[serde(default)]
    pub custom_title: Option<String>,
    #[serde(default)]
    pub color_tag: Option<String>,
    #[serde(default)]
    pub active_pane_index: usize,
    #[serde(default)]
    pub zoomed_pane_index: Option<usize>,
    pub root: SavedPaneNode,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SavedWindowState {
    #[serde(default)]
    pub display_uuid: Option<String>,
    #[serde(default)]
    pub mode: SavedWindowMode,
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
    #[serde(default)]
    pub sidebar_open: bool,
    #[serde(default)]
    pub active_tab: usize,
    #[serde(default)]
    pub tabs: Vec<SavedTab>,
}

impl SavedWindowState {
    pub fn from_window_bounds(
        display_uuid: Option<String>,
        wb: WindowBounds,
        sidebar_open: bool,
        active_tab: usize,
        tabs: Vec<SavedTab>,
    ) -> Self {
        let (mode, bounds) = match wb {
            WindowBounds::Windowed(b) => (SavedWindowMode::Windowed, b),
            WindowBounds::Maximized(b) => (SavedWindowMode::Maximized, b),
            WindowBounds::Fullscreen(b) => (SavedWindowMode::Fullscreen, b),
        };
        Self {
            display_uuid,
            mode,
            x: f32::from(bounds.origin.x),
            y: f32::from(bounds.origin.y),
            width: f32::from(bounds.size.width).clamp(MIN_WINDOW_WIDTH, MAX_WINDOW_DIM),
            height: f32::from(bounds.size.height).clamp(MIN_WINDOW_HEIGHT, MAX_WINDOW_DIM),
            sidebar_open,
            active_tab,
            tabs,
        }
    }

    pub fn sanitize(&mut self) {
        if let Some(ref raw) = self.display_uuid
            && Uuid::parse_str(raw.trim()).is_err()
        {
            self.display_uuid = None;
        }
        if !self.x.is_finite() {
            self.x = 0.0;
        }
        if !self.y.is_finite() {
            self.y = 0.0;
        }
        self.width = if self.width.is_finite() {
            self.width.clamp(MIN_WINDOW_WIDTH, MAX_WINDOW_DIM)
        } else {
            DEFAULT_WINDOW_WIDTH
        };
        self.height = if self.height.is_finite() {
            self.height.clamp(MIN_WINDOW_HEIGHT, MAX_WINDOW_DIM)
        } else {
            DEFAULT_WINDOW_HEIGHT
        };

        self.tabs.truncate(MAX_SAVED_TABS);
        self.tabs.retain_mut(|tab| {
            let panes = tab.root.pane_count();
            if panes == 0 || panes > MAX_SAVED_PANES_PER_TAB {
                return false;
            }
            if !tab.root.sanitize(0) {
                return false;
            }
            if let Some(ref mut title) = tab.custom_title {
                let clean: String = title
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(64)
                    .collect();
                let trimmed = clean.trim();
                if trimmed.is_empty() {
                    tab.custom_title = None;
                } else {
                    *title = trimmed.to_string();
                }
            }
            if let Some(ref mut tag) = tab.color_tag {
                let clean: String = tag
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                    .take(24)
                    .collect();
                if clean.is_empty() {
                    tab.color_tag = None;
                } else {
                    *tag = clean;
                }
            }
            if tab.active_pane_index >= panes {
                tab.active_pane_index = 0;
            }
            if let Some(zoom_idx) = tab.zoomed_pane_index
                && (panes <= 1 || zoom_idx >= panes)
            {
                tab.zoomed_pane_index = None;
            }
            true
        });

        if self.tabs.is_empty() {
            self.active_tab = 0;
        } else if self.active_tab >= self.tabs.len() {
            self.active_tab = self.tabs.len() - 1;
        }
    }
}

/// Top-level persisted multi-window state written to `<config_dir>/Fjord/window_state.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct SavedAppState {
    pub windows: Vec<SavedWindowState>,
}

impl SavedAppState {
    pub fn sanitize(&mut self) {
        self.windows.truncate(MAX_SAVED_WINDOWS);
        for win in &mut self.windows {
            win.sanitize();
        }
    }
}

/// Backward-compatible deserialization supporting both v2 (`{ "windows": [...] }`) and v1
/// single-window JSON files.
#[derive(Deserialize)]
#[serde(untagged)]
enum SavedStateWire {
    Multi(SavedAppState),
    Single(Box<SavedWindowState>),
}

/// In-memory live registry coordinating multi-window persistence so multiple open windows never
/// clobber each other, closing a secondary window removes it from disk, and quitting the app
/// preserves every open window.
#[derive(Default)]
struct LiveWindowRegistry {
    windows: Vec<(Uuid, SavedWindowState)>,
}

impl LiveWindowRegistry {
    fn upsert(&mut self, id: Uuid, mut state: SavedWindowState) -> SavedAppState {
        state.sanitize();
        if let Some((_, existing)) = self.windows.iter_mut().find(|(win_id, _)| *win_id == id) {
            *existing = state;
        } else {
            self.windows.push((id, state));
        }
        self.snapshot()
    }

    fn on_window_closing(
        &mut self,
        id: Uuid,
        final_state: Option<SavedWindowState>,
        quitting: bool,
    ) -> Option<SavedAppState> {
        if quitting {
            if let Some(st) = final_state {
                return Some(self.upsert(id, st));
            }
            return (!self.windows.is_empty()).then(|| self.snapshot());
        }

        if self.windows.len() > 1 {
            // Another window remains open; remove the closed secondary window so only open
            // windows are restored next time.
            self.windows.retain(|(win_id, _)| *win_id != id);
            return Some(self.snapshot());
        }

        // Last remaining window: record its final state so geometry & session survive restart.
        if let Some(st) = final_state {
            return Some(self.upsert(id, st));
        }
        (!self.windows.is_empty()).then(|| self.snapshot())
    }

    fn on_window_dropped(&mut self, id: Uuid, quitting: bool) -> Option<SavedAppState> {
        if quitting || self.windows.len() <= 1 {
            return None;
        }
        let before = self.windows.len();
        self.windows.retain(|(win_id, _)| *win_id != id);
        (self.windows.len() != before).then(|| self.snapshot())
    }

    fn latest(&self) -> Option<SavedWindowState> {
        self.windows.last().map(|(_, st)| st.clone())
    }

    fn snapshot(&self) -> SavedAppState {
        let mut app = SavedAppState {
            windows: self.windows.iter().map(|(_, st)| st.clone()).collect(),
        };
        app.sanitize();
        app
    }
}

static LIVE_REGISTRY: OnceLock<Mutex<LiveWindowRegistry>> = OnceLock::new();
static APP_QUITTING: AtomicBool = AtomicBool::new(false);

fn registry() -> &'static Mutex<LiveWindowRegistry> {
    LIVE_REGISTRY.get_or_init(|| Mutex::new(LiveWindowRegistry::default()))
}

/// Mark that the entire application is quitting (`Quit` / update restart) so closing each window
/// preserves all open windows instead of removing them one by one.
pub fn mark_app_quitting() {
    APP_QUITTING.store(true, Ordering::SeqCst);
}

/// Return the most recently recorded live window state (used when cascading `New Window`).
pub fn latest_live_window_state() -> Option<SavedWindowState> {
    registry()
        .lock()
        .ok()
        .and_then(|reg| reg.latest())
        .or_else(|| load_app_state().and_then(|mut s| s.windows.pop()))
}

/// Update a live window's state in the registry and persist the full multi-window snapshot.
pub fn record_live_window(window_id: Uuid, state: SavedWindowState) {
    let snapshot = {
        let Ok(mut reg) = registry().lock() else {
            return;
        };
        reg.upsert(window_id, state)
    };
    write_app_state(snapshot);
}

/// Persist state when a window is closing (keeping all windows if quitting, keeping this window if
/// it is the last window, or removing it if other windows remain open).
pub fn record_window_closing(window_id: Uuid, final_state: Option<SavedWindowState>) {
    let quitting = APP_QUITTING.load(Ordering::SeqCst);
    let snapshot = {
        let Ok(mut reg) = registry().lock() else {
            return;
        };
        reg.on_window_closing(window_id, final_state, quitting)
    };
    if let Some(app_state) = snapshot {
        write_app_state(app_state);
    }
}

/// Cleanup safety net when a `Workspace` drops unexpectedly while other windows stay open.
pub fn unregister_dropped_window(window_id: Uuid) {
    let quitting = APP_QUITTING.load(Ordering::SeqCst);
    let snapshot = {
        let Ok(mut reg) = registry().lock() else {
            return;
        };
        reg.on_window_dropped(window_id, quitting)
    };
    if let Some(app_state) = snapshot {
        write_app_state(app_state);
    }
}

/// Load saved multi-window geometry & session layout from `<config_dir>/Fjord/window_state.json`.
pub fn load_app_state() -> Option<SavedAppState> {
    let path = window_state_file_path();
    let bytes = match read_bounded_regular_file(&path, MAX_STATE_BYTES) {
        Ok(b) => b,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
        Err(err) => {
            warn!("could not read window state file: {err}");
            return None;
        }
    };
    parse_app_state_bytes(&bytes)
}

/// Snapshot the live multi-window state (or fall back to local disk) as a compact JSON string
/// suitable for encrypted backup inside `devices/<device-id>.fjord`.
pub fn serialize_live_app_state_json() -> Option<String> {
    let state = registry()
        .lock()
        .ok()
        .and_then(|reg| (!reg.windows.is_empty()).then(|| reg.snapshot()))
        .or_else(load_app_state)?;
    if state.windows.is_empty() {
        return None;
    }
    let json = serde_json::to_string(&state).ok()?;
    (json.len() as u64 <= MAX_STATE_BYTES).then_some(json)
}

/// Parse and sanitize a backed-up multi-window session JSON payload from a `DeviceProfile`.
pub fn parse_saved_app_state_json(json: &str) -> Option<SavedAppState> {
    if json.len() as u64 > MAX_STATE_BYTES {
        return None;
    }
    parse_app_state_bytes(json.as_bytes())
}

/// Return `(window_count, total_tab_count)` for a backed-up `DeviceProfile` session payload.
pub fn summarize_saved_app_state_json(json: &str) -> Option<(usize, usize)> {
    let state = parse_saved_app_state_json(json)?;
    let wins = state.windows.len();
    let tabs: usize = state.windows.iter().map(|w| w.tabs.len()).sum();
    Some((wins, tabs))
}

/// Persist a restored `SavedAppState` to the local `window_state.json`.
pub fn write_app_state_snapshot(state: SavedAppState) {
    write_app_state(state);
}

fn parse_app_state_bytes(bytes: &[u8]) -> Option<SavedAppState> {
    let mut state = match serde_json::from_slice::<SavedStateWire>(bytes) {
        Ok(SavedStateWire::Multi(multi)) => multi,
        Ok(SavedStateWire::Single(single)) => SavedAppState {
            windows: vec![*single],
        },
        Err(err) => {
            warn!("ignoring malformed window state JSON: {err}");
            return None;
        }
    };
    state.sanitize();
    (!state.windows.is_empty()).then_some(state)
}

fn write_app_state(mut state: SavedAppState) {
    state.sanitize();
    let Ok(bytes) = serde_json::to_vec_pretty(&state) else {
        return;
    };
    let path = window_state_file_path();
    if let Err(err) = write_private_file_atomic(&path, &bytes) {
        warn!("could not save window state: {err}");
    }
}

/// Resolved target monitor and safe window bounds for `WindowOptions`.
#[derive(Debug, Clone, Copy)]
pub struct ResolvedWindowPlacement {
    pub display_id: Option<DisplayId>,
    pub window_bounds: WindowBounds,
}

#[derive(Debug, Clone)]
struct DisplayCandidate {
    id: DisplayId,
    uuid: Option<String>,
    visible_bounds: Bounds<Pixels>,
}

/// Resolve startup `display_id` and `WindowBounds` from an optional saved state.
///
/// Matches the saved display by its stable `PlatformDisplay::uuid()` so windows on secondary
/// monitors (and mixed-DPI setups on Windows/macOS) reopen on the exact monitor they lived on.
/// All coordinates are clamped against `visible_bounds()` so titlebars and edges are never hidden
/// behind the macOS menu bar / Dock or Windows taskbar, and windows from disconnected monitors
/// center cleanly on the primary display.
pub fn resolve_startup_window_placement(
    saved: Option<&SavedWindowState>,
    offset_for_new_window: bool,
    cx: &App,
) -> ResolvedWindowPlacement {
    let displays: Vec<DisplayCandidate> = cx
        .displays()
        .into_iter()
        .map(|d| DisplayCandidate {
            id: d.id(),
            uuid: d.uuid().ok().map(|u| u.to_string()),
            visible_bounds: d.visible_bounds(),
        })
        .collect();
    let primary_id = cx.primary_display().map(|d| d.id());

    if let Some(st) = saved
        && let Some(resolved) =
            resolve_against_displays(st, offset_for_new_window, &displays, primary_id)
    {
        return resolved;
    }

    let default_size = size(px(DEFAULT_WINDOW_WIDTH), px(DEFAULT_WINDOW_HEIGHT));
    ResolvedWindowPlacement {
        display_id: primary_id,
        window_bounds: WindowBounds::Windowed(Bounds::centered(primary_id, default_size, cx)),
    }
}

fn resolve_against_displays(
    st: &SavedWindowState,
    offset_for_new_window: bool,
    displays: &[DisplayCandidate],
    primary_id: Option<DisplayId>,
) -> Option<ResolvedWindowPlacement> {
    let shift = if offset_for_new_window {
        CASCADE_OFFSET_PX
    } else {
        0.0
    };
    let desired_x = st.x + shift;
    let desired_y = st.y + shift;
    let desired_w = st.width.clamp(MIN_WINDOW_WIDTH, MAX_WINDOW_DIM);
    let desired_h = st.height.clamp(MIN_WINDOW_HEIGHT, MAX_WINDOW_DIM);

    if displays.is_empty() {
        let rect = Bounds::new(
            point(px(desired_x), px(desired_y)),
            size(px(desired_w), px(desired_h)),
        );
        return Some(ResolvedWindowPlacement {
            display_id: primary_id,
            window_bounds: wrap_window_mode(st.mode, offset_for_new_window, rect),
        });
    }

    // 1. Exact display UUID match (handles macOS display-relative coordinates and Windows
    //    multi-monitor mixed-DPI setups accurately).
    if let Some(saved_uuid) = st.display_uuid.as_deref() {
        if let Some(matched) = displays
            .iter()
            .find(|d| d.uuid.as_deref() == Some(saved_uuid))
        {
            let clamped = clamp_rect_into_visible(
                desired_x,
                desired_y,
                desired_w,
                desired_h,
                matched.visible_bounds,
            );
            return Some(ResolvedWindowPlacement {
                display_id: Some(matched.id),
                window_bounds: wrap_window_mode(st.mode, offset_for_new_window, clamped),
            });
        }

        // The monitor this window lived on was disconnected: center cleanly on the primary display.
        let fallback = primary_id
            .and_then(|pid| displays.iter().find(|d| d.id == pid))
            .or_else(|| displays.first())?;
        let centered = center_rect_in_visible(desired_w, desired_h, fallback.visible_bounds);
        return Some(ResolvedWindowPlacement {
            display_id: Some(fallback.id),
            window_bounds: wrap_window_mode(st.mode, offset_for_new_window, centered),
        });
    }

    // 2. Legacy state without `display_uuid`: match any display whose visible area contains the
    //    window's center (or has meaningful overlap), otherwise center on primary.
    let cx_pt = desired_x + desired_w * 0.5;
    let cy_pt = desired_y + desired_h * 0.5;
    if let Some(matched) = displays.iter().find(|d| {
        let vx = f32::from(d.visible_bounds.origin.x);
        let vy = f32::from(d.visible_bounds.origin.y);
        let vw = f32::from(d.visible_bounds.size.width);
        let vh = f32::from(d.visible_bounds.size.height);
        cx_pt >= vx && cx_pt <= vx + vw && cy_pt >= vy && cy_pt <= vy + vh
    }) {
        let clamped = clamp_rect_into_visible(
            desired_x,
            desired_y,
            desired_w,
            desired_h,
            matched.visible_bounds,
        );
        return Some(ResolvedWindowPlacement {
            display_id: Some(matched.id),
            window_bounds: wrap_window_mode(st.mode, offset_for_new_window, clamped),
        });
    }

    let fallback = primary_id
        .and_then(|pid| displays.iter().find(|d| d.id == pid))
        .or_else(|| displays.first())?;
    let centered = center_rect_in_visible(desired_w, desired_h, fallback.visible_bounds);
    Some(ResolvedWindowPlacement {
        display_id: Some(fallback.id),
        window_bounds: wrap_window_mode(st.mode, offset_for_new_window, centered),
    })
}

fn wrap_window_mode(
    mode: SavedWindowMode,
    offset_for_new_window: bool,
    rect: Bounds<Pixels>,
) -> WindowBounds {
    match (mode, offset_for_new_window) {
        (SavedWindowMode::Maximized, false) => WindowBounds::Maximized(rect),
        (SavedWindowMode::Fullscreen, false) => WindowBounds::Fullscreen(rect),
        _ => WindowBounds::Windowed(rect),
    }
}

/// Clamp `(x, y, w, h)` so the window fits completely within `visible` (excluding taskbar, Dock,
/// and macOS menu bar) and its center always lands inside the target monitor.
fn clamp_rect_into_visible(
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    visible: Bounds<Pixels>,
) -> Bounds<Pixels> {
    let vx = f32::from(visible.origin.x);
    let vy = f32::from(visible.origin.y);
    let vw = f32::from(visible.size.width).max(MIN_WINDOW_WIDTH);
    let vh = f32::from(visible.size.height).max(MIN_WINDOW_HEIGHT);

    let clamped_w = w.clamp(MIN_WINDOW_WIDTH, vw);
    let clamped_h = h.clamp(MIN_WINDOW_HEIGHT, vh);
    let max_x = (vx + vw - clamped_w).max(vx);
    let max_y = (vy + vh - clamped_h).max(vy);
    let clamped_x = x.clamp(vx, max_x);
    let clamped_y = y.clamp(vy, max_y);

    Bounds::new(
        point(px(clamped_x), px(clamped_y)),
        size(px(clamped_w), px(clamped_h)),
    )
}

/// Center `(w, h)` cleanly inside `visible`, shrinking if the target monitor is smaller.
fn center_rect_in_visible(w: f32, h: f32, visible: Bounds<Pixels>) -> Bounds<Pixels> {
    let vx = f32::from(visible.origin.x);
    let vy = f32::from(visible.origin.y);
    let vw = f32::from(visible.size.width).max(MIN_WINDOW_WIDTH);
    let vh = f32::from(visible.size.height).max(MIN_WINDOW_HEIGHT);

    let clamped_w = w.clamp(MIN_WINDOW_WIDTH, vw);
    let clamped_h = h.clamp(MIN_WINDOW_HEIGHT, vh);
    let cx_pos = vx + ((vw - clamped_w) * 0.5).max(0.0);
    let cy_pos = vy + ((vh - clamped_h) * 0.5).max(0.0);

    Bounds::new(
        point(px(cx_pos), px(cy_pos)),
        size(px(clamped_w), px(clamped_h)),
    )
}

/// Resolve a saved working directory string back into an existing local directory.
pub fn resolve_saved_cwd(raw: Option<&str>) -> Option<PathBuf> {
    let trimmed = raw?.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed.contains('\0')
        || trimmed.chars().any(char::is_control)
    {
        return None;
    }
    let pb = PathBuf::from(trimmed);
    (pb.is_absolute() && pb.is_dir()).then_some(pb)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_display(id: u64, uuid: &str, x: f32, y: f32, w: f32, h: f32) -> DisplayCandidate {
        DisplayCandidate {
            id: DisplayId::new(id),
            uuid: Some(uuid.to_string()),
            visible_bounds: Bounds::new(point(px(x), px(y)), size(px(w), px(h))),
        }
    }

    #[test]
    fn restores_window_onto_matching_secondary_display_by_uuid() {
        let primary_uuid = Uuid::new_v4().to_string();
        let secondary_uuid = Uuid::new_v4().to_string();
        let displays = vec![
            // Primary display with a 32px top menu bar inset.
            test_display(1, &primary_uuid, 0.0, 32.0, 1440.0, 868.0),
            // Secondary monitor (e.g. Windows monitor to the right or macOS display-relative).
            test_display(2, &secondary_uuid, 1440.0, 0.0, 2560.0, 1400.0),
        ];
        let saved = SavedWindowState {
            display_uuid: Some(secondary_uuid),
            mode: SavedWindowMode::Maximized,
            x: 1600.0,
            y: 120.0,
            width: 1200.0,
            height: 800.0,
            sidebar_open: false,
            active_tab: 0,
            tabs: vec![],
        };

        let resolved =
            resolve_against_displays(&saved, false, &displays, Some(DisplayId::new(1))).unwrap();
        assert_eq!(resolved.display_id, Some(DisplayId::new(2)));
        match resolved.window_bounds {
            WindowBounds::Maximized(b) => {
                assert_eq!(f32::from(b.origin.x), 1600.0);
                assert_eq!(f32::from(b.origin.y), 120.0);
                assert_eq!(f32::from(b.size.width), 1200.0);
                assert_eq!(f32::from(b.size.height), 800.0);
            }
            other => panic!("expected Maximized bounds, got {other:?}"),
        }
    }

    #[test]
    fn centers_window_inside_primary_visible_bounds_when_saved_monitor_unplugged() {
        let primary_uuid = Uuid::new_v4().to_string();
        let unplugged_uuid = Uuid::new_v4().to_string();
        let displays = vec![test_display(1, &primary_uuid, 0.0, 38.0, 1440.0, 822.0)];
        let saved = SavedWindowState {
            display_uuid: Some(unplugged_uuid),
            mode: SavedWindowMode::Windowed,
            x: 2600.0,
            y: 120.0,
            width: 1800.0,
            height: 1100.0,
            sidebar_open: false,
            active_tab: 0,
            tabs: vec![],
        };

        let resolved =
            resolve_against_displays(&saved, false, &displays, Some(DisplayId::new(1))).unwrap();
        assert_eq!(resolved.display_id, Some(DisplayId::new(1)));
        match resolved.window_bounds {
            WindowBounds::Windowed(b) => {
                assert_eq!(f32::from(b.origin.x), 0.0);
                // Respects top menu bar inset (38px).
                assert_eq!(f32::from(b.origin.y), 38.0);
                assert_eq!(f32::from(b.size.width), 1440.0);
                assert_eq!(f32::from(b.size.height), 822.0);
            }
            other => panic!("expected Windowed bounds, got {other:?}"),
        }
    }

    #[test]
    fn clamps_titlebar_below_menubar_and_inside_visible_area() {
        let primary_uuid = Uuid::new_v4().to_string();
        let displays = vec![test_display(1, &primary_uuid, 0.0, 32.0, 1440.0, 828.0)];
        let saved = SavedWindowState {
            display_uuid: Some(primary_uuid),
            mode: SavedWindowMode::Windowed,
            x: 1300.0,
            y: -10.0,
            width: 900.0,
            height: 600.0,
            sidebar_open: false,
            active_tab: 0,
            tabs: vec![],
        };

        let resolved =
            resolve_against_displays(&saved, false, &displays, Some(DisplayId::new(1))).unwrap();
        match resolved.window_bounds {
            WindowBounds::Windowed(b) => {
                assert_eq!(f32::from(b.origin.x), 540.0);
                assert_eq!(f32::from(b.origin.y), 32.0);
                assert_eq!(f32::from(b.size.width), 900.0);
                assert_eq!(f32::from(b.size.height), 600.0);
            }
            other => panic!("expected Windowed bounds, got {other:?}"),
        }
    }

    #[test]
    fn sanitizes_zoomed_pane_display_uuid_split_ratios_and_tab_names() {
        let mut st = SavedWindowState {
            display_uuid: Some("not-a-uuid".to_string()),
            mode: SavedWindowMode::Windowed,
            x: f32::NAN,
            y: 40.0,
            width: 50.0,
            height: 99_999.0,
            sidebar_open: true,
            active_tab: 99,
            tabs: vec![SavedTab {
                custom_title: Some("  prod\x1b[31m-tab  ".to_string()),
                color_tag: Some("emerald!!".to_string()),
                active_pane_index: 42,
                zoomed_pane_index: Some(1),
                root: SavedPaneNode::Split {
                    axis: SavedSplitAxis::Vertical,
                    ratio: 9.0,
                    first: Box::new(SavedPaneNode::Leaf {
                        cwd: Some("/tmp".to_string()),
                    }),
                    second: Box::new(SavedPaneNode::Leaf {
                        cwd: Some("bad\0path".to_string()),
                    }),
                },
            }],
        };
        st.sanitize();
        assert_eq!(st.display_uuid, None);
        assert_eq!(st.x, 0.0);
        assert_eq!(st.width, MIN_WINDOW_WIDTH);
        assert_eq!(st.height, MAX_WINDOW_DIM);
        assert_eq!(st.active_tab, 0);
        assert_eq!(st.tabs[0].custom_title.as_deref(), Some("prod[31m-tab"));
        assert_eq!(st.tabs[0].color_tag.as_deref(), Some("emerald"));
        assert_eq!(st.tabs[0].active_pane_index, 0);
        assert_eq!(st.tabs[0].zoomed_pane_index, Some(1));
        match &st.tabs[0].root {
            SavedPaneNode::Split { ratio, second, .. } => {
                assert!((*ratio - MAX_SPLIT_RATIO).abs() < 1e-6);
                assert_eq!(**second, SavedPaneNode::Leaf { cwd: None });
            }
            _ => panic!("expected split"),
        }
    }

    #[test]
    fn multi_window_registry_handles_individual_close_and_app_quit() {
        let mut reg = LiveWindowRegistry::default();
        let w1 = Uuid::new_v4();
        let w2 = Uuid::new_v4();
        let s1 = SavedWindowState {
            display_uuid: None,
            mode: SavedWindowMode::Windowed,
            x: 100.0,
            y: 100.0,
            width: 1120.0,
            height: 720.0,
            sidebar_open: false,
            active_tab: 0,
            tabs: vec![],
        };
        let mut s2 = s1.clone();
        s2.x = 200.0;

        reg.upsert(w1, s1.clone());
        reg.upsert(w2, s2.clone());
        assert_eq!(reg.snapshot().windows.len(), 2);

        // Closing secondary window while w1 stays open removes w2 from saved state.
        let after_close_w2 = reg.on_window_closing(w2, Some(s2.clone()), false).unwrap();
        assert_eq!(after_close_w2.windows.len(), 1);
        assert_eq!(after_close_w2.windows[0].x, 100.0);

        // Re-open w2 and simulate Cmd+Q (quitting=true): both windows are preserved.
        reg.upsert(w2, s2.clone());
        let on_quit = reg.on_window_closing(w2, Some(s2), true).unwrap();
        assert_eq!(on_quit.windows.len(), 2);
    }

    #[test]
    fn parses_both_legacy_single_window_and_multi_window_json() {
        let legacy = r#"{"mode":"windowed","x":120,"y":80,"width":1100,"height":700,"active_tab":0,"tabs":[]}"#;
        let parsed_legacy = parse_app_state_bytes(legacy.as_bytes()).unwrap();
        assert_eq!(parsed_legacy.windows.len(), 1);
        assert_eq!(parsed_legacy.windows[0].x, 120.0);

        let multi = serde_json::to_vec(&parsed_legacy).unwrap();
        let parsed_multi = parse_app_state_bytes(&multi).unwrap();
        assert_eq!(parsed_multi.windows.len(), 1);
        assert_eq!(parsed_multi.windows[0].x, 120.0);
    }
}
