//! Declarative GPUI layout tree (`UiNode` JSON-DSL) and sandboxed live Rhai UI/canvas mod runtime.
//!
//! Enables users and MCP clients to compose custom window chrome, sidebars, status bars,
//! pane-header widgets, and animated 2D GPU backgrounds rendered natively by GPUI without
//! recompiling Rust.
//!
//! Security boundary:
//! - Scripts execute inside a strictly sandboxed Rhai engine (`eval` disabled, zero filesystem,
//!   network, process, or environment access) with tight operation, recursion, and allocation caps.
//! - Render context exposes only safe visual workspace metadata (tab titles, local/ssh kind,
//!   uptime, viewport dimensions, and active theme hex colors) — never vault secrets, passwords,
//!   SSH credentials, or terminal scrollback text.
//! - Button actions are strictly allowlisted to safe Fjord UI commands.

use std::cell::RefCell;
use std::collections::hash_map::DefaultHasher;
use std::fs;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

static BOOT_SAFE_MODE: AtomicBool = AtomicBool::new(false);

pub fn set_boot_safe_mode(enabled: bool) {
    BOOT_SAFE_MODE.store(enabled, Ordering::Relaxed);
}

pub fn is_boot_safe_mode() -> bool {
    BOOT_SAFE_MODE.load(Ordering::Relaxed)
}

/// Generate a ready-to-paste MCP client configuration snippet pointing to the current Fjord binary.
pub fn mcp_client_config_json() -> String {
    let exe = std::env::current_exe()
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "fjord-app".to_string());
    serde_json::to_string_pretty(&serde_json::json!({
        "mcpServers": {
            "fjord": {
                "command": exe,
                "args": ["mcp"]
            }
        }
    }))
    .unwrap_or_default()
}

use fjord_vault::{read_bounded_regular_file, write_private_file_atomic};
use gpui::{Hsla, Rgba, rgba};
use rhai::{AST, Dynamic, Engine, Scope};
use serde::{Deserialize, Serialize};

use crate::theme::Theme;

const MAX_LAYOUT_FILE_BYTES: u64 = 128 * 1024;
const MAX_MOD_SCRIPT_BYTES: u64 = 64 * 1024;
const MAX_MOD_MANIFEST_BYTES: u64 = 16 * 1024;
const MAX_MODS_LOADED: usize = 32;
const MAX_TREE_DEPTH: usize = 12;
const MAX_TOTAL_NODES: usize = 128;
const MAX_CANVAS_OPS: usize = 1_024;
const MAX_SCRIPT_OPS: u64 = 120_000;
const MOD_CIRCUIT_BREAKER_THRESHOLD: u32 = 3;

/// Styling properties for declarative GPUI layout nodes.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UiStyle {
    pub width: Option<f32>,
    pub height: Option<f32>,
    pub min_w: Option<f32>,
    pub max_w: Option<f32>,
    pub flex_1: bool,
    pub gap: Option<f32>,
    pub p: Option<f32>,
    pub px: Option<f32>,
    pub py: Option<f32>,
    pub bg: Option<String>,
    pub border_color: Option<String>,
    pub border_width: Option<f32>,
    pub radius: Option<f32>,
    /// Cross-axis alignment: `"start"`, `"center"`, `"end"`, `"stretch"`.
    pub align: Option<String>,
    /// Main-axis justification: `"start"`, `"center"`, `"end"`, `"between"`.
    pub justify: Option<String>,
    pub opacity: Option<f32>,
    pub scroll_y: bool,
}

fn default_canvas_font_size() -> f32 {
    13.0
}

fn default_canvas_line_width() -> f32 {
    1.5
}

/// 2D GPU drawing primitive painted directly onto a GPUI `canvas()` element.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum CanvasOp {
    Rect {
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        color: String,
        #[serde(default)]
        radius: f32,
    },
    Circle {
        cx: f32,
        cy: f32,
        r: f32,
        color: String,
    },
    Line {
        x1: f32,
        y1: f32,
        x2: f32,
        y2: f32,
        color: String,
        #[serde(default = "default_canvas_line_width")]
        width: f32,
    },
    Text {
        x: f32,
        y: f32,
        text: String,
        color: String,
        #[serde(default = "default_canvas_font_size")]
        size: f32,
    },
}

/// Recursive declarative UI node rendered directly into native GPUI elements.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UiNode {
    Row {
        #[serde(default)]
        style: UiStyle,
        #[serde(default)]
        children: Vec<UiNode>,
    },
    Col {
        #[serde(default)]
        style: UiStyle,
        #[serde(default)]
        children: Vec<UiNode>,
    },
    Text {
        text: String,
        #[serde(default)]
        size: Option<f32>,
        #[serde(default)]
        weight: Option<String>,
        #[serde(default)]
        color: Option<String>,
        #[serde(default)]
        mono: bool,
        #[serde(default)]
        style: UiStyle,
    },
    Badge {
        label: String,
        #[serde(default)]
        color: Option<String>,
        #[serde(default)]
        bg: Option<String>,
        #[serde(default)]
        mono: bool,
    },
    Button {
        label: String,
        action: String,
        #[serde(default)]
        color: Option<String>,
        #[serde(default)]
        bg: Option<String>,
        #[serde(default)]
        style: UiStyle,
    },
    Spacer,
    Divider {
        #[serde(default)]
        vertical: bool,
        #[serde(default)]
        color: Option<String>,
    },
    /// Built-in interactive Fjord tab bar (horizontal or vertical) with custom dimensions.
    TabStrip {
        /// `"horizontal"` or `"vertical"` (default: `"horizontal"`).
        #[serde(default)]
        orientation: Option<String>,
        /// Individual tab height in pixels (`22..=56`).
        #[serde(default)]
        tab_height: Option<f32>,
        /// Rail width in pixels for vertical orientation (`140..=360`).
        #[serde(default)]
        width: Option<f32>,
        /// Whether to render the Hosts sidebar toggle button inside the strip.
        #[serde(default)]
        show_sidebar_button: Option<bool>,
    },
    /// Mounts Fjord's active terminal pane tree (or Settings/SFTP/Connections tab).
    TerminalCanvas,
    /// Mounts Fjord's encrypted Hosts sidebar when toggled open.
    HostsSidebar,
    /// Mounts a loaded live script mod by its slug ID.
    ModSlot {
        mod_id: String,
    },
    /// Native 2D GPU canvas painted from lightweight draw commands.
    Canvas {
        #[serde(default)]
        width: Option<f32>,
        #[serde(default)]
        height: Option<f32>,
        #[serde(default)]
        ops: Vec<CanvasOp>,
    },
}

/// Top-level custom window layout definition stored in `<vault_dir>/layout.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomLayoutFile {
    #[serde(default = "default_layout_version")]
    pub version: u32,
    pub root: UiNode,
}

fn default_layout_version() -> u32 {
    1
}

/// Where a live script mod is mounted in the Fjord workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModMount {
    /// Full-window GPU layer behind terminal panes (ideal for animated backgrounds).
    Background,
    /// Horizontal bar rendered above the workspace body.
    TopBar,
    /// Horizontal bar rendered below the workspace body.
    BottomBar,
    /// Side panel rendered to the left of the workspace body.
    LeftPanel,
    /// Side panel rendered to the right of the workspace body.
    RightPanel,
    /// Inline widget rendered inside the left side of every pane header.
    PaneHeaderLeft,
    /// Inline widget rendered inside the right side of every pane header.
    PaneHeaderRight,
    /// Mounted explicitly via `{ "type": "mod_slot", "mod_id": "..." }` in `layout.json`.
    Manual,
}

impl ModMount {
    pub const ALL: &'static [&'static str] = &[
        "background",
        "top_bar",
        "bottom_bar",
        "left_panel",
        "right_panel",
        "pane_header_left",
        "pane_header_right",
        "manual",
    ];
}

/// Persisted metadata for a single sandboxed Fjord script mod (`mods/<id>.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModManifest {
    pub id: String,
    pub name: String,
    #[serde(default = "default_mod_enabled")]
    pub enabled: bool,
    pub mount: ModMount,
    /// Optional animation redraw rate (`0` = reactive only, `1..=30` = animated frames/sec).
    #[serde(default)]
    pub fps: u8,
}

fn default_mod_enabled() -> bool {
    true
}

/// Safe, zero-secret summary of a tab passed into script mods and template interpolation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModTabSummary {
    pub index: usize,
    pub title: String,
    pub kind: String,
    pub is_active: bool,
    pub is_busy: bool,
    pub is_exited: bool,
    pub pane_count: usize,
    pub uptime_secs: u64,
}

/// Active theme hex colors exposed to sandboxed script mods via `ctx.theme`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModThemeColors {
    pub chrome_bg: String,
    pub terminal_bg: String,
    pub surface: String,
    pub accent: String,
    pub accent_fg: String,
    pub text: String,
    pub muted: String,
    pub border: String,
    pub is_dark: bool,
}

impl ModThemeColors {
    pub fn from_theme(theme: &Theme) -> Self {
        Self {
            chrome_bg: hsla_to_hex(theme.chrome_bg),
            terminal_bg: hsla_to_hex(theme.terminal_bg),
            surface: hsla_to_hex(theme.tab_active_bg),
            accent: hsla_to_hex(theme.accent),
            accent_fg: hsla_to_hex(theme.accent_fg),
            text: hsla_to_hex(theme.text_primary),
            muted: hsla_to_hex(theme.text_muted),
            border: hsla_to_hex(theme.chrome_border),
            is_dark: theme.is_ui_dark(),
        }
    }

    pub fn sample() -> Self {
        Self {
            chrome_bg: "#11161f".to_string(),
            terminal_bg: "#0b0f14".to_string(),
            surface: "#1a2230".to_string(),
            accent: "#38bdf8".to_string(),
            accent_fg: "#04111a".to_string(),
            text: "#e6edf3".to_string(),
            muted: "#8b949e".to_string(),
            border: "#263244".to_string(),
            is_dark: true,
        }
    }
}

pub fn hsla_to_hex(color: Hsla) -> String {
    let rgb: Rgba = color.into();
    let r = (rgb.r.clamp(0.0, 1.0) * 255.0).round() as u8;
    let g = (rgb.g.clamp(0.0, 1.0) * 255.0).round() as u8;
    let b = (rgb.b.clamp(0.0, 1.0) * 255.0).round() as u8;
    format!("#{r:02x}{g:02x}{b:02x}")
}

/// Safe, zero-secret UI render context exposed to sandboxed script mods (`fn render(ctx)`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModRenderContext {
    pub time_s: f64,
    pub width: f32,
    pub height: f32,
    pub tab_count: usize,
    pub active_tab: usize,
    pub active_title: String,
    pub active_kind: String,
    pub active_uptime_secs: u64,
    pub active_cwd: String,
    pub active_is_busy: bool,
    pub sidebar_open: bool,
    pub time_hms: String,
    pub time_hm: String,
    pub date_ymd: String,
    pub theme: ModThemeColors,
    pub tabs: Vec<ModTabSummary>,
}

impl ModRenderContext {
    /// Deterministic sample context used to dry-run mods during `upsert_mod` validation.
    pub fn sample() -> Self {
        Self {
            time_s: 1.5,
            width: 1200.0,
            height: 800.0,
            tab_count: 2,
            active_tab: 0,
            active_title: "zsh".to_string(),
            active_kind: "local".to_string(),
            active_uptime_secs: 95,
            active_cwd: "~/workspace".to_string(),
            active_is_busy: false,
            sidebar_open: false,
            time_hms: "12:34:56".to_string(),
            time_hm: "12:34".to_string(),
            date_ymd: "2026-01-01".to_string(),
            theme: ModThemeColors::sample(),
            tabs: vec![
                ModTabSummary {
                    index: 0,
                    title: "zsh".to_string(),
                    kind: "local".to_string(),
                    is_active: true,
                    is_busy: false,
                    is_exited: false,
                    pane_count: 1,
                    uptime_secs: 95,
                },
                ModTabSummary {
                    index: 1,
                    title: "ops@prod".to_string(),
                    kind: "ssh".to_string(),
                    is_active: false,
                    is_busy: true,
                    is_exited: false,
                    pane_count: 2,
                    uptime_secs: 420,
                },
            ],
        }
    }

    /// Hash of all non-subsecond workspace state so `0 FPS` / `1 FPS` mods only re-evaluate
    /// when state changes or their own cadence expires.
    pub fn state_fingerprint(&self) -> u64 {
        let mut h = DefaultHasher::new();
        (self.width.round() as i32).hash(&mut h);
        (self.height.round() as i32).hash(&mut h);
        self.tab_count.hash(&mut h);
        self.active_tab.hash(&mut h);
        self.active_title.hash(&mut h);
        self.active_kind.hash(&mut h);
        self.active_uptime_secs.hash(&mut h);
        self.active_cwd.hash(&mut h);
        self.active_is_busy.hash(&mut h);
        self.sidebar_open.hash(&mut h);
        self.time_hms.hash(&mut h);
        self.date_ymd.hash(&mut h);
        self.theme.accent.hash(&mut h);
        self.theme.chrome_bg.hash(&mut h);
        for t in &self.tabs {
            t.index.hash(&mut h);
            t.title.hash(&mut h);
            t.is_active.hash(&mut h);
            t.is_busy.hash(&mut h);
            t.is_exited.hash(&mut h);
            t.pane_count.hash(&mut h);
        }
        h.finish()
    }

    pub fn format_uptime(&self) -> String {
        format_elapsed_secs(self.active_uptime_secs)
    }
}

pub fn format_elapsed_secs(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m", secs / 60)
    } else {
        format!("{}h {:02}m", secs / 3600, (secs % 3600) / 60)
    }
}

/// Interpolate safe `{{...}}` template tokens inside declarative `UiNode::Text` / `Badge` labels.
pub fn interpolate_ui_text(template: &str, ctx: &ModRenderContext) -> String {
    if !template.contains("{{") {
        return fjord_ssh::sanitize_terminal_text(template);
    }
    let replaced = template
        .replace("{{tab.count}}", &ctx.tab_count.to_string())
        .replace("{{tab.active_index}}", &(ctx.active_tab + 1).to_string())
        .replace("{{tab.title}}", &ctx.active_title)
        .replace("{{session.title}}", &ctx.active_title)
        .replace("{{session.kind}}", &ctx.active_kind)
        .replace("{{session.uptime}}", &ctx.format_uptime())
        .replace("{{session.cwd}}", &ctx.active_cwd)
        .replace("{{time.hms}}", &ctx.time_hms)
        .replace("{{time.hm}}", &ctx.time_hm)
        .replace("{{date.ymd}}", &ctx.date_ymd);
    fjord_ssh::sanitize_terminal_text(&replaced)
}

/// Validate a mod slug ID (`[a-z0-9_-]`, 1..=48 chars, starts with alphanumeric).
pub fn validate_mod_id(raw: &str) -> Result<String, String> {
    let id = raw.trim().to_ascii_lowercase();
    if id.is_empty() || id.len() > 48 {
        return Err("Mod `id` must be 1..=48 characters".to_string());
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_'))
        || id.starts_with('-')
        || id.starts_with('_')
    {
        return Err(
            "Mod `id` may only contain [a-z0-9_-] and must start with a letter or digit"
                .to_string(),
        );
    }
    Ok(id)
}

/// Returns `true` if `action` is an allowlisted declarative button action.
pub fn is_allowed_ui_action(action: &str) -> bool {
    let a = action.trim();
    if matches!(
        a,
        "new_tab"
            | "split_right"
            | "split_down"
            | "toggle_sidebar"
            | "open_settings"
            | "open_connections"
            | "open_palette"
            | "open_tools"
            | "open_sftp"
            | "toggle_pane_zoom"
            | "show_ssh_event_log"
            | "restart_session"
            | "trigger_ssh_rekey"
            | "reset_ui_layout"
    ) {
        return true;
    }
    if let Some(rest) = a
        .strip_prefix("select_tab:")
        .or_else(|| a.strip_prefix("close_tab:"))
    {
        return rest.parse::<usize>().is_ok_and(|n| n < 128);
    }
    false
}

/// Validate a color string (`#RRGGBB`, `#RRGGBBAA`, or semantic theme token `$...`).
pub fn is_valid_ui_color_spec(raw: &str) -> bool {
    let trimmed = raw.trim();
    if matches!(
        trimmed,
        "$chrome_bg"
            | "$terminal_bg"
            | "$surface"
            | "$accent"
            | "$accent_fg"
            | "$text"
            | "$muted"
            | "$border"
            | "transparent"
    ) {
        return true;
    }
    let hex = trimmed.strip_prefix('#').unwrap_or(trimmed);
    (hex.len() == 6 || hex.len() == 8) && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Resolve a `#RRGGBB`, `#RRGGBBAA`, or `$token` color string into a GPUI `Hsla`.
pub fn resolve_ui_color(raw: &str, theme: &Theme) -> Option<Hsla> {
    let trimmed = raw.trim();
    match trimmed {
        "$chrome_bg" => return Some(theme.chrome_bg),
        "$terminal_bg" => return Some(theme.terminal_bg),
        "$surface" => return Some(theme.tab_active_bg),
        "$accent" => return Some(theme.accent),
        "$accent_fg" => return Some(theme.accent_fg),
        "$text" => return Some(theme.text_primary),
        "$muted" => return Some(theme.text_muted),
        "$border" => return Some(theme.chrome_border),
        "transparent" => return Some(gpui::transparent_black()),
        _ => {}
    }
    let hex = trimmed.strip_prefix('#').unwrap_or(trimmed);
    if hex.len() == 6 {
        let rgb_val = u32::from_str_radix(hex, 16).ok()?;
        return Some(rgba((rgb_val << 8) | 0xff).into());
    }
    if hex.len() == 8 {
        let rgba_val = u32::from_str_radix(hex, 16).ok()?;
        return Some(rgba(rgba_val).into());
    }
    None
}

impl UiNode {
    /// Validate node depth, count, allowlisted actions, colors, and canvas op budgets.
    pub fn validate(&self, require_terminal_canvas: bool) -> Result<(), String> {
        let mut total_nodes = 0usize;
        let mut total_canvas_ops = 0usize;
        let mut has_terminal_canvas = false;
        self.validate_inner(
            0,
            &mut total_nodes,
            &mut total_canvas_ops,
            &mut has_terminal_canvas,
        )?;
        if require_terminal_canvas && !has_terminal_canvas {
            return Err(
                "Custom window layout must include a `{ \"type\": \"terminal_canvas\" }` node"
                    .to_string(),
            );
        }
        Ok(())
    }

    fn validate_inner(
        &self,
        depth: usize,
        total_nodes: &mut usize,
        total_canvas_ops: &mut usize,
        has_terminal_canvas: &mut bool,
    ) -> Result<(), String> {
        if depth > MAX_TREE_DEPTH {
            return Err(format!("UI tree exceeds maximum depth ({MAX_TREE_DEPTH})"));
        }
        *total_nodes += 1;
        if *total_nodes > MAX_TOTAL_NODES {
            return Err(format!(
                "UI tree exceeds maximum node count ({MAX_TOTAL_NODES})"
            ));
        }

        let validate_style = |s: &UiStyle| -> Result<(), String> {
            for (name, c) in [("bg", &s.bg), ("border_color", &s.border_color)] {
                if let Some(val) = c
                    && !is_valid_ui_color_spec(val)
                {
                    return Err(format!("Invalid `{name}` color `{val}`"));
                }
            }
            if let Some(op) = s.opacity
                && (!op.is_finite() || !(0.0..=1.0).contains(&op))
            {
                return Err("`opacity` must be between 0.0 and 1.0".to_string());
            }
            Ok(())
        };

        match self {
            UiNode::Row { style, children } | UiNode::Col { style, children } => {
                validate_style(style)?;
                for child in children {
                    child.validate_inner(
                        depth + 1,
                        total_nodes,
                        total_canvas_ops,
                        has_terminal_canvas,
                    )?;
                }
            }
            UiNode::Text {
                text, color, style, ..
            } => {
                if text.len() > 2048 {
                    return Err("Text node exceeds 2048 bytes".to_string());
                }
                if let Some(c) = color
                    && !is_valid_ui_color_spec(c)
                {
                    return Err(format!("Invalid text color `{c}`"));
                }
                validate_style(style)?;
            }
            UiNode::Badge {
                label, color, bg, ..
            } => {
                if label.len() > 128 {
                    return Err("Badge label exceeds 128 bytes".to_string());
                }
                if let Some(c) = color
                    && !is_valid_ui_color_spec(c)
                {
                    return Err(format!("Invalid badge color `{c}`"));
                }
                if let Some(b) = bg
                    && !is_valid_ui_color_spec(b)
                {
                    return Err(format!("Invalid badge bg `{b}`"));
                }
            }
            UiNode::Button {
                label,
                action,
                color,
                bg,
                style,
            } => {
                if label.is_empty() || label.len() > 128 {
                    return Err("Button label must be 1..=128 bytes".to_string());
                }
                if !is_allowed_ui_action(action) {
                    return Err(format!("Disallowed or unknown button action `{action}`"));
                }
                if let Some(c) = color
                    && !is_valid_ui_color_spec(c)
                {
                    return Err(format!("Invalid button color `{c}`"));
                }
                if let Some(b) = bg
                    && !is_valid_ui_color_spec(b)
                {
                    return Err(format!("Invalid button bg `{b}`"));
                }
                validate_style(style)?;
            }
            UiNode::Spacer => {}
            UiNode::Divider { color, .. } => {
                if let Some(c) = color
                    && !is_valid_ui_color_spec(c)
                {
                    return Err(format!("Invalid divider color `{c}`"));
                }
            }
            UiNode::TabStrip {
                orientation,
                tab_height,
                width,
                ..
            } => {
                if let Some(o) = orientation {
                    let norm = o.trim().to_ascii_lowercase();
                    if !matches!(norm.as_str(), "horizontal" | "vertical") {
                        return Err(
                            "`tab_strip.orientation` must be `horizontal` or `vertical`"
                                .to_string(),
                        );
                    }
                }
                if let Some(h) = tab_height
                    && (!h.is_finite() || !(22.0..=56.0).contains(h))
                {
                    return Err("`tab_strip.tab_height` must be between 22 and 56".to_string());
                }
                if let Some(w) = width
                    && (!w.is_finite() || !(140.0..=360.0).contains(w))
                {
                    return Err("`tab_strip.width` must be between 140 and 360".to_string());
                }
            }
            UiNode::TerminalCanvas => {
                *has_terminal_canvas = true;
            }
            UiNode::HostsSidebar => {}
            UiNode::ModSlot { mod_id } => {
                validate_mod_id(mod_id)?;
            }
            UiNode::Canvas { ops, .. } => {
                *total_canvas_ops += ops.len();
                if *total_canvas_ops > MAX_CANVAS_OPS {
                    return Err(format!(
                        "Canvas draw operations exceed limit ({MAX_CANVAS_OPS})"
                    ));
                }
                for op in ops {
                    match op {
                        CanvasOp::Rect { color, .. } => {
                            if !is_valid_ui_color_spec(color) {
                                return Err(format!("Invalid canvas rect color `{color}`"));
                            }
                        }
                        CanvasOp::Circle { color, r, .. } => {
                            if !r.is_finite() || *r < 0.0 {
                                return Err("Canvas circle radius must be non-negative".to_string());
                            }
                            if !is_valid_ui_color_spec(color) {
                                return Err(format!("Invalid canvas circle color `{color}`"));
                            }
                        }
                        CanvasOp::Line { color, width, .. } => {
                            if !width.is_finite() || *width <= 0.0 {
                                return Err("Canvas line width must be positive".to_string());
                            }
                            if !is_valid_ui_color_spec(color) {
                                return Err(format!("Invalid canvas line color `{color}`"));
                            }
                        }
                        CanvasOp::Text { text, color, .. } => {
                            if text.len() > 256 {
                                return Err("Canvas text op exceeds 256 bytes".to_string());
                            }
                            if !is_valid_ui_color_spec(color) {
                                return Err(format!("Invalid canvas text color `{color}`"));
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

/// Build a strictly sandboxed Rhai engine for Fjord UI/canvas mods.
pub fn build_sandboxed_engine() -> Engine {
    let mut engine = Engine::new();
    // Never allow dynamic `eval` inside mods.
    engine.disable_symbol("eval");
    // Enforce strict CPU & memory bounds so a buggy script can never stall the 120 Hz UI thread.
    // Note: Rhai counts nested map entries recursively toward `max_map_size`, so 8_192 aligns
    // cleanly with `MAX_CANVAS_OPS = 1_024` (~6 fields per draw op).
    engine.set_max_operations(MAX_SCRIPT_OPS);
    engine.set_max_expr_depths(32, 32);
    engine.set_max_call_levels(16);
    engine.set_max_string_size(32_768);
    engine.set_max_array_size(4_096);
    engine.set_max_map_size(8_192);

    // Pure math & deterministic PRNG helpers for smooth procedural visuals (e.g. animated canvases).
    engine.register_fn("sin", |x: f64| x.sin());
    engine.register_fn("cos", |x: f64| x.cos());
    engine.register_fn("floor", |x: f64| x.floor());
    engine.register_fn("abs_f", |x: f64| x.abs());
    engine.register_fn("min_f", |a: f64, b: f64| a.min(b));
    engine.register_fn("max_f", |a: f64, b: f64| a.max(b));
    engine.register_fn("hash_u32", |seed: i64| -> i64 {
        let mut x = (seed as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        ((x ^ (x >> 31)) & 0x7FFF_FFFF) as i64
    });
    engine.register_fn("rgba_hex", |r: i64, g: i64, b: i64, a: i64| -> String {
        format!(
            "#{:02x}{:02x}{:02x}{:02x}",
            r.clamp(0, 255) as u8,
            g.clamp(0, 255) as u8,
            b.clamp(0, 255) as u8,
            a.clamp(0, 255) as u8,
        )
    });
    engine.register_fn("format_uptime", |secs: i64| -> String {
        format_elapsed_secs(secs.max(0) as u64)
    });
    engine
}

/// Compile a `.rhai` mod script and dry-run `render(sample_ctx)` to verify it produces a valid `UiNode`.
pub fn compile_and_dry_run_mod(script: &str) -> Result<(AST, UiNode), String> {
    if script.len() as u64 > MAX_MOD_SCRIPT_BYTES {
        return Err(format!(
            "Mod script exceeds {MAX_MOD_SCRIPT_BYTES} byte limit"
        ));
    }
    let engine = build_sandboxed_engine();
    let ast = engine
        .compile(script)
        .map_err(|e| format!("Mod compile error: {e}"))?;
    let sample = ModRenderContext::sample();
    let node = eval_compiled_mod(&engine, &ast, &sample)?;
    Ok((ast, node))
}

fn eval_compiled_mod(engine: &Engine, ast: &AST, ctx: &ModRenderContext) -> Result<UiNode, String> {
    let ctx_dyn = rhai::serde::to_dynamic(ctx)
        .map_err(|e| format!("Failed to pass render context to mod: {e}"))?;
    let mut scope = Scope::new();
    let result: Dynamic = engine
        .call_fn(&mut scope, ast, "render", (ctx_dyn,))
        .map_err(|e| format!("Mod runtime error in render(ctx): {e}"))?;
    let node: UiNode = rhai::serde::from_dynamic(&result)
        .map_err(|e| format!("Mod `render(ctx)` returned invalid UiNode: {e}"))?;
    node.validate(false)?;
    Ok(node)
}

/// Per-mod cached evaluation result & circuit-breaker state so `0 FPS`/`1 FPS` mods do not
/// re-execute 20x/sec alongside animated backgrounds, and repeatedly failing mods auto-pause.
#[derive(Default)]
struct ModRuntimeState {
    last_eval_at: Option<Instant>,
    last_state_hash: u64,
    cached_node: Option<UiNode>,
    consecutive_failures: u32,
    circuit_open: bool,
    runtime_error: Option<String>,
}

/// A compiled live script mod ready for low-latency evaluation on the GPUI render thread.
pub struct LoadedMod {
    pub manifest: ModManifest,
    pub ast: Option<AST>,
    pub last_error: Option<String>,
    runtime: RefCell<ModRuntimeState>,
}

impl LoadedMod {
    /// Returns the compile error or latest runtime/circuit-breaker error, if any.
    pub fn effective_error(&self) -> Option<String> {
        self.last_error
            .clone()
            .or_else(|| self.runtime.borrow().runtime_error.clone())
    }

    /// True if this mod auto-paused after repeated consecutive runtime errors.
    pub fn is_circuit_open(&self) -> bool {
        self.runtime.borrow().circuit_open
    }

    fn eval_cached(&self, engine: &Engine, ctx: &ModRenderContext, state_hash: u64) -> Option<UiNode> {
        let ast = self.ast.as_ref()?;
        let mut rt = self.runtime.borrow_mut();
        if rt.circuit_open {
            return None;
        }
        let fps = self.manifest.fps.min(30);
        if let Some(ref cached) = rt.cached_node
            && rt.last_state_hash == state_hash
        {
            if fps == 0 {
                return Some(cached.clone());
            }
            if let Some(last) = rt.last_eval_at {
                let min_interval = Duration::from_millis((1000 / u64::from(fps)).max(16));
                if last.elapsed() < min_interval {
                    return Some(cached.clone());
                }
            }
        }

        match eval_compiled_mod(engine, ast, ctx) {
            Ok(node) => {
                rt.last_eval_at = Some(Instant::now());
                rt.last_state_hash = state_hash;
                rt.cached_node = Some(node.clone());
                rt.consecutive_failures = 0;
                rt.runtime_error = None;
                Some(node)
            }
            Err(err) => {
                rt.consecutive_failures = rt.consecutive_failures.saturating_add(1);
                rt.runtime_error = Some(err.clone());
                if rt.consecutive_failures >= MOD_CIRCUIT_BREAKER_THRESHOLD {
                    rt.circuit_open = true;
                    tracing::warn!(
                        mod_id = %self.manifest.id,
                        failures = rt.consecutive_failures,
                        "mod circuit breaker tripped after repeated runtime errors: {err}"
                    );
                }
                None
            }
        }
    }
}

/// In-memory registry of loaded custom layout & compiled live script mods.
pub struct ModRegistry {
    engine: Arc<Engine>,
    pub custom_layout: Option<CustomLayoutFile>,
    pub mods: Vec<LoadedMod>,
}

impl Default for ModRegistry {
    fn default() -> Self {
        Self {
            engine: Arc::new(build_sandboxed_engine()),
            custom_layout: None,
            mods: Vec::new(),
        }
    }
}

impl ModRegistry {
    /// Load `<vault_dir>/layout.json` and all compiled mods from `<vault_dir>/mods/` for an explicit vault directory.
    pub fn load_for_vault(vault_dir: &Path) -> Self {
        Self::load_from_paths(
            &fjord_vault::custom_layout_file_path_for(vault_dir),
            &fjord_vault::custom_mods_dir_for(vault_dir),
        )
    }

    pub fn load_from_paths(layout_path: &Path, mods_dir: &Path) -> Self {
        let engine = Arc::new(build_sandboxed_engine());
        let custom_layout = load_custom_layout_from_path(layout_path).ok().flatten();
        let mut mods = Vec::new();

        if let Ok(meta) = fs::symlink_metadata(mods_dir)
            && !meta.file_type().is_symlink()
            && meta.file_type().is_dir()
            && let Ok(entries) = fs::read_dir(mods_dir)
        {
            let mut manifests: Vec<(PathBuf, ModManifest)> = Vec::new();
            for entry in entries.flatten() {
                if manifests.len() >= MAX_MODS_LOADED {
                    break;
                }
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                if let Ok(bytes) = read_bounded_regular_file(&path, MAX_MOD_MANIFEST_BYTES)
                    && let Ok(mut manifest) = serde_json::from_slice::<ModManifest>(&bytes)
                    && validate_mod_id(&manifest.id).is_ok()
                {
                    manifest.fps = manifest.fps.min(30);
                    manifests.push((path, manifest));
                }
            }
            manifests.sort_by(|a, b| a.1.id.cmp(&b.1.id));

            for (_json_path, manifest) in manifests {
                let script_path = mods_dir.join(format!("{}.rhai", manifest.id));
                match read_bounded_regular_file(&script_path, MAX_MOD_SCRIPT_BYTES) {
                    Ok(bytes) => {
                        let source = String::from_utf8_lossy(&bytes);
                        match engine.compile(source.as_ref()) {
                            Ok(ast) => mods.push(LoadedMod {
                                manifest,
                                ast: Some(ast),
                                last_error: None,
                                runtime: RefCell::new(ModRuntimeState::default()),
                            }),
                            Err(err) => mods.push(LoadedMod {
                                manifest,
                                ast: None,
                                last_error: Some(format!("Compile error: {err}")),
                                runtime: RefCell::new(ModRuntimeState::default()),
                            }),
                        }
                    }
                    Err(err) => mods.push(LoadedMod {
                        manifest,
                        ast: None,
                        last_error: Some(format!("Read error: {err}")),
                        runtime: RefCell::new(ModRuntimeState::default()),
                    }),
                }
            }
        }

        Self {
            engine,
            custom_layout,
            mods,
        }
    }

    /// Maximum requested animation FPS across all currently enabled compiled mods (`0..=30`).
    pub fn max_active_fps(&self) -> u8 {
        self.mods
            .iter()
            .filter(|m| m.manifest.enabled && m.ast.is_some() && !m.is_circuit_open())
            .map(|m| m.manifest.fps.min(30))
            .max()
            .unwrap_or(0)
    }

    /// True if at least one enabled, compiled, non-tripped mod is mounted on `mount`.
    pub fn has_active_mount(&self, mount: ModMount) -> bool {
        self.mods.iter().any(|m| {
            m.manifest.enabled
                && m.manifest.mount == mount
                && m.ast.is_some()
                && !m.is_circuit_open()
        })
    }

    /// Evaluate all enabled mods registered for `mount` (honoring per-mod cadence cache & circuit breaker).
    pub fn eval_mount(&self, mount: ModMount, ctx: &ModRenderContext) -> Vec<(String, UiNode)> {
        let state_hash = ctx.state_fingerprint();
        let mut out = Vec::new();
        for m in &self.mods {
            if !m.manifest.enabled || m.manifest.mount != mount {
                continue;
            }
            if let Some(node) = m.eval_cached(&self.engine, ctx, state_hash) {
                out.push((m.manifest.id.clone(), node));
            }
        }
        out
    }

    /// Evaluate a single enabled mod by `mod_id` (used by `UiNode::ModSlot`).
    pub fn eval_by_id(&self, mod_id: &str, ctx: &ModRenderContext) -> Option<UiNode> {
        let m = self
            .mods
            .iter()
            .find(|m| m.manifest.enabled && m.manifest.id == mod_id)?;
        m.eval_cached(&self.engine, ctx, ctx.state_fingerprint())
    }
}

pub fn load_custom_layout_from_path(path: &Path) -> Result<Option<CustomLayoutFile>, String> {
    match read_bounded_regular_file(path, MAX_LAYOUT_FILE_BYTES) {
        Ok(bytes) => {
            let layout: CustomLayoutFile = serde_json::from_slice(&bytes)
                .map_err(|e| format!("Invalid layout.json: {e}"))?;
            layout.root.validate(true)?;
            Ok(Some(layout))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("Could not read layout.json: {err}")),
    }
}

pub fn save_custom_layout_to_path(path: &Path, layout: &CustomLayoutFile) -> Result<(), String> {
    layout.root.validate(true)?;
    let bytes = serde_json::to_vec_pretty(layout)
        .map_err(|e| format!("Failed to serialize layout.json: {e}"))?;
    write_private_file_atomic(path, &bytes)
        .map_err(|e| format!("Failed to save layout.json: {e}"))
}

pub fn delete_custom_layout_at_path(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => {
            fs::remove_file(path).map_err(|e| format!("Failed to remove layout.json: {e}"))?;
            Ok(true)
        }
        Ok(_) => Err("Refusing to remove symlinked or non-regular layout path".to_string()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!("Failed to inspect layout.json: {err}")),
    }
}

pub fn ensure_private_mods_dir(dir: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err("Refusing symlinked or non-directory mods path".to_string());
    }
    fs::create_dir_all(dir).map_err(|e| format!("Could not create mods directory: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

pub fn save_mod_files(
    mods_dir: &Path,
    manifest: &ModManifest,
    script: &str,
) -> Result<(), String> {
    validate_mod_id(&manifest.id)?;
    ensure_private_mods_dir(mods_dir)?;
    let json_path = mods_dir.join(format!("{}.json", manifest.id));
    let script_path = mods_dir.join(format!("{}.rhai", manifest.id));
    let json_bytes = serde_json::to_vec_pretty(manifest)
        .map_err(|e| format!("Failed to serialize mod manifest: {e}"))?;
    write_private_file_atomic(&script_path, script.as_bytes())
        .map_err(|e| format!("Failed to write mod script: {e}"))?;
    write_private_file_atomic(&json_path, &json_bytes)
        .map_err(|e| format!("Failed to write mod manifest: {e}"))?;
    Ok(())
}

pub fn read_mod_from_dir(mods_dir: &Path, mod_id: &str) -> Result<(ModManifest, String), String> {
    let id = validate_mod_id(mod_id)?;
    let json_path = mods_dir.join(format!("{id}.json"));
    let script_path = mods_dir.join(format!("{id}.rhai"));
    let json_bytes = read_bounded_regular_file(&json_path, MAX_MOD_MANIFEST_BYTES)
        .map_err(|e| format!("Mod `{id}` manifest not found or unreadable: {e}"))?;
    let mut manifest: ModManifest = serde_json::from_slice(&json_bytes)
        .map_err(|e| format!("Invalid manifest for mod `{id}`: {e}"))?;
    manifest.fps = manifest.fps.min(30);
    let script_bytes = read_bounded_regular_file(&script_path, MAX_MOD_SCRIPT_BYTES)
        .map_err(|e| format!("Mod `{id}` script not found or unreadable: {e}"))?;
    let script = String::from_utf8(script_bytes)
        .map_err(|e| format!("Mod `{id}` script is not valid UTF-8: {e}"))?;
    Ok((manifest, script))
}

pub fn set_mod_enabled_in_dir(
    mods_dir: &Path,
    mod_id: &str,
    enabled: bool,
) -> Result<ModManifest, String> {
    let (mut manifest, _script) = read_mod_from_dir(mods_dir, mod_id)?;
    manifest.enabled = enabled;
    let json_path = mods_dir.join(format!("{}.json", manifest.id));
    let json_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| format!("Failed to serialize mod manifest: {e}"))?;
    write_private_file_atomic(&json_path, &json_bytes)
        .map_err(|e| format!("Failed to write mod manifest: {e}"))?;
    Ok(manifest)
}

pub fn delete_mod_files(mods_dir: &Path, mod_id: &str) -> Result<bool, String> {
    let id = validate_mod_id(mod_id)?;
    let mut removed_any = false;
    for ext in ["json", "rhai"] {
        let p = mods_dir.join(format!("{id}.{ext}"));
        if let Ok(meta) = fs::symlink_metadata(&p)
            && meta.file_type().is_file()
            && fs::remove_file(&p).is_ok()
        {
            removed_any = true;
        }
    }
    Ok(removed_any)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_declarative_layout_and_enforces_terminal_canvas_and_action_allowlist() {
        let valid: UiNode = serde_json::from_str(
            r##"{
                "type": "row",
                "style": { "flex_1": true },
                "children": [
                    { "type": "tab_strip", "orientation": "vertical", "tab_height": 42, "width": 230 },
                    { "type": "terminal_canvas" }
                ]
            }"##,
        )
        .unwrap();
        assert!(valid.validate(true).is_ok());

        let missing_canvas: UiNode = serde_json::from_str(
            r#"{"type":"row","children":[{"type":"text","text":"hello"}]}"#,
        )
        .unwrap();
        assert!(missing_canvas.validate(true).is_err());

        let bad_action: UiNode = serde_json::from_str(
            r#"{"type":"button","label":"Run","action":"exec_shell:rm -rf /"}"#,
        )
        .unwrap();
        assert!(bad_action.validate(false).is_err());
    }

    #[test]
    fn sandboxed_rhai_mod_renders_animated_canvas_and_blocks_infinite_loops_and_eval() {
        let matrix_script = r##"
            fn render(ctx) {
                let ops = [];
                let cols = 12;
                let step = ctx.width / cols;
                for c in 0..cols {
                    let seed = hash_u32(c * 97 + 13);
                    let y = ((ctx.time_s * 120.0 + (seed % 400)) % ctx.height);
                    ops.push(#{
                        op: "text",
                        x: c * step,
                        y: y,
                        text: "0",
                        color: "#00ff41",
                        size: 14.0
                    });
                }
                #{ type: "canvas", ops: ops }
            }
        "##;
        let (_ast, node) = compile_and_dry_run_mod(matrix_script).unwrap();
        match node {
            UiNode::Canvas { ops, .. } => assert_eq!(ops.len(), 12),
            other => panic!("expected Canvas node, got {other:?}"),
        }

        // Infinite loop must trip max_operations without hanging.
        let runaway = r#"
            fn render(ctx) {
                loop {}
            }
        "#;
        assert!(compile_and_dry_run_mod(runaway).is_err());

        // Dynamic eval must be disabled in the sandbox.
        let eval_attempt = r#"
            fn render(ctx) {
                eval("1 + 1");
                #{ type: "spacer" }
            }
        "#;
        assert!(compile_and_dry_run_mod(eval_attempt).is_err());
    }

    #[test]
    fn canvas_supports_dense_draw_lists_lines_circles_and_circuit_breaker() {
        // 300 draw ops (rect + lines + circles + text) must fit comfortably inside sandbox limits.
        let dense = r##"
            fn render(ctx) {
                let ops = [
                    #{ op: "rect", x: 0.0, y: 0.0, w: ctx.width, h: ctx.height, color: ctx.theme.terminal_bg },
                    #{ op: "line", x1: 0.0, y1: 10.0, x2: ctx.width, y2: 10.0, color: ctx.theme.accent, width: 1.5 },
                    #{ op: "circle", cx: 40.0, cy: 40.0, r: 12.0, color: "#00ff41aa" }
                ];
                let i = 0;
                while i < 300 {
                    ops.push(#{ op: "text", x: (i % 30).to_float() * 24.0, y: (i / 30).to_float() * 18.0, text: "0", color: "#00ff41" });
                    i += 1;
                }
                #{ type: "canvas", ops: ops }
            }
        "##;
        let (_ast, node) = compile_and_dry_run_mod(dense).unwrap();
        match node {
            UiNode::Canvas { ops, .. } => assert_eq!(ops.len(), 303),
            other => panic!("expected Canvas node, got {other:?}"),
        }

        // Circuit breaker trips after 3 consecutive runtime failures.
        let engine = Arc::new(build_sandboxed_engine());
        let bad_ast = engine
            .compile(r#"fn render(ctx) { let x = 1 / 0; #{ type: "spacer" } }"#)
            .unwrap();
        let reg = ModRegistry {
            engine,
            custom_layout: None,
            mods: vec![LoadedMod {
                manifest: ModManifest {
                    id: "bad-mod".to_string(),
                    name: "Bad".to_string(),
                    enabled: true,
                    mount: ModMount::BottomBar,
                    fps: 10,
                },
                ast: Some(bad_ast),
                last_error: None,
                runtime: RefCell::new(ModRuntimeState::default()),
            }],
        };
        let ctx = ModRenderContext::sample();
        assert!(reg.eval_mount(ModMount::BottomBar, &ctx).is_empty());
        assert!(!reg.mods[0].is_circuit_open());
        assert!(reg.eval_mount(ModMount::BottomBar, &ctx).is_empty());
        assert!(!reg.mods[0].is_circuit_open());
        assert!(reg.eval_mount(ModMount::BottomBar, &ctx).is_empty());
        assert!(reg.mods[0].is_circuit_open());
        assert!(reg.mods[0].effective_error().is_some());
        assert_eq!(reg.max_active_fps(), 0);
    }
}
