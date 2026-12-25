//! Native local stdio Model Context Protocol (MCP) server (`fjord mcp`) for live,
//! schema-validated customization of Fjord's appearance, themes, declarative UI layout,
//! keybindings, and output triggers.
//!
//! Security boundary:
//! - Strictly isolated from Fjord's encrypted vault, OS keychain, SSH credentials, agent keys,
//!   host profiles, and live terminal PTY/SSH I/O.
//! - Never modifies security-policy settings (`host_key_policy`, `require_biometric_unlock`,
//!   `vault_auto_lock_mins`, `secure_keyboard_entry`, `confirm_multiline_paste`, `update_channel`,
//!   `default_shell`, `startup_directory`).
//! - Validates all schemas, bounds, regexes, keystroke modifiers, color hex codes, and widget
//!   allowlists before persisting and signaling running Fjord windows via authenticated local IPC.

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use fjord_vault::{
    LocalAppConfig, OutputTriggerConfig, PaneHeaderWidget, SyncedGlobalSettings, SyncedOsSettings,
    UiLayoutConfig, migrate_local_customization_to_vault, read_bounded_regular_file,
    write_private_file_atomic,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::actions::KEYBINDING_SPECS;
use crate::ipc::{DispatchedCommand, IpcCommand, send_ipc_command};
use crate::theme::{UI_THEMES, load_all_color_schemes_for};
use crate::ui_mods::{
    CustomLayoutFile, ModManifest, ModMount, ModRegistry, UiNode, compile_and_dry_run_mod,
    delete_custom_layout_at_path, delete_mod_files, load_custom_layout_from_path,
    read_mod_from_dir, save_custom_layout_to_path, save_mod_files, set_mod_enabled_in_dir,
    validate_mod_id,
};

const SUPPORTED_MCP_PROTOCOL_VERSIONS: &[&str] = &["2025-03-26", "2024-11-05"];
const DEFAULT_MCP_PROTOCOL_VERSION: &str = "2024-11-05";
const MAX_JSONRPC_LINE_BYTES: usize = 1024 * 1024;
const SCHEMA_RESOURCE_URI: &str = "fjord://schema/customization";
const MAX_CUSTOMIZATION_SNAPSHOTS: usize = 12;
const MAX_SNAPSHOT_BYTES: u64 = 512 * 1024;
static SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotModEntry {
    manifest: ModManifest,
    script: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CustomizationSnapshot {
    id: String,
    created_at_ms: u64,
    reason: String,
    global_settings: SyncedGlobalSettings,
    os_settings: SyncedOsSettings,
    layout: Option<CustomLayoutFile>,
    mods: Vec<SnapshotModEntry>,
}

struct McpContext {
    config_path: PathBuf,
    reload_live: Box<dyn Fn() -> Result<bool, String>>,
}

impl McpContext {
    fn production() -> Self {
        let cfg_path = fjord_vault::config::config_file_path();
        let cfg = LocalAppConfig::load_from_path_with_report(&cfg_path).config;
        migrate_local_customization_to_vault(&cfg.vault_dir);
        Self {
            config_path: cfg_path,
            reload_live: Box::new(|| {
                send_ipc_command(&DispatchedCommand::from_cli(IpcCommand::ReloadConfig))
            }),
        }
    }

    fn load_config(&self) -> LocalAppConfig {
        LocalAppConfig::load_from_path_with_report(&self.config_path).config
    }

    fn themes_dir(&self) -> PathBuf {
        self.load_config().themes_dir()
    }

    fn layout_path(&self) -> PathBuf {
        self.load_config().layout_file_path()
    }

    fn mods_dir(&self) -> PathBuf {
        self.load_config().mods_dir()
    }

    fn snapshots_dir(&self) -> PathBuf {
        self.load_config()
            .vault_dir
            .join(".customization-history")
    }

    /// Capture an automatic pre-mutation snapshot so the user or MCP client can undo cleanly.
    fn capture_snapshot(&self, reason: &str) {
        let cfg = self.load_config();
        let layout = load_custom_layout_from_path(&cfg.layout_file_path())
            .ok()
            .flatten();
        let mods_dir = cfg.mods_dir();
        let reg = ModRegistry::load_from_paths(&cfg.layout_file_path(), &mods_dir);
        let mut mods = Vec::new();
        for m in &reg.mods {
            if let Ok((manifest, script)) = read_mod_from_dir(&mods_dir, &m.manifest.id) {
                mods.push(SnapshotModEntry { manifest, script });
            }
        }
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let seq = SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
        let id = format!("snap-{now_ms:013}-{seq:04}");
        let snap = CustomizationSnapshot {
            id: id.clone(),
            created_at_ms: now_ms,
            reason: reason.to_string(),
            global_settings: cfg.to_global_settings(),
            os_settings: cfg.to_os_settings(),
            layout,
            mods,
        };
        let dir = self.snapshots_dir();
        if let Ok(meta) = fs::symlink_metadata(&dir)
            && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
        {
            return;
        }
        if let Ok(bytes) = serde_json::to_vec_pretty(&snap) {
            let dest = dir.join(format!("{id}.json"));
            let _ = write_private_file_atomic(&dest, &bytes);
            prune_old_snapshots(&dir);
        }
    }

    fn load_snapshots(&self) -> Vec<CustomizationSnapshot> {
        let dir = self.snapshots_dir();
        let Ok(meta) = fs::symlink_metadata(&dir) else {
            return Vec::new();
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Vec::new();
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            return Vec::new();
        };
        let mut snaps = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Ok(bytes) = read_bounded_regular_file(&path, MAX_SNAPSHOT_BYTES)
                && let Ok(snap) = serde_json::from_slice::<CustomizationSnapshot>(&bytes)
            {
                snaps.push(snap);
            }
        }
        // Most recent first.
        snaps.sort_by(|a, b| b.id.cmp(&a.id));
        snaps
    }

    fn save_and_reload(&self, config: &mut LocalAppConfig) -> Result<bool, String> {
        config.sanitize();
        config
            .save_local_to_path(&self.config_path)
            .map_err(|e| format!("Failed to save local config: {e}"))?;
        let _ = config.save_global_settings();
        let _ = config.save_os_settings();
        (self.reload_live)()
    }
}

fn prune_old_snapshots(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
        .collect();
    files.sort();
    if files.len() > MAX_CUSTOMIZATION_SNAPSHOTS {
        let excess = files.len() - MAX_CUSTOMIZATION_SNAPSHOTS;
        for old in files.into_iter().take(excess) {
            let _ = fs::remove_file(old);
        }
    }
}

/// Run Fjord's stdio JSON-RPC 2.0 MCP server until stdin closes.
pub fn run_stdio_server() -> Result<(), String> {
    let ctx = McpContext::production();
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    serve_stream(&ctx, &mut reader, &mut writer)
}

fn serve_stream<R: BufRead, W: Write>(
    ctx: &McpContext,
    reader: &mut R,
    writer: &mut W,
) -> Result<(), String> {
    let mut buf = Vec::with_capacity(4096);
    loop {
        buf.clear();
        let bytes_read = {
            let mut limited = reader.by_ref().take((MAX_JSONRPC_LINE_BYTES + 1) as u64);
            limited
                .read_until(b'\n', &mut buf)
                .map_err(|e| format!("stdin read error: {e}"))?
        };
        if bytes_read == 0 {
            break;
        }
        if buf.len() > MAX_JSONRPC_LINE_BYTES {
            let err = jsonrpc_error(
                Value::Null,
                -32600,
                "JSON-RPC message exceeds 1 MiB safety limit",
            );
            write_json_line(writer, &err)?;
            // Drain remainder of oversized line so framing stays aligned.
            if !buf.ends_with(b"\n") {
                let mut discard = Vec::new();
                let _ = reader.read_until(b'\n', &mut discard);
            }
            continue;
        }
        let line = String::from_utf8_lossy(&buf);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(reply) = handle_jsonrpc_message(ctx, trimmed) {
            write_json_line(writer, &reply)?;
        }
    }
    Ok(())
}

fn write_json_line<W: Write>(writer: &mut W, value: &Value) -> Result<(), String> {
    let serialized =
        serde_json::to_string(value).map_err(|e| format!("JSON serialization error: {e}"))?;
    writer
        .write_all(serialized.as_bytes())
        .and_then(|()| writer.write_all(b"\n"))
        .and_then(|()| writer.flush())
        .map_err(|e| format!("stdout write error: {e}"))
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        }
    })
}

fn tool_text_result(payload: Value, is_error: bool) -> Value {
    let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": is_error,
    })
}

fn handle_jsonrpc_message(ctx: &McpContext, raw: &str) -> Option<Value> {
    let msg: Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(err) => {
            return Some(jsonrpc_error(
                Value::Null,
                -32700,
                format!("Parse error: {err}"),
            ));
        }
    };
    let id = msg.get("id").cloned();
    let Some(method) = msg.get("method").and_then(Value::as_str) else {
        return id.map(|id| jsonrpc_error(id, -32600, "Missing JSON-RPC `method`"));
    };
    let params = msg.get("params").cloned().unwrap_or(Value::Null);

    // Notifications (no `id`) must never receive a response.
    let id = id?;

    let response = match method {
        "initialize" => {
            let requested = params.get("protocolVersion").and_then(Value::as_str);
            let negotiated = requested
                .filter(|v| SUPPORTED_MCP_PROTOCOL_VERSIONS.contains(v))
                .unwrap_or(DEFAULT_MCP_PROTOCOL_VERSION);
            jsonrpc_ok(
                id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": { "listChanged": false },
                        "resources": { "subscribe": false, "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "fjord",
                        "version": env!("CARGO_PKG_VERSION"),
                    },
                    "instructions": "Use these tools to safely customize Fjord's visual appearance, themes, declarative GPUI layout trees, sandboxed Rhai UI/canvas mods, keybindings, and output triggers with instant live reload and automatic undo snapshots. Read `fjord://schema/customization` for the complete schema. Vault secrets, SSH credentials, and terminal I/O are strictly isolated and unavailable."
                }),
            )
        }
        "ping" => jsonrpc_ok(id, json!({})),
        "tools/list" => jsonrpc_ok(id, json!({ "tools": tool_definitions() })),
        "tools/call" => {
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return Some(jsonrpc_error(id, -32602, "Missing tool `name`"));
            };
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match dispatch_tool(ctx, name, &args) {
                Ok(result) => jsonrpc_ok(id, tool_text_result(result, false)),
                Err(err) => jsonrpc_ok(id, tool_text_result(json!({ "error": err }), true)),
            }
        }
        "resources/list" => jsonrpc_ok(
            id,
            json!({
                "resources": [{
                    "uri": SCHEMA_RESOURCE_URI,
                    "name": "Fjord Customization Schema & Reference",
                    "description": "Complete reference for Fjord's UI themes, custom color schemes, declarative pane-header layout widgets, keybinding action IDs, and output triggers.",
                    "mimeType": "text/markdown",
                }]
            }),
        ),
        "resources/read" => {
            let uri = params.get("uri").and_then(Value::as_str).unwrap_or("");
            if uri == SCHEMA_RESOURCE_URI {
                jsonrpc_ok(
                    id,
                    json!({
                        "contents": [{
                            "uri": SCHEMA_RESOURCE_URI,
                            "mimeType": "text/markdown",
                            "text": customization_reference_markdown(),
                        }]
                    }),
                )
            } else {
                jsonrpc_error(id, -32602, format!("Unknown resource URI: {uri}"))
            }
        }
        other => jsonrpc_error(id, -32601, format!("Method not found: {other}")),
    };
    Some(response)
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "get_customization",
            "description": "Read Fjord's current non-sensitive customization state: appearance, typography, declarative UI layout, keybinding overrides, output triggers, and available themes/widgets.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "update_appearance",
            "description": "Update Fjord's appearance and typography settings (themes, color scheme, font, cursor, contrast) and hot-reload all open windows live.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ui_theme": { "type": "string", "description": "Built-in chrome theme ID (e.g. slate, minimal, obsidian, standard, compact, daylight, paper, relaxed, noctis)." },
                    "color_scheme": { "type": "string", "description": "Terminal color scheme ID or name (built-in or custom)." },
                    "settings_theme": { "type": ["string", "null"], "description": "Optional UI theme override for Settings/Connection Manager (null = follow ui_theme)." },
                    "sftp_theme": { "type": ["string", "null"], "description": "Optional UI theme override for SFTP browser (null = follow ui_theme)." },
                    "font_family": { "type": ["string", "null"], "description": "Monospace font family name (null = system default)." },
                    "font_size": { "type": "number", "minimum": 8.0, "maximum": 32.0 },
                    "line_height": { "type": "number", "minimum": 1.0, "maximum": 1.8 },
                    "font_weight": { "type": "string", "enum": ["thin", "light", "normal", "medium", "semibold", "bold"] },
                    "font_ligatures": { "type": "boolean" },
                    "macos_thin_strokes": { "type": "boolean" },
                    "cursor_style": { "type": "string", "enum": ["block", "beam", "underline"] },
                    "cursor_blink": { "type": "boolean" },
                    "minimum_contrast": { "type": "number", "minimum": 1.0, "maximum": 21.0 },
                    "dim_inactive_panes": { "type": "boolean" },
                    "highlight_colored_ssh_panes": { "type": "boolean" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "update_ui_layout",
            "description": "Customize Fjord's declarative native GPUI chrome and pane-header layout (tab bar placement, pane header visibility/height, left/right header widget slots, padding, corner radius, compact mode) and hot-reload live.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tab_bar_position": { "type": "string", "enum": ["top", "bottom", "left", "right"] },
                    "pane_header_mode": { "type": "string", "enum": ["always", "splits_only", "never"] },
                    "pane_header_left": {
                        "type": "array",
                        "items": { "type": "string", "enum": PaneHeaderWidget::ALL },
                        "maxItems": 8,
                        "description": "Ordered widgets rendered on the left side of each pane header."
                    },
                    "pane_header_right": {
                        "type": "array",
                        "items": { "type": "string", "enum": PaneHeaderWidget::ALL },
                        "maxItems": 8,
                        "description": "Ordered widgets rendered on the right side of each pane header."
                    },
                    "pane_padding_px": { "type": "number", "minimum": 0.0, "maximum": 24.0 },
                    "pane_corner_radius_px": { "type": "number", "minimum": 0.0, "maximum": 20.0 },
                    "pane_header_height_px": { "type": "number", "minimum": 24.0, "maximum": 48.0 },
                    "tab_height_px": { "type": "number", "minimum": 22.0, "maximum": 56.0, "description": "Height of each tab item in pixels (vertical or horizontal)." },
                    "tab_rail_width_px": { "type": "number", "minimum": 140.0, "maximum": 360.0, "description": "Width of left/right vertical tab rail in pixels." },
                    "terminal_bg_opacity": { "type": "number", "minimum": 0.25, "maximum": 1.0, "description": "Terminal pane background opacity (lower below 1.0 to reveal animated background mods)." },
                    "show_sidebar_button": { "type": "boolean" },
                    "compact_mode": { "type": "boolean" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "reset_ui_layout",
            "description": "Reset Fjord's declarative UI layout back to factory defaults and hot-reload live.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "list_themes",
            "description": "List all available built-in UI chrome themes and all built-in + custom terminal color schemes.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "create_custom_theme",
            "description": "Create or update a custom JSON terminal color scheme in Fjord's themes directory and optionally activate it immediately with live reload.",
            "inputSchema": {
                "type": "object",
                "required": ["slug", "name", "background", "foreground", "colors"],
                "properties": {
                    "slug": { "type": "string", "description": "Filename slug ([a-z0-9_-], 1..48 chars), e.g. 'nordic-amber'." },
                    "name": { "type": "string", "description": "Human-readable display name (1..48 chars)." },
                    "background": { "type": "string", "description": "#RRGGBB hex color." },
                    "foreground": { "type": "string", "description": "#RRGGBB hex color." },
                    "cursor": { "type": "string", "description": "Optional #RRGGBB cursor color." },
                    "selection": { "type": "string", "description": "Optional #RRGGBB selection background color." },
                    "colors": {
                        "type": "array",
                        "minItems": 16,
                        "maxItems": 16,
                        "items": { "type": "string" },
                        "description": "Exactly 16 ANSI palette #RRGGBB hex colors (0..7 normal, 8..15 bright)."
                    },
                    "activate": { "type": "boolean", "description": "If true, immediately switch Fjord's active color_scheme to this theme." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "set_keybinding",
            "description": "Set or clear a keyboard shortcut override for an allowlisted Fjord action and hot-reload live. Keystrokes must include a primary modifier (cmd-, ctrl-, or alt-).",
            "inputSchema": {
                "type": "object",
                "required": ["action_id"],
                "properties": {
                    "action_id": { "type": "string", "description": "Valid Fjord action ID from get_customization." },
                    "keystroke": { "type": ["string", "null"], "description": "Modifier-qualified keystroke (e.g. 'cmd-shift-e') or null/empty to restore default." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "manage_output_triggers",
            "description": "List, add, or remove terminal regex output triggers (highlight, bell, or notify) and hot-reload live.",
            "inputSchema": {
                "type": "object",
                "required": ["op"],
                "properties": {
                    "op": { "type": "string", "enum": ["list", "add", "remove"] },
                    "name": { "type": "string", "description": "Trigger label (required for add/remove)." },
                    "pattern": { "type": "string", "description": "Regex pattern (required for add)." },
                    "action": { "type": "string", "enum": ["highlight", "bell", "notify"], "description": "Trigger action (default: highlight)." },
                    "color": { "type": ["string", "null"], "enum": ["red", "amber", "green", "blue", "purple", "cyan", null] },
                    "enabled": { "type": "boolean" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "get_layout_tree",
            "description": "Read the active custom declarative GPUI window layout tree (layout.json), or null if using Fjord's standard layout.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "set_layout_tree",
            "description": "Set a custom declarative GPUI window layout tree (row, col, text, badge, button, spacer, divider, tab_strip, terminal_canvas, hosts_sidebar, mod_slot, canvas) and hot-reload live. Must include a `terminal_canvas` node.",
            "inputSchema": {
                "type": "object",
                "required": ["root"],
                "properties": {
                    "root": { "type": "object", "description": "Root UiNode JSON object (see fjord://schema/customization resource for full schema)." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "reset_layout_tree",
            "description": "Remove layout.json to restore Fjord's default window chrome layout and hot-reload live.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "list_mods",
            "description": "List all installed sandboxed Rhai live UI & 2D GPU canvas script mods, including mount slot, fps, enabled state, and compile status.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "upsert_mod",
            "description": "Create or update a sandboxed Rhai script mod (defining `fn render(ctx)` returning a declarative UiNode or 2D GPU canvas draw list). Compiles and dry-runs before saving, then hot-reloads live.",
            "inputSchema": {
                "type": "object",
                "required": ["id", "name", "mount", "script"],
                "properties": {
                    "id": { "type": "string", "description": "Slug ID ([a-z0-9_-], 1..48 chars), e.g. 'matrix-rain' or 'status-bar'." },
                    "name": { "type": "string", "description": "Human-readable mod name." },
                    "mount": { "type": "string", "enum": ModMount::ALL, "description": "Where to mount the mod: background, top_bar, bottom_bar, left_panel, right_panel, pane_header_left, pane_header_right, or manual." },
                    "enabled": { "type": "boolean", "description": "Whether the mod is active (default: true)." },
                    "fps": { "type": "integer", "minimum": 0, "maximum": 30, "description": "Animation redraw rate in frames/sec (0 = reactive only, 1..=30 = animated)." },
                    "script": { "type": "string", "description": "Sandboxed Rhai script defining `fn render(ctx) { ... }` returning a UiNode map." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "get_mod",
            "description": "Read a single installed script mod's full manifest, `.rhai` script source, and compile status so it can be inspected or incrementally edited.",
            "inputSchema": {
                "type": "object",
                "required": ["id"],
                "properties": {
                    "id": { "type": "string", "description": "Mod slug ID." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "set_mod_enabled",
            "description": "Enable or disable an installed script mod by ID without modifying its script, and hot-reload live.",
            "inputSchema": {
                "type": "object",
                "required": ["id", "enabled"],
                "properties": {
                    "id": { "type": "string", "description": "Mod slug ID." },
                    "enabled": { "type": "boolean" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "delete_mod",
            "description": "Delete a sandboxed script mod by ID and hot-reload live.",
            "inputSchema": {
                "type": "object",
                "required": ["id"],
                "properties": {
                    "id": { "type": "string" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "list_snapshots",
            "description": "List automatic pre-change customization snapshots (most recent first) available for undo_customization.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "undo_customization",
            "description": "Restore a previous customization snapshot (appearance, UI layout, custom layout.json, and all script mods) and hot-reload live. Defaults to the most recent snapshot if snapshot_id is omitted.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "snapshot_id": { "type": "string", "description": "Optional snapshot ID from list_snapshots (defaults to latest)." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "get_runtime_status",
            "description": "Check Fjord's version, whether a compatible live Fjord GUI window is reachable for hot-reload, active mod counts, any compile errors, and available undo snapshots.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }
    ])
}

fn dispatch_tool(ctx: &McpContext, name: &str, args: &Value) -> Result<Value, String> {
    match name {
        "get_customization" => tool_get_customization(ctx),
        "update_appearance" => tool_update_appearance(ctx, args),
        "update_ui_layout" => tool_update_ui_layout(ctx, args),
        "reset_ui_layout" => tool_reset_ui_layout(ctx),
        "list_themes" => tool_list_themes(ctx),
        "create_custom_theme" => tool_create_custom_theme(ctx, args),
        "set_keybinding" => tool_set_keybinding(ctx, args),
        "manage_output_triggers" => tool_manage_output_triggers(ctx, args),
        "get_layout_tree" => tool_get_layout_tree(ctx),
        "set_layout_tree" => tool_set_layout_tree(ctx, args),
        "reset_layout_tree" => tool_reset_layout_tree(ctx),
        "list_mods" => tool_list_mods(ctx),
        "get_mod" => tool_get_mod(ctx, args),
        "upsert_mod" => tool_upsert_mod(ctx, args),
        "set_mod_enabled" => tool_set_mod_enabled(ctx, args),
        "delete_mod" => tool_delete_mod(ctx, args),
        "list_snapshots" => tool_list_snapshots(ctx),
        "undo_customization" => tool_undo_customization(ctx, args),
        "get_runtime_status" => tool_get_runtime_status(ctx),
        other => Err(format!("Unknown tool `{other}`")),
    }
}

fn tool_get_customization(ctx: &McpContext) -> Result<Value, String> {
    let cfg = ctx.load_config();
    let action_ids: Vec<&str> = KEYBINDING_SPECS.iter().map(|s| s.id).collect();
    Ok(json!({
        "appearance": {
            "ui_theme": cfg.ui_theme,
            "color_scheme": cfg.color_scheme,
            "settings_theme": cfg.settings_theme,
            "sftp_theme": cfg.sftp_theme,
            "font_family": cfg.font_family,
            "font_size": cfg.font_size,
            "line_height": cfg.line_height,
            "font_weight": cfg.font_weight,
            "font_ligatures": cfg.font_ligatures,
            "macos_thin_strokes": cfg.macos_thin_strokes,
            "cursor_style": cfg.cursor_style,
            "cursor_blink": cfg.cursor_blink,
            "minimum_contrast": cfg.minimum_contrast,
            "dim_inactive_panes": cfg.dim_inactive_panes,
            "highlight_colored_ssh_panes": cfg.highlight_colored_ssh_panes,
        },
        "ui_layout": cfg.ui_layout,
        "keybindings": cfg.keybindings,
        "output_triggers": cfg.output_triggers,
        "available_pane_header_widgets": PaneHeaderWidget::ALL,
        "available_ui_themes": UI_THEMES.iter().map(|t| t.id).collect::<Vec<_>>(),
        "available_action_ids": action_ids,
    }))
}

fn tool_list_themes(ctx: &McpContext) -> Result<Value, String> {
    let cfg = ctx.load_config();
    let schemes = load_all_color_schemes_for(&cfg.vault_dir);
    Ok(json!({
        "active": {
            "ui_theme": cfg.ui_theme,
            "color_scheme": cfg.color_scheme,
            "settings_theme": cfg.settings_theme,
            "sftp_theme": cfg.sftp_theme,
        },
        "ui_themes": UI_THEMES.iter().map(|t| json!({
            "id": t.id,
            "name": t.name,
            "description": t.description,
            "is_light": t.is_light,
        })).collect::<Vec<_>>(),
        "color_schemes": schemes.iter().map(|s| json!({
            "id": s.id,
            "name": s.name,
            "is_custom": s.is_custom,
        })).collect::<Vec<_>>(),
    }))
}

fn tool_update_appearance(ctx: &McpContext, args: &Value) -> Result<Value, String> {
    let obj = args
        .as_object()
        .ok_or_else(|| "Arguments must be a JSON object".to_string())?;
    let mut cfg = ctx.load_config();

    if let Some(v) = obj.get("ui_theme") {
        let id = v
            .as_str()
            .ok_or_else(|| "`ui_theme` must be a string".to_string())?
            .trim()
            .to_ascii_lowercase();
        if !UI_THEMES.iter().any(|t| t.id == id) {
            return Err(format!(
                "Unknown ui_theme `{id}`. Valid values: {}",
                UI_THEMES
                    .iter()
                    .map(|t| t.id)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        cfg.ui_theme = id;
    }
    if let Some(v) = obj.get("color_scheme") {
        let raw = v
            .as_str()
            .ok_or_else(|| "`color_scheme` must be a string".to_string())?
            .trim();
        if raw.is_empty() || raw.len() > 64 {
            return Err("`color_scheme` must be 1..=64 characters".to_string());
        }
        cfg.color_scheme = raw.to_string();
    }
    for (field, target) in [
        ("settings_theme", &mut cfg.settings_theme),
        ("sftp_theme", &mut cfg.sftp_theme),
    ] {
        if let Some(v) = obj.get(field) {
            if v.is_null() {
                *target = None;
            } else {
                let id = v
                    .as_str()
                    .ok_or_else(|| format!("`{field}` must be a string or null"))?
                    .trim()
                    .to_ascii_lowercase();
                if id.is_empty() {
                    *target = None;
                } else if UI_THEMES.iter().any(|t| t.id == id) {
                    *target = Some(id);
                } else {
                    return Err(format!("Unknown theme ID `{id}` for `{field}`"));
                }
            }
        }
    }
    if let Some(v) = obj.get("font_family") {
        if v.is_null() {
            cfg.font_family = None;
        } else {
            let family = v
                .as_str()
                .ok_or_else(|| "`font_family` must be a string or null".to_string())?
                .trim();
            if family.is_empty() {
                cfg.font_family = None;
            } else if family.len() > 96 || family.chars().any(char::is_control) {
                return Err("Invalid `font_family` value".to_string());
            } else {
                cfg.font_family = Some(family.to_string());
            }
        }
    }
    if let Some(v) = obj.get("font_size") {
        let size = v
            .as_f64()
            .ok_or_else(|| "`font_size` must be a number".to_string())? as f32;
        if !(8.0..=32.0).contains(&size) {
            return Err("`font_size` must be between 8.0 and 32.0".to_string());
        }
        cfg.font_size = size;
    }
    if let Some(v) = obj.get("line_height") {
        let lh = v
            .as_f64()
            .ok_or_else(|| "`line_height` must be a number".to_string())? as f32;
        if !(1.0..=1.8).contains(&lh) {
            return Err("`line_height` must be between 1.0 and 1.8".to_string());
        }
        cfg.line_height = lh;
    }
    if let Some(v) = obj.get("font_weight") {
        let w = v
            .as_str()
            .ok_or_else(|| "`font_weight` must be a string".to_string())?
            .trim()
            .to_ascii_lowercase();
        if !matches!(
            w.as_str(),
            "thin" | "light" | "normal" | "medium" | "semibold" | "bold"
        ) {
            return Err(format!("Unsupported font_weight `{w}`"));
        }
        cfg.font_weight = w;
    }
    if let Some(v) = obj.get("font_ligatures") {
        cfg.font_ligatures = v
            .as_bool()
            .ok_or_else(|| "`font_ligatures` must be boolean".to_string())?;
    }
    if let Some(v) = obj.get("macos_thin_strokes") {
        cfg.macos_thin_strokes = v
            .as_bool()
            .ok_or_else(|| "`macos_thin_strokes` must be boolean".to_string())?;
    }
    if let Some(v) = obj.get("cursor_style") {
        let cs = v
            .as_str()
            .ok_or_else(|| "`cursor_style` must be a string".to_string())?
            .trim()
            .to_ascii_lowercase();
        if !matches!(cs.as_str(), "block" | "beam" | "underline") {
            return Err("`cursor_style` must be one of: block, beam, underline".to_string());
        }
        cfg.cursor_style = cs;
    }
    if let Some(v) = obj.get("cursor_blink") {
        cfg.cursor_blink = v
            .as_bool()
            .ok_or_else(|| "`cursor_blink` must be boolean".to_string())?;
    }
    if let Some(v) = obj.get("minimum_contrast") {
        let mc = v
            .as_f64()
            .ok_or_else(|| "`minimum_contrast` must be a number".to_string())? as f32;
        if !(1.0..=21.0).contains(&mc) {
            return Err("`minimum_contrast` must be between 1.0 and 21.0".to_string());
        }
        cfg.minimum_contrast = mc;
    }
    if let Some(v) = obj.get("dim_inactive_panes") {
        cfg.dim_inactive_panes = v
            .as_bool()
            .ok_or_else(|| "`dim_inactive_panes` must be boolean".to_string())?;
    }
    if let Some(v) = obj.get("highlight_colored_ssh_panes") {
        cfg.highlight_colored_ssh_panes = v
            .as_bool()
            .ok_or_else(|| "`highlight_colored_ssh_panes` must be boolean".to_string())?;
    }

    ctx.capture_snapshot("before update_appearance");
    let reloaded = ctx.save_and_reload(&mut cfg)?;
    Ok(json!({
        "saved": true,
        "live_reloaded": reloaded,
        "ui_theme": cfg.ui_theme,
        "color_scheme": cfg.color_scheme,
        "font_family": cfg.font_family,
        "font_size": cfg.font_size,
        "line_height": cfg.line_height,
        "cursor_style": cfg.cursor_style,
    }))
}

fn parse_widget_list(field: &str, value: &Value) -> Result<Vec<PaneHeaderWidget>, String> {
    let arr = value
        .as_array()
        .ok_or_else(|| format!("`{field}` must be an array of widget names"))?;
    if arr.len() > 8 {
        return Err(format!("`{field}` allows at most 8 widgets"));
    }
    let mut widgets = Vec::with_capacity(arr.len());
    for item in arr {
        let w: PaneHeaderWidget = serde_json::from_value(item.clone()).map_err(|_| {
            format!(
                "Invalid widget {item} in `{field}`. Allowed widgets: {}",
                PaneHeaderWidget::ALL.join(", ")
            )
        })?;
        if !widgets.contains(&w) {
            widgets.push(w);
        }
    }
    Ok(widgets)
}

fn tool_update_ui_layout(ctx: &McpContext, args: &Value) -> Result<Value, String> {
    let obj = args
        .as_object()
        .ok_or_else(|| "Arguments must be a JSON object".to_string())?;
    let mut cfg = ctx.load_config();

    if let Some(v) = obj.get("tab_bar_position") {
        let pos = v
            .as_str()
            .ok_or_else(|| "`tab_bar_position` must be a string".to_string())?
            .trim()
            .to_ascii_lowercase();
        if !matches!(pos.as_str(), "top" | "bottom" | "left" | "right") {
            return Err(
                "`tab_bar_position` must be `top`, `bottom`, `left`, or `right`".to_string(),
            );
        }
        cfg.ui_layout.tab_bar_position = pos;
    }
    if let Some(v) = obj.get("pane_header_mode") {
        let mode = v
            .as_str()
            .ok_or_else(|| "`pane_header_mode` must be a string".to_string())?
            .trim()
            .to_ascii_lowercase();
        if !matches!(mode.as_str(), "always" | "splits_only" | "never") {
            return Err("`pane_header_mode` must be `always`, `splits_only`, or `never`".to_string());
        }
        cfg.ui_layout.pane_header_mode = mode;
    }
    if let Some(v) = obj.get("pane_header_left") {
        cfg.ui_layout.pane_header_left = parse_widget_list("pane_header_left", v)?;
    }
    if let Some(v) = obj.get("pane_header_right") {
        cfg.ui_layout.pane_header_right = parse_widget_list("pane_header_right", v)?;
    }
    if let Some(v) = obj.get("pane_padding_px") {
        let n = v
            .as_f64()
            .ok_or_else(|| "`pane_padding_px` must be a number".to_string())? as f32;
        if !(0.0..=24.0).contains(&n) {
            return Err("`pane_padding_px` must be between 0.0 and 24.0".to_string());
        }
        cfg.ui_layout.pane_padding_px = n;
    }
    if let Some(v) = obj.get("pane_corner_radius_px") {
        let n = v
            .as_f64()
            .ok_or_else(|| "`pane_corner_radius_px` must be a number".to_string())? as f32;
        if !(0.0..=20.0).contains(&n) {
            return Err("`pane_corner_radius_px` must be between 0.0 and 20.0".to_string());
        }
        cfg.ui_layout.pane_corner_radius_px = n;
    }
    if let Some(v) = obj.get("pane_header_height_px") {
        let n = v
            .as_f64()
            .ok_or_else(|| "`pane_header_height_px` must be a number".to_string())? as f32;
        if !(24.0..=48.0).contains(&n) {
            return Err("`pane_header_height_px` must be between 24.0 and 48.0".to_string());
        }
        cfg.ui_layout.pane_header_height_px = n;
    }
    if let Some(v) = obj.get("tab_height_px") {
        let n = v
            .as_f64()
            .ok_or_else(|| "`tab_height_px` must be a number".to_string())? as f32;
        if !(22.0..=56.0).contains(&n) {
            return Err("`tab_height_px` must be between 22.0 and 56.0".to_string());
        }
        cfg.ui_layout.tab_height_px = n;
    }
    if let Some(v) = obj.get("tab_rail_width_px") {
        let n = v
            .as_f64()
            .ok_or_else(|| "`tab_rail_width_px` must be a number".to_string())? as f32;
        if !(140.0..=360.0).contains(&n) {
            return Err("`tab_rail_width_px` must be between 140.0 and 360.0".to_string());
        }
        cfg.ui_layout.tab_rail_width_px = n;
    }
    if let Some(v) = obj.get("terminal_bg_opacity") {
        let n = v
            .as_f64()
            .ok_or_else(|| "`terminal_bg_opacity` must be a number".to_string())? as f32;
        if !(0.25..=1.0).contains(&n) {
            return Err("`terminal_bg_opacity` must be between 0.25 and 1.0".to_string());
        }
        cfg.ui_layout.terminal_bg_opacity = n;
    }
    if let Some(v) = obj.get("show_sidebar_button") {
        cfg.ui_layout.show_sidebar_button = v
            .as_bool()
            .ok_or_else(|| "`show_sidebar_button` must be boolean".to_string())?;
    }
    if let Some(v) = obj.get("compact_mode") {
        cfg.ui_layout.compact_mode = v
            .as_bool()
            .ok_or_else(|| "`compact_mode` must be boolean".to_string())?;
    }

    ctx.capture_snapshot("before update_ui_layout");
    let reloaded = ctx.save_and_reload(&mut cfg)?;
    Ok(json!({
        "saved": true,
        "live_reloaded": reloaded,
        "ui_layout": cfg.ui_layout,
    }))
}

fn tool_reset_ui_layout(ctx: &McpContext) -> Result<Value, String> {
    ctx.capture_snapshot("before reset_ui_layout");
    let mut cfg = ctx.load_config();
    cfg.ui_layout = UiLayoutConfig::default();
    let reloaded = ctx.save_and_reload(&mut cfg)?;
    Ok(json!({
        "saved": true,
        "live_reloaded": reloaded,
        "ui_layout": cfg.ui_layout,
    }))
}

fn validate_hex_color(label: &str, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let hex = trimmed.strip_prefix('#').unwrap_or(trimmed);
    if hex.len() != 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("`{label}` must be a 6-digit hex color like `#1a1b26`"));
    }
    Ok(format!("#{}", hex.to_ascii_lowercase()))
}

fn validate_theme_slug(raw: &str) -> Result<String, String> {
    let slug = raw.trim().to_ascii_lowercase();
    if slug.is_empty() || slug.len() > 48 {
        return Err("`slug` must be 1..=48 characters".to_string());
    }
    if !slug
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_'))
        || slug.starts_with('-')
        || slug.starts_with('_')
    {
        return Err("`slug` may only contain [a-z0-9_-] and must start with a letter or digit".to_string());
    }
    Ok(slug)
}

fn tool_create_custom_theme(ctx: &McpContext, args: &Value) -> Result<Value, String> {
    let obj = args
        .as_object()
        .ok_or_else(|| "Arguments must be a JSON object".to_string())?;
    let slug = validate_theme_slug(
        obj.get("slug")
            .and_then(Value::as_str)
            .ok_or_else(|| "Missing `slug`".to_string())?,
    )?;
    let name_raw = obj
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| "Missing `name`".to_string())?
        .trim();
    let name = fjord_ssh::sanitize_terminal_text(name_raw);
    if name.is_empty() || name.len() > 48 {
        return Err("`name` must be 1..=48 visible characters".to_string());
    }
    let background = validate_hex_color(
        "background",
        obj.get("background")
            .and_then(Value::as_str)
            .ok_or_else(|| "Missing `background`".to_string())?,
    )?;
    let foreground = validate_hex_color(
        "foreground",
        obj.get("foreground")
            .and_then(Value::as_str)
            .ok_or_else(|| "Missing `foreground`".to_string())?,
    )?;
    let cursor = match obj.get("cursor").and_then(Value::as_str) {
        Some(c) if !c.trim().is_empty() => Some(validate_hex_color("cursor", c)?),
        _ => None,
    };
    let selection = match obj.get("selection").and_then(Value::as_str) {
        Some(s) if !s.trim().is_empty() => Some(validate_hex_color("selection", s)?),
        _ => None,
    };
    let colors_arr = obj
        .get("colors")
        .and_then(Value::as_array)
        .ok_or_else(|| "Missing 16-entry `colors` array".to_string())?;
    if colors_arr.len() != 16 {
        return Err("`colors` must contain exactly 16 #RRGGBB ANSI colors".to_string());
    }
    let mut colors = Vec::with_capacity(16);
    for (idx, item) in colors_arr.iter().enumerate() {
        let s = item
            .as_str()
            .ok_or_else(|| format!("`colors[{idx}]` must be a hex string"))?;
        colors.push(validate_hex_color(&format!("colors[{idx}]"), s)?);
    }

    let activate = obj
        .get("activate")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let themes_dir = ctx.themes_dir();
    ensure_private_themes_dir(&themes_dir)?;
    let dest = themes_dir.join(format!("{slug}.json"));
    let mut theme_json = json!({
        "name": name,
        "background": background,
        "foreground": foreground,
        "colors": colors,
    });
    if let Some(c) = cursor {
        theme_json["cursor"] = Value::String(c);
    }
    if let Some(s) = selection {
        theme_json["selection"] = Value::String(s);
    }
    let bytes = serde_json::to_vec_pretty(&theme_json)
        .map_err(|e| format!("Failed to serialize theme JSON: {e}"))?;
    write_private_file_atomic(&dest, &bytes)
        .map_err(|e| format!("Failed to write custom theme file: {e}"))?;

    let scheme_id = format!("custom:{slug}");
    let reloaded = if activate {
        ctx.capture_snapshot(&format!("before create_custom_theme({slug})"));
        let mut cfg = ctx.load_config();
        cfg.color_scheme = scheme_id.clone();
        ctx.save_and_reload(&mut cfg)?
    } else {
        (ctx.reload_live)()?
    };

    Ok(json!({
        "saved": true,
        "scheme_id": scheme_id,
        "name": name,
        "activated": activate,
        "live_reloaded": reloaded,
    }))
}

fn ensure_private_themes_dir(dir: &Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err("Refusing symlinked or non-directory themes path".to_string());
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("Could not create themes directory: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn has_primary_modifier(keystroke: &str) -> bool {
    keystroke.split('-').any(|tok| {
        matches!(
            tok.trim().to_ascii_lowercase().as_str(),
            "cmd" | "ctrl" | "alt" | "super"
        )
    })
}

fn tool_set_keybinding(ctx: &McpContext, args: &Value) -> Result<Value, String> {
    let obj = args
        .as_object()
        .ok_or_else(|| "Arguments must be a JSON object".to_string())?;
    let action_id = obj
        .get("action_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "Missing `action_id`".to_string())?
        .trim();
    if !KEYBINDING_SPECS.iter().any(|s| s.id == action_id) {
        return Err(format!("Unknown action_id `{action_id}`"));
    }

    let mut cfg = ctx.load_config();
    let keystroke_opt = obj
        .get("keystroke")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    match keystroke_opt {
        None => {
            cfg.keybindings.remove(action_id);
        }
        Some(ks) => {
            if ks.len() > 64 || ks.chars().any(char::is_control) || !has_primary_modifier(ks) {
                return Err(
                    "Keystroke must be <= 64 chars and include a primary modifier (cmd-, ctrl-, or alt-)"
                        .to_string(),
                );
            }
            cfg.keybindings.insert(action_id.to_string(), ks.to_string());
        }
    }

    ctx.capture_snapshot(&format!("before set_keybinding({action_id})"));
    let reloaded = ctx.save_and_reload(&mut cfg)?;
    Ok(json!({
        "saved": true,
        "live_reloaded": reloaded,
        "action_id": action_id,
        "keystroke": cfg.keybindings.get(action_id),
    }))
}

fn tool_manage_output_triggers(ctx: &McpContext, args: &Value) -> Result<Value, String> {
    let obj = args
        .as_object()
        .ok_or_else(|| "Arguments must be a JSON object".to_string())?;
    let op = obj
        .get("op")
        .and_then(Value::as_str)
        .ok_or_else(|| "Missing `op` (`list`, `add`, or `remove`)".to_string())?;
    let mut cfg = ctx.load_config();

    match op {
        "list" => Ok(json!({ "output_triggers": cfg.output_triggers })),
        "add" => {
            if cfg.output_triggers.len() >= 64 {
                return Err("Maximum of 64 output triggers reached".to_string());
            }
            let name = fjord_ssh::sanitize_terminal_text(
                obj.get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "Missing `name`".to_string())?
                    .trim(),
            );
            if name.is_empty() || name.len() > 64 {
                return Err("`name` must be 1..=64 characters".to_string());
            }
            let pattern = obj
                .get("pattern")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing `pattern`".to_string())?
                .trim()
                .to_string();
            fjord_term::validate_trigger_regex(&pattern)?;
            let action = obj
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("highlight")
                .trim()
                .to_ascii_lowercase();
            if !matches!(action.as_str(), "highlight" | "bell" | "notify") {
                return Err("`action` must be `highlight`, `bell`, or `notify`".to_string());
            }
            let color = match obj.get("color").and_then(Value::as_str) {
                Some(c) if !c.trim().is_empty() => {
                    let norm = c.trim().to_ascii_lowercase();
                    if !matches!(
                        norm.as_str(),
                        "red" | "amber" | "green" | "blue" | "purple" | "cyan"
                    ) {
                        return Err(format!("Unsupported trigger color `{norm}`"));
                    }
                    Some(norm)
                }
                _ => None,
            };
            let enabled = obj.get("enabled").and_then(Value::as_bool).unwrap_or(true);
            cfg.output_triggers
                .retain(|t| !t.name.eq_ignore_ascii_case(&name));
            cfg.output_triggers.push(OutputTriggerConfig {
                name,
                pattern,
                action,
                color,
                enabled,
            });
            ctx.capture_snapshot("before manage_output_triggers(add)");
            let reloaded = ctx.save_and_reload(&mut cfg)?;
            Ok(json!({
                "saved": true,
                "live_reloaded": reloaded,
                "output_triggers": cfg.output_triggers,
            }))
        }
        "remove" => {
            let name = obj
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing `name` to remove".to_string())?
                .trim();
            let before = cfg.output_triggers.len();
            cfg.output_triggers
                .retain(|t| !t.name.eq_ignore_ascii_case(name));
            let removed = cfg.output_triggers.len() < before;
            if removed {
                ctx.capture_snapshot("before manage_output_triggers(remove)");
            }
            let reloaded = ctx.save_and_reload(&mut cfg)?;
            Ok(json!({
                "removed": removed,
                "live_reloaded": reloaded,
                "output_triggers": cfg.output_triggers,
            }))
        }
        other => Err(format!("Unknown op `{other}` (use `list`, `add`, or `remove`)")),
    }
}

fn tool_get_layout_tree(ctx: &McpContext) -> Result<Value, String> {
    let layout = load_custom_layout_from_path(&ctx.layout_path())?;
    Ok(json!({ "layout": layout }))
}

fn tool_set_layout_tree(ctx: &McpContext, args: &Value) -> Result<Value, String> {
    let obj = args
        .as_object()
        .ok_or_else(|| "Arguments must be a JSON object".to_string())?;
    let root_val = obj
        .get("root")
        .ok_or_else(|| "Missing `root` UiNode object".to_string())?;
    let root: UiNode = serde_json::from_value(root_val.clone())
        .map_err(|e| format!("Invalid `root` UiNode schema: {e}"))?;
    let file = CustomLayoutFile { version: 1, root };
    file.root.validate(true)?;
    ctx.capture_snapshot("before set_layout_tree");
    save_custom_layout_to_path(&ctx.layout_path(), &file)?;
    let reloaded = (ctx.reload_live)()?;
    Ok(json!({
        "saved": true,
        "live_reloaded": reloaded,
        "layout": file,
    }))
}

fn tool_reset_layout_tree(ctx: &McpContext) -> Result<Value, String> {
    ctx.capture_snapshot("before reset_layout_tree");
    let removed = delete_custom_layout_at_path(&ctx.layout_path())?;
    let reloaded = (ctx.reload_live)()?;
    Ok(json!({
        "removed": removed,
        "live_reloaded": reloaded,
    }))
}

fn tool_list_mods(ctx: &McpContext) -> Result<Value, String> {
    let reg = ModRegistry::load_from_paths(&ctx.layout_path(), &ctx.mods_dir());
    let list: Vec<Value> = reg
        .mods
        .iter()
        .map(|m| {
            json!({
                "id": m.manifest.id,
                "name": m.manifest.name,
                "enabled": m.manifest.enabled,
                "mount": m.manifest.mount,
                "fps": m.manifest.fps,
                "compiled": m.ast.is_some(),
                "error": m.effective_error(),
            })
        })
        .collect();
    Ok(json!({
        "mods": list,
        "available_mounts": ModMount::ALL,
    }))
}

fn tool_get_mod(ctx: &McpContext, args: &Value) -> Result<Value, String> {
    let id = args
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| "Missing `id`".to_string())?;
    let (manifest, script) = read_mod_from_dir(&ctx.mods_dir(), id)?;
    let compile_status = compile_and_dry_run_mod(&script);
    Ok(json!({
        "manifest": manifest,
        "script": script,
        "compiled": compile_status.is_ok(),
        "error": compile_status.err(),
    }))
}

fn tool_upsert_mod(ctx: &McpContext, args: &Value) -> Result<Value, String> {
    let obj = args
        .as_object()
        .ok_or_else(|| "Arguments must be a JSON object".to_string())?;
    let id = validate_mod_id(
        obj.get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "Missing `id`".to_string())?,
    )?;
    let name = fjord_ssh::sanitize_terminal_text(
        obj.get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| "Missing `name`".to_string())?
            .trim(),
    );
    if name.is_empty() || name.len() > 64 {
        return Err("`name` must be 1..=64 visible characters".to_string());
    }
    let mount: ModMount = serde_json::from_value(
        obj.get("mount")
            .cloned()
            .ok_or_else(|| "Missing `mount`".to_string())?,
    )
    .map_err(|_| format!("Invalid `mount`. Allowed: {}", ModMount::ALL.join(", ")))?;
    let enabled = obj.get("enabled").and_then(Value::as_bool).unwrap_or(true);
    let fps = obj
        .get("fps")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        .min(30) as u8;
    let script = obj
        .get("script")
        .and_then(Value::as_str)
        .ok_or_else(|| "Missing `script`".to_string())?;

    // Compile and dry-run against a sample context BEFORE persisting so syntax or schema errors
    // are immediately returned to the caller.
    let (_ast, _preview_node) = compile_and_dry_run_mod(script)?;

    let manifest = ModManifest {
        id: id.clone(),
        name,
        enabled,
        mount,
        fps,
    };
    ctx.capture_snapshot(&format!("before upsert_mod({id})"));
    save_mod_files(&ctx.mods_dir(), &manifest, script)?;
    let reloaded = (ctx.reload_live)()?;
    Ok(json!({
        "saved": true,
        "live_reloaded": reloaded,
        "mod": manifest,
    }))
}

fn tool_set_mod_enabled(ctx: &McpContext, args: &Value) -> Result<Value, String> {
    let obj = args
        .as_object()
        .ok_or_else(|| "Arguments must be a JSON object".to_string())?;
    let id = validate_mod_id(
        obj.get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "Missing `id`".to_string())?,
    )?;
    let enabled = obj
        .get("enabled")
        .and_then(Value::as_bool)
        .ok_or_else(|| "Missing boolean `enabled`".to_string())?;
    ctx.capture_snapshot(&format!("before set_mod_enabled({id}={enabled})"));
    let manifest = set_mod_enabled_in_dir(&ctx.mods_dir(), &id, enabled)?;
    let reloaded = (ctx.reload_live)()?;
    Ok(json!({
        "saved": true,
        "live_reloaded": reloaded,
        "mod": manifest,
    }))
}

fn tool_delete_mod(ctx: &McpContext, args: &Value) -> Result<Value, String> {
    let id = validate_mod_id(
        args.get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "Missing `id`".to_string())?,
    )?;
    ctx.capture_snapshot(&format!("before delete_mod({id})"));
    let removed = delete_mod_files(&ctx.mods_dir(), &id)?;
    let reloaded = (ctx.reload_live)()?;
    Ok(json!({
        "removed": removed,
        "live_reloaded": reloaded,
    }))
}

fn tool_list_snapshots(ctx: &McpContext) -> Result<Value, String> {
    let snaps = ctx.load_snapshots();
    let list: Vec<Value> = snaps
        .iter()
        .map(|s| {
            json!({
                "id": s.id,
                "created_at_ms": s.created_at_ms,
                "reason": s.reason,
                "has_custom_layout": s.layout.is_some(),
                "mod_count": s.mods.len(),
            })
        })
        .collect();
    Ok(json!({
        "snapshots": list,
        "max_retained": MAX_CUSTOMIZATION_SNAPSHOTS,
    }))
}

fn tool_undo_customization(ctx: &McpContext, args: &Value) -> Result<Value, String> {
    let requested_id = args
        .get("snapshot_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let snaps = ctx.load_snapshots();
    let target = if let Some(req) = requested_id {
        snaps
            .into_iter()
            .find(|s| s.id == req)
            .ok_or_else(|| format!("Snapshot `{req}` not found"))?
    } else {
        snaps
            .into_iter()
            .next()
            .ok_or_else(|| "No customization snapshots available to undo".to_string())?
    };

    let mut cfg = ctx.load_config();
    cfg.apply_global_settings(target.global_settings.clone());
    cfg.apply_os_settings(target.os_settings.clone());

    let layout_path = ctx.layout_path();
    if let Some(ref layout) = target.layout {
        save_custom_layout_to_path(&layout_path, layout)?;
    } else {
        let _ = delete_custom_layout_at_path(&layout_path);
    }

    let mods_dir = ctx.mods_dir();
    let existing = ModRegistry::load_from_paths(&layout_path, &mods_dir);
    for cur in &existing.mods {
        if !target.mods.iter().any(|m| m.manifest.id == cur.manifest.id) {
            let _ = delete_mod_files(&mods_dir, &cur.manifest.id);
        }
    }
    for entry in &target.mods {
        save_mod_files(&mods_dir, &entry.manifest, &entry.script)?;
    }

    // Consume the restored snapshot so repeated undo steps back cleanly.
    let snap_file = ctx.snapshots_dir().join(format!("{}.json", target.id));
    let _ = fs::remove_file(&snap_file);

    let reloaded = ctx.save_and_reload(&mut cfg)?;
    Ok(json!({
        "restored_snapshot_id": target.id,
        "reason": target.reason,
        "live_reloaded": reloaded,
        "mod_count": target.mods.len(),
        "has_custom_layout": target.layout.is_some(),
    }))
}

fn tool_get_runtime_status(ctx: &McpContext) -> Result<Value, String> {
    let reg = ModRegistry::load_from_paths(&ctx.layout_path(), &ctx.mods_dir());
    let snaps = ctx.load_snapshots();
    let (gui_reachable, ipc_error) = match (ctx.reload_live)() {
        Ok(true) => (true, None),
        Ok(false) => (false, None),
        Err(err) => (false, Some(err)),
    };
    let mods_with_errors: Vec<Value> = reg
        .mods
        .iter()
        .filter_map(|m| {
            m.effective_error().map(|err| {
                json!({
                    "id": m.manifest.id,
                    "error": err,
                })
            })
        })
        .collect();
    let hint = if let Some(ref err) = ipc_error {
        format!(
            "Live GUI IPC returned an error ({err}). Ensure no older Fjord instance owns the socket and restart Fjord."
        )
    } else if !gui_reachable {
        "No running Fjord GUI window was detected. Changes are saved to disk and will load when Fjord starts.".to_string()
    } else {
        "Connected to live Fjord GUI; changes hot-reload immediately.".to_string()
    };
    Ok(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "protocol_versions": SUPPORTED_MCP_PROTOCOL_VERSIONS,
        "gui_reachable": gui_reachable,
        "ipc_error": ipc_error,
        "synced_storage": true,
        "custom_layout_active": reg.custom_layout.is_some(),
        "mods_total": reg.mods.len(),
        "mods_enabled": reg.mods.iter().filter(|m| m.manifest.enabled).count(),
        "mods_with_errors": mods_with_errors,
        "snapshots_available": snaps.len(),
        "hint": hint,
    }))
}

fn customization_reference_markdown() -> String {
    let themes: Vec<&str> = UI_THEMES.iter().map(|t| t.id).collect();
    let widgets = PaneHeaderWidget::ALL.join(", ");
    let mounts = ModMount::ALL.join(", ");
    format!(
        "# Fjord Live Customization & Mod Engine Reference\n\n\
         Fjord renders its desktop chrome, declarative layout trees (`<vault_dir>/layout.json`),\n\
         custom color schemes (`<vault_dir>/themes/*.json`), and sandboxed Rhai UI/canvas mods\n\
         (`<vault_dir>/mods/*.{{json,rhai}}`) natively via GPUI with instant live hot-reload\n\
         and automatic filesystem watching.\n\n\
         ## Built-in UI Chrome Themes\n\
         `{}`\n\n\
         ## Declarative Pane-Header Widgets\n\
         `{widgets}`\n\n\
         ## Layout Controls (`update_ui_layout`)\n\
         - `tab_bar_position`: `top` | `bottom` | `left` | `right`\n\
         - `pane_header_mode`: `always` | `splits_only` | `never`\n\
         - `pane_padding_px`: `0..=24`, `pane_corner_radius_px`: `0..=20`, `pane_header_height_px`: `24..=48`\n\
         - `tab_height_px`: `22..=56`, `tab_rail_width_px`: `140..=360`\n\
         - `terminal_bg_opacity`: `0.25..=1.0` (set < 1.0 to reveal `background` canvas mods)\n\
         - `show_sidebar_button`, `compact_mode`\n\n\
         ## Declarative Layout Tree (`set_layout_tree`)\n\
         Node `type` values: `row`, `col`, `text`, `badge`, `button`, `spacer`, `divider`,\n\
         `tab_strip`, `terminal_canvas`, `hosts_sidebar`, `mod_slot`, `canvas`.\n\
         Style fields (`style`): `width`, `height`, `min_w`, `max_w`, `flex_1`, `gap`, `p`, `px`, `py`,\n\
         `bg`, `border_color`, `border_width`, `radius`, `align` (`start|center|end`),\n\
         `justify` (`start|center|end|between`), `opacity`, `scroll_y`.\n\
         Color values: `#RRGGBB`, `#RRGGBBAA`, or tokens `$chrome_bg`, `$terminal_bg`, `$surface`,\n\
         `$accent`, `$accent_fg`, `$text`, `$muted`, `$border`, `transparent`.\n\
         Text templates: `{{{{tab.count}}}}`, `{{{{tab.active_index}}}}`, `{{{{tab.title}}}}`,\n\
         `{{{{session.uptime}}}}`, `{{{{session.cwd}}}}`, `{{{{time.hms}}}}`, `{{{{time.hm}}}}`, `{{{{date.ymd}}}}`.\n\n\
         ## Sandboxed Live Script Mods (`list_mods`, `get_mod`, `upsert_mod`, `set_mod_enabled`, `delete_mod`)\n\
         Mounts: `{mounts}`.\n\
         Every mod defines `fn render(ctx)` returning a `UiNode` map (including `type: \"canvas\"`\n\
         with `ops` supporting `rect`, `circle`, `line`, and `text`).\n\
         Canvas draw ops:\n\
         - `rect`: `{{ op: \"rect\", x, y, w, h, color, radius? }}`\n\
         - `circle`: `{{ op: \"circle\", cx, cy, r, color }}`\n\
         - `line`: `{{ op: \"line\", x1, y1, x2, y2, color, width? }}`\n\
         - `text`: `{{ op: \"text\", x, y, text, color, size? }}`\n\
         Sandbox limits: max 120,000 script ops, max 1,024 canvas ops, max 128 UI nodes, max depth 12,\n\
         max 8,192 recursive map entries, auto circuit-breaker after 3 consecutive runtime failures.\n\
         Built-in helpers: `sin(x)`, `cos(x)`, `floor(x)`, `abs_f(x)`, `min_f(a,b)`, `max_f(a,b)`,\n\
         `hash_u32(seed)`, `rgba_hex(r,g,b,a)`, `format_uptime(secs)`.\n\
         `ctx` fields: `time_s`, `width`, `height`, `tab_count`, `active_tab`, `active_title`,\n\
         `active_kind`, `active_uptime_secs`, `active_cwd`, `active_is_busy`, `sidebar_open`,\n\
         `time_hms` (local time), `time_hm`, `date_ymd`, `theme` (`chrome_bg`, `terminal_bg`,\n\
         `surface`, `accent`, `accent_fg`, `text`, `muted`, `border`, `is_dark`), `tabs`.\n\n\
         ## Snapshots, Undo & Recovery\n\
         - Every mutating MCP tool automatically saves a pre-change snapshot (up to 12 retained).\n\
         - Use `list_snapshots` and `undo_customization` to revert any change cleanly.\n\
         - Use `get_runtime_status` to verify live GUI connectivity and inspect mod errors.\n\
         - Users can launch `fjord-app --safe-mode` or run \"Toggle Mods Safe Mode\" in Command Palette.\n\n\
         ## Security Boundary\n\
         Vault secrets, SSH credentials, agent keys, filesystem/network I/O, and terminal I/O\n\
         are strictly unreachable from this MCP server and from all script mods.\n",
        themes.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use uuid::Uuid;

    fn test_ctx() -> (McpContext, PathBuf, Arc<AtomicUsize>) {
        let root = std::env::temp_dir().join(format!("fjord-mcp-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let cfg_path = root.join("config.json");
        let sync_dir = root.join("vault");
        std::fs::create_dir_all(&sync_dir).unwrap();
        let initial = LocalAppConfig {
            vault_dir: sync_dir,
            ..LocalAppConfig::default()
        };
        initial.save_local_to_path(&cfg_path).unwrap();

        let reload_count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&reload_count);
        let ctx = McpContext {
            config_path: cfg_path,
            reload_live: Box::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok(true)
            }),
        };
        (ctx, root, reload_count)
    }

    #[test]
    fn mcp_initialize_layout_custom_theme_and_security_validation() {
        let (ctx, root, reloads) = test_ctx();

        // 1. Initialize handshake
        let init = handle_jsonrpc_message(
            &ctx,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        )
        .unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], "fjord");

        // 2. Notification produces no response
        assert!(
            handle_jsonrpc_message(
                &ctx,
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
            )
            .is_none()
        );

        // 3. Customize declarative UI layout (remove status_dot, add session_timer, bottom tab bar)
        let layout_res = handle_jsonrpc_message(
            &ctx,
            r#"{
                "jsonrpc":"2.0",
                "id":2,
                "method":"tools/call",
                "params":{
                    "name":"update_ui_layout",
                    "arguments":{
                        "tab_bar_position":"bottom",
                        "pane_padding_px":4,
                        "pane_corner_radius_px":14,
                        "pane_header_right":["session_timer","split_buttons","close_button"]
                    }
                }
            }"#,
        )
        .unwrap();
        assert_eq!(layout_res["result"]["isError"], false);
        assert_eq!(reloads.load(Ordering::SeqCst), 1);

        let loaded = ctx.load_config();
        assert_eq!(loaded.ui_layout.tab_bar_position, "bottom");
        assert_eq!(loaded.ui_layout.pane_padding_px, 4.0);
        assert_eq!(loaded.ui_layout.pane_corner_radius_px, 14.0);
        assert!(!loaded.ui_layout.pane_header_right.contains(&PaneHeaderWidget::StatusDot));
        assert!(loaded.ui_layout.pane_header_right.contains(&PaneHeaderWidget::SessionTimer));

        // 4. Create & activate a custom color scheme (and reject path traversal slug)
        let bad_slug = handle_jsonrpc_message(
            &ctx,
            r##"{
                "jsonrpc":"2.0","id":3,"method":"tools/call",
                "params":{"name":"create_custom_theme","arguments":{
                    "slug":"../evil","name":"Bad","background":"#000000","foreground":"#ffffff",
                    "colors":["#000000","#111111","#222222","#333333","#444444","#555555","#666666","#777777","#888888","#999999","#aaaaaa","#bbbbbb","#cccccc","#dddddd","#eeeeee","#ffffff"]
                }}
            }"##,
        )
        .unwrap();
        assert_eq!(bad_slug["result"]["isError"], true);

        let good_theme = handle_jsonrpc_message(
            &ctx,
            r##"{
                "jsonrpc":"2.0","id":4,"method":"tools/call",
                "params":{"name":"create_custom_theme","arguments":{
                    "slug":"nordic-amber","name":"Nordic Amber","background":"#10141a","foreground":"#e6edf3","cursor":"#f59e0b","activate":true,
                    "colors":["#151b23","#f87171","#4ade80","#fbbf24","#60a5fa","#c084fc","#2dd4bf","#d1d5db","#4b5563","#fca5a5","#86efac","#fde68a","#93c5fd","#d8b4fe","#5eead4","#f9fafb"]
                }}
            }"##,
        )
        .unwrap();
        assert_eq!(good_theme["result"]["isError"], false);
        assert!(root.join("vault").join("themes").join("nordic-amber.json").is_file());
        assert_eq!(ctx.load_config().color_scheme, "custom:nordic-amber");

        // 5. Reject unmodified keybinding ("enter") and accept modifier-qualified keybinding
        let bad_kb = handle_jsonrpc_message(
            &ctx,
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"set_keybinding","arguments":{"action_id":"find","keystroke":"enter"}}}"#,
        )
        .unwrap();
        assert_eq!(bad_kb["result"]["isError"], true);

        let ok_kb = handle_jsonrpc_message(
            &ctx,
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"set_keybinding","arguments":{"action_id":"find","keystroke":"cmd-shift-f"}}}"#,
        )
        .unwrap();
        assert_eq!(ok_kb["result"]["isError"], false);
        assert_eq!(
            ctx.load_config().keybindings.get("find").map(String::as_str),
            Some("cmd-shift-f")
        );

        // 6. get_customization never leaks vault_dir or security settings
        let state = handle_jsonrpc_message(
            &ctx,
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"get_customization","arguments":{}}}"#,
        )
        .unwrap();
        let text = state["result"]["content"][0]["text"].as_str().unwrap();
        assert!(!text.contains("vault_dir"));
        assert!(!text.contains("host_key_policy"));
        assert!(!text.contains("require_biometric_unlock"));

        // 7. Declarative layout tree & sandboxed Rhai canvas mod via MCP
        let tree_res = handle_jsonrpc_message(
            &ctx,
            r##"{
                "jsonrpc":"2.0","id":8,"method":"tools/call",
                "params":{"name":"set_layout_tree","arguments":{
                    "root":{
                        "type":"row","style":{"flex_1":true},
                        "children":[
                            {"type":"tab_strip","orientation":"vertical","tab_height":44,"width":220},
                            {"type":"terminal_canvas"}
                        ]
                    }
                }}
            }"##,
        )
        .unwrap();
        assert_eq!(tree_res["result"]["isError"], false);
        assert!(root.join("vault").join("layout.json").is_file());

        let mod_res = handle_jsonrpc_message(
            &ctx,
            r##"{
                "jsonrpc":"2.0","id":9,"method":"tools/call",
                "params":{"name":"upsert_mod","arguments":{
                    "id":"status-pill","name":"Custom Status Pill","mount":"bottom_bar","fps":0,
                    "script":"fn render(ctx) { #{ type: \"row\", style: #{ px: 10.0, py: 4.0, bg: \"$chrome_bg\" }, children: [ #{ type: \"text\", text: \"Tabs: \" + ctx.tab_count, color: \"$accent\", size: 11.0 } ] } }"
                }}
            }"##,
        )
        .unwrap();
        assert_eq!(mod_res["result"]["isError"], false);
        assert!(root.join("vault").join("mods").join("status-pill.rhai").is_file());

        let listed = handle_jsonrpc_message(
            &ctx,
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"list_mods","arguments":{}}}"#,
        )
        .unwrap();
        assert!(listed["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("status-pill"));

        // 8. get_mod returns script source, set_mod_enabled toggles it, undo_customization reverts
        let got = handle_jsonrpc_message(
            &ctx,
            r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"get_mod","arguments":{"id":"status-pill"}}}"#,
        )
        .unwrap();
        assert_eq!(got["result"]["isError"], false);
        assert!(got["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("fn render(ctx)"));

        let toggled = handle_jsonrpc_message(
            &ctx,
            r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"set_mod_enabled","arguments":{"id":"status-pill","enabled":false}}}"#,
        )
        .unwrap();
        assert_eq!(toggled["result"]["isError"], false);
        assert!(toggled["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("\"enabled\": false"));

        let undone = handle_jsonrpc_message(
            &ctx,
            r#"{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"undo_customization","arguments":{}}}"#,
        )
        .unwrap();
        assert_eq!(undone["result"]["isError"], false);
        let after_undo = handle_jsonrpc_message(
            &ctx,
            r#"{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"get_mod","arguments":{"id":"status-pill"}}}"#,
        )
        .unwrap();
        assert!(after_undo["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("\"enabled\": true"));

        let status = handle_jsonrpc_message(
            &ctx,
            r#"{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"get_runtime_status","arguments":{}}}"#,
        )
        .unwrap();
        assert_eq!(status["result"]["isError"], false);
        assert!(status["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("\"gui_reachable\": true"));

        let _ = std::fs::remove_dir_all(&root);
    }
}
