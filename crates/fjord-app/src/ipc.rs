//! Cross-platform CLI parsing, `fjord://` URL handling, and authenticated local IPC.
//!
//! Enables external automation (shell scripts, launchers, OS Shortcuts, and URL handlers)
//! to open tabs, split panes, focus the window, or connect via SSH/SFTP inside an already
//! running Fjord instance — or cold-launch Fjord directly with the requested action.
//!
//! Security model:
//! - Arbitrary shell command execution is intentionally NOT exposed over URLs or IPC.
//! - On Unix/macOS, IPC uses a user-private Unix domain socket (`0o700` dir, `0o600` socket)
//!   with symlink refusal and kernel peer-UID verification (`getpeereid` / `SO_PEERCRED`).
//! - On Windows, IPC binds an ephemeral loopback TCP listener (`127.0.0.1:0`) authenticated
//!   with a per-session 256-bit random token stored in the user's private local data directory.
//! - Messages are size-capped (16 KiB), strictly schema-checked (`deny_unknown_fields`), and
//!   read/written with short timeouts.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tracing::{debug, info};
#[cfg(unix)]
use tracing::warn;

const MAX_IPC_MESSAGE_BYTES: usize = 16 * 1024;
const MAX_IPC_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_TARGET_LEN: usize = 256;
const MAX_CWD_LEN: usize = 2048;
const MAX_MCP_INPUT_BYTES: usize = 4096;
const IPC_IO_TIMEOUT: Duration = Duration::from_secs(2);

/// Split direction for CLI / URL commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SplitDirection {
    Right,
    Down,
}

/// Actionable command delivered from CLI invocation, `fjord://` URL, or local IPC socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case", deny_unknown_fields)]
pub enum IpcCommand {
    /// Open a new local terminal tab (optionally in a validated working directory).
    NewTab {
        #[serde(default)]
        cwd: Option<String>,
    },
    /// Split the active pane with a local terminal.
    Split {
        direction: SplitDirection,
        #[serde(default)]
        cwd: Option<String>,
    },
    /// Open an SSH connection to a saved host name, `~/.ssh/config` alias, or `user@host[:port]`.
    Ssh {
        target: String,
        #[serde(default)]
        split: Option<SplitDirection>,
    },
    /// Open the SFTP file browser for a saved host name, `~/.ssh/config` alias, or `user@host[:port]`.
    Sftp { target: String },
    /// Bring the active Fjord window to the foreground.
    Focus,
    /// Hot-reload configuration, custom themes, keybindings, and declarative UI layout across
    /// all open Fjord windows without stealing focus (local authenticated CLI / MCP only).
    ReloadConfig,
    /// Opt-in MCP session control: list tabs and panes with safe metadata and approval state.
    McpListWorkspace,
    /// Opt-in MCP session control: create a new local tab and return its `{tab_id, pane_id}`.
    McpCreateTab {
        #[serde(default)]
        cwd: Option<String>,
    },
    /// Opt-in MCP session control: split the active pane with a new local shell and return `{tab_id, pane_id}`.
    McpSplitPane {
        direction: SplitDirection,
        #[serde(default)]
        cwd: Option<String>,
    },
    /// Opt-in MCP session control: focus an existing pane by UUID.
    McpFocusPane { pane_id: String },
    /// Opt-in MCP session control: read recent terminal lines from an approved pane.
    McpReadPane {
        #[serde(default)]
        pane_id: Option<String>,
        #[serde(default)]
        max_lines: Option<u16>,
    },
    /// Opt-in MCP session control: send text input to an approved pane.
    McpSendInput {
        #[serde(default)]
        pane_id: Option<String>,
        text: String,
        #[serde(default)]
        press_enter: bool,
    },
}

impl IpcCommand {
    pub fn expects_reply(&self) -> bool {
        matches!(
            self,
            IpcCommand::McpListWorkspace
                | IpcCommand::McpCreateTab { .. }
                | IpcCommand::McpSplitPane { .. }
                | IpcCommand::McpFocusPane { .. }
                | IpcCommand::McpReadPane { .. }
                | IpcCommand::McpSendInput { .. }
        )
    }
}

/// Envelope delivered from the local IPC listener into GPUI `Workspace`, optionally carrying a
/// oneshot reply channel for request/response queries.
pub struct IpcEnvelope {
    pub dispatched: DispatchedCommand,
    pub reply: Option<std::sync::mpsc::SyncSender<Result<serde_json::Value, String>>>,
}

impl IpcEnvelope {
    pub fn fire_and_forget(dispatched: DispatchedCommand) -> Self {
        Self {
            dispatched,
            reply: None,
        }
    }
}

/// Where a dispatched command originated from (used to require explicit user confirmation for
/// untrusted external `fjord://` URL activations).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CommandOrigin {
    #[default]
    Cli,
    ExternalUrl,
}

/// An `IpcCommand` paired with its origin (`Cli` vs `ExternalUrl`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchedCommand {
    pub origin: CommandOrigin,
    pub command: IpcCommand,
}

impl DispatchedCommand {
    pub fn from_cli(command: IpcCommand) -> Self {
        Self {
            origin: CommandOrigin::Cli,
            command,
        }
    }

    pub fn from_external_url(command: IpcCommand) -> Self {
        Self {
            origin: CommandOrigin::ExternalUrl,
            command,
        }
    }
}

/// Result of parsing CLI arguments in `main()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    /// Normal GUI launch with no extra arguments.
    LaunchGui,
    /// GUI launch with live script mods and custom layout trees paused (safe recovery mode).
    LaunchGuiSafeMode,
    /// Print help text and exit 0.
    ShowHelp,
    /// Print version string and exit 0.
    ShowVersion,
    /// Run the built-in stdio MCP server for safe live UI/theme/layout customization.
    RunMcpServer,
    /// Run the token-authenticated local loopback HTTP MCP server (`127.0.0.1:<port>`).
    RunMcpHttp { addr: String },
    /// Print ready-to-paste MCP client configuration JSON pointing to this binary.
    PrintMcpConfig,
    /// Dispatch a command to a running Fjord instance, or cold-launch Fjord with this command.
    Dispatch(DispatchedCommand),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IpcRequest {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    origin: CommandOrigin,
    command: IpcCommand,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IpcResponse {
    ok: bool,
    #[serde(default)]
    error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    data: Option<serde_json::Value>,
}

/// Human-readable CLI help message.
pub fn cli_help_text() -> &'static str {
    "\
Fjord — Native GPU Terminal & SSH Client

USAGE:
    fjord-app [COMMAND] [OPTIONS]
    fjord-app <fjord://URL>

COMMANDS:
    tab [--cwd <DIR>]                       Open a new local terminal tab
    split [--right | --down] [--cwd <DIR>]  Split the active pane with a local shell
    ssh <TARGET> [--split right|down]       Connect to a saved host, SSH alias, or user@host[:port]
    sftp <TARGET>                           Open the SFTP browser for a host
    focus                                   Bring the running Fjord window to the front
    reload                                  Hot-reload config, custom themes, and UI layout live
    mcp [--http [127.0.0.1:PORT]]           Run the local stdio (or loopback HTTP) MCP server
    mcp-config                              Print ready-to-paste MCP client JSON for this binary
    --safe-mode                             Launch Fjord with script mods and custom layout paused
    open <URL>                              Handle a fjord:// URL
    help, -h, --help                        Show this help message
    -V, --version                           Show version information

URL SCHEME EXAMPLES:
    fjord://tab
    fjord://tab?cwd=/tmp
    fjord://split?direction=down&cwd=/tmp
    fjord://ssh/prod
    fjord://ssh/root@10.0.0.5:2222?split=right
    fjord://connect/prod
    fjord://sftp/prod
    fjord://focus
"
}

/// Parse command-line arguments (excluding `argv[0]`).
pub fn parse_cli_args<I, S>(args: I) -> Result<CliAction, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let raw: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();
    if raw.is_empty() {
        return Ok(CliAction::LaunchGui);
    }

    // Ignore macOS LaunchServices process serial number argument (e.g. `-psn_0_12345`).
    if raw.len() == 1 && raw[0].starts_with("-psn_") {
        return Ok(CliAction::LaunchGui);
    }

    let first = raw[0].as_str();
    let rest = &raw[1..];

    if first.starts_with("fjord://") || first.starts_with("FJORD://") {
        let cmd = parse_fjord_url(first)?;
        return Ok(CliAction::Dispatch(DispatchedCommand::from_external_url(
            cmd,
        )));
    }

    match first {
        "-h" | "--help" | "help" => Ok(CliAction::ShowHelp),
        "-V" | "--version" | "version" => Ok(CliAction::ShowVersion),
        "focus" => {
            if !rest.is_empty() {
                return Err(format!("Unexpected argument for `focus`: {}", rest[0]));
            }
            Ok(CliAction::Dispatch(DispatchedCommand::from_cli(
                IpcCommand::Focus,
            )))
        }
        "reload" => {
            if !rest.is_empty() {
                return Err(format!("Unexpected argument for `reload`: {}", rest[0]));
            }
            Ok(CliAction::Dispatch(DispatchedCommand::from_cli(
                IpcCommand::ReloadConfig,
            )))
        }
        "mcp" => {
            if rest.is_empty() {
                return Ok(CliAction::RunMcpServer);
            }
            if rest[0] == "--http" {
                let addr = if let Some(val) = rest.get(1) {
                    val.clone()
                } else {
                    "127.0.0.1:3847".to_string()
                };
                if rest.len() > 2 {
                    return Err(format!("Unexpected argument for `mcp --http`: {}", rest[2]));
                }
                return Ok(CliAction::RunMcpHttp { addr });
            }
            if let Some(addr) = rest[0].strip_prefix("--http=") {
                if rest.len() > 1 {
                    return Err(format!("Unexpected argument for `mcp`: {}", rest[1]));
                }
                return Ok(CliAction::RunMcpHttp {
                    addr: if addr.is_empty() {
                        "127.0.0.1:3847".to_string()
                    } else {
                        addr.to_string()
                    },
                });
            }
            Err(format!("Unexpected argument for `mcp`: {}", rest[0]))
        }
        "mcp-config" => {
            if !rest.is_empty() {
                return Err(format!("Unexpected argument for `mcp-config`: {}", rest[0]));
            }
            Ok(CliAction::PrintMcpConfig)
        }
        "--safe-mode" => {
            if !rest.is_empty() {
                return Err(format!(
                    "Unexpected argument for `--safe-mode`: {}",
                    rest[0]
                ));
            }
            Ok(CliAction::LaunchGuiSafeMode)
        }
        "tab" | "new-tab" => {
            let cwd = parse_optional_cwd_flags(rest)?;
            Ok(CliAction::Dispatch(DispatchedCommand::from_cli(
                IpcCommand::NewTab { cwd },
            )))
        }
        "split" => {
            let mut direction = SplitDirection::Right;
            let mut cwd = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--right" | "-r" => direction = SplitDirection::Right,
                    "--down" | "-d" => direction = SplitDirection::Down,
                    "--direction" => {
                        i += 1;
                        let val = rest
                            .get(i)
                            .ok_or_else(|| "Missing value after `--direction`".to_string())?;
                        direction = parse_split_direction(val)?;
                    }
                    "--cwd" => {
                        i += 1;
                        let val = rest
                            .get(i)
                            .ok_or_else(|| "Missing path after `--cwd`".to_string())?;
                        cwd = Some(validate_cwd_string(val)?);
                    }
                    other => {
                        if let Some(val) = other.strip_prefix("--cwd=") {
                            cwd = Some(validate_cwd_string(val)?);
                        } else if let Some(val) = other.strip_prefix("--direction=") {
                            direction = parse_split_direction(val)?;
                        } else {
                            return Err(format!("Unknown option for `split`: {other}"));
                        }
                    }
                }
                i += 1;
            }
            Ok(CliAction::Dispatch(DispatchedCommand::from_cli(
                IpcCommand::Split { direction, cwd },
            )))
        }
        "ssh" | "connect" => {
            let mut target: Option<String> = None;
            let mut split: Option<SplitDirection> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--split" => {
                        i += 1;
                        let val = rest
                            .get(i)
                            .ok_or_else(|| "Missing direction after `--split`".to_string())?;
                        split = Some(parse_split_direction(val)?);
                    }
                    "--split-right" => split = Some(SplitDirection::Right),
                    "--split-down" => split = Some(SplitDirection::Down),
                    other => {
                        if let Some(val) = other.strip_prefix("--split=") {
                            split = Some(parse_split_direction(val)?);
                        } else if other.starts_with('-') {
                            return Err(format!("Unknown option for `ssh`: {other}"));
                        } else if target.is_none() {
                            target = Some(validate_target_string(other)?);
                        } else {
                            return Err(format!("Unexpected extra argument for `ssh`: {other}"));
                        }
                    }
                }
                i += 1;
            }
            let target = target.ok_or_else(|| {
                "Missing SSH target (example: `fjord-app ssh prod` or `fjord-app ssh user@host`)"
                    .to_string()
            })?;
            Ok(CliAction::Dispatch(DispatchedCommand::from_cli(
                IpcCommand::Ssh { target, split },
            )))
        }
        "sftp" => {
            if rest.len() != 1 {
                return Err("Expected exactly one target for `sftp` (example: `fjord-app sftp prod`)".to_string());
            }
            let target = validate_target_string(&rest[0])?;
            Ok(CliAction::Dispatch(DispatchedCommand::from_cli(
                IpcCommand::Sftp { target },
            )))
        }
        "open" => {
            if rest.len() != 1 {
                return Err("Expected a single `fjord://` URL after `open`".to_string());
            }
            let cmd = parse_fjord_url(&rest[0])?;
            Ok(CliAction::Dispatch(DispatchedCommand::from_external_url(
                cmd,
            )))
        }
        other => Err(format!(
            "Unknown command `{other}`. Run `fjord-app --help` for usage."
        )),
    }
}

fn parse_optional_cwd_flags(args: &[String]) -> Result<Option<String>, String> {
    let mut cwd = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--cwd" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "Missing path after `--cwd`".to_string())?;
                cwd = Some(validate_cwd_string(val)?);
            }
            other => {
                if let Some(val) = other.strip_prefix("--cwd=") {
                    cwd = Some(validate_cwd_string(val)?);
                } else {
                    return Err(format!("Unknown option for `tab`: {other}"));
                }
            }
        }
        i += 1;
    }
    Ok(cwd)
}

fn parse_split_direction(val: &str) -> Result<SplitDirection, String> {
    match val.trim().to_ascii_lowercase().as_str() {
        "right" | "vertical" | "v" => Ok(SplitDirection::Right),
        "down" | "horizontal" | "h" => Ok(SplitDirection::Down),
        other => Err(format!(
            "Invalid split direction `{other}` (expected `right` or `down`)"
        )),
    }
}

/// Parse a `fjord://` URL into a validated `IpcCommand`.
///
/// Supported forms:
/// - `fjord://tab[?cwd=/path]` / `fjord://new-tab[?cwd=/path]`
/// - `fjord://split[?direction=right|down&cwd=/path]`
/// - `fjord://ssh/<target>[?split=right|down]`
/// - `fjord://connect/<target>[?split=right|down]`
/// - `fjord://sftp/<target>`
/// - `fjord://focus`
pub fn parse_fjord_url(raw: &str) -> Result<IpcCommand, String> {
    let trimmed = raw.trim();
    if trimmed.len() > MAX_IPC_MESSAGE_BYTES {
        return Err("URL exceeds maximum allowed length".to_string());
    }
    let after_scheme = trimmed
        .get(..8)
        .filter(|prefix| prefix.eq_ignore_ascii_case("fjord://"))
        .map(|_| &trimmed[8..])
        .ok_or_else(|| "URL must start with `fjord://`".to_string())?;

    let (authority_and_path, query) = match after_scheme.split_once('?') {
        Some((before, q)) => (before, Some(q)),
        None => (after_scheme, None),
    };
    // Strip optional URL fragment (`#...`).
    let authority_and_path = authority_and_path
        .split_once('#')
        .map(|(before, _)| before)
        .unwrap_or(authority_and_path);
    let query = query.map(|q| q.split_once('#').map(|(before, _)| before).unwrap_or(q));

    let (action_raw, path_raw) = match authority_and_path.split_once('/') {
        Some((head, tail)) => (head, tail.trim_matches('/')),
        None => (authority_and_path, ""),
    };
    let action = action_raw.to_ascii_lowercase();
    let params = parse_query_params(query.unwrap_or(""))?;

    match action.as_str() {
        "tab" | "new-tab" => {
            let cwd = match find_param(&params, "cwd") {
                Some(v) => Some(validate_cwd_string(v)?),
                None => None,
            };
            Ok(IpcCommand::NewTab { cwd })
        }
        "split" => {
            let direction = match find_param(&params, "direction")
                .or_else(|| find_param(&params, "split"))
            {
                Some(v) => parse_split_direction(v)?,
                None => SplitDirection::Right,
            };
            let cwd = match find_param(&params, "cwd") {
                Some(v) => Some(validate_cwd_string(v)?),
                None => None,
            };
            Ok(IpcCommand::Split { direction, cwd })
        }
        "ssh" | "connect" => {
            let raw_target = if !path_raw.is_empty() {
                percent_decode(path_raw)?
            } else if let Some(t) = find_param(&params, "target").or_else(|| find_param(&params, "host")) {
                t.to_string()
            } else {
                return Err("Missing target in `fjord://ssh/<target>` URL".to_string());
            };
            let target = validate_target_string(&raw_target)?;
            let split = match find_param(&params, "split") {
                Some(v) => Some(parse_split_direction(v)?),
                None => None,
            };
            Ok(IpcCommand::Ssh { target, split })
        }
        "sftp" => {
            let raw_target = if !path_raw.is_empty() {
                percent_decode(path_raw)?
            } else if let Some(t) = find_param(&params, "target").or_else(|| find_param(&params, "host")) {
                t.to_string()
            } else {
                return Err("Missing target in `fjord://sftp/<target>` URL".to_string());
            };
            let target = validate_target_string(&raw_target)?;
            Ok(IpcCommand::Sftp { target })
        }
        "focus" => Ok(IpcCommand::Focus),
        other => Err(format!("Unsupported `fjord://` action `{other}`")),
    }
}

fn find_param<'a>(params: &'a [(String, String)], key: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

fn parse_query_params(query: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    if query.is_empty() {
        return Ok(out);
    }
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (percent_decode(k)?, percent_decode(v)?),
            None => (percent_decode(pair)?, String::new()),
        };
        out.push((k, v));
    }
    Ok(out)
}

fn percent_decode(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err("Truncated percent-encoding in URL".to_string());
                }
                let hi = hex_digit(bytes[i + 1])
                    .ok_or_else(|| "Invalid percent-encoding in URL".to_string())?;
                let lo = hex_digit(bytes[i + 2])
                    .ok_or_else(|| "Invalid percent-encoding in URL".to_string())?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| "URL contains invalid UTF-8".to_string())
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Validate an SSH/SFTP target string for length and control-character safety.
pub fn validate_target_string(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Target must not be empty".to_string());
    }
    if trimmed.len() > MAX_TARGET_LEN {
        return Err("Target exceeds maximum length".to_string());
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("Target contains disallowed control characters".to_string());
    }
    Ok(trimmed.to_string())
}

fn is_unc_or_device_path(raw: &str) -> bool {
    raw.starts_with("\\\\") || raw.starts_with("//") || raw.starts_with("/\\") || raw.starts_with("\\/")
}

/// Normalize Windows File Explorer shell `%V` / `%V\.` working directory arguments.
///
/// Handles both the recommended `"%V\."` form (`C:\\.` -> `C:\`, `C:\dir\.` -> `C:\dir`) and
/// accidental `"%V"` drive-root quoting (`C:"` -> `C:\`).
fn normalize_explorer_cwd(raw: &str) -> String {
    let mut s = raw.trim().to_string();
    // Handle Windows `CommandLineToArgvW` eating the closing quote on `"C:\"` -> `C:"`.
    if s.len() == 3
        && s.as_bytes()[0].is_ascii_alphabetic()
        && s.as_bytes()[1] == b':'
        && s.as_bytes()[2] == b'"'
    {
        return format!("{}:\\", s.as_bytes()[0] as char);
    }
    if let Some(prefix) = s.strip_suffix(r"\.") {
        if prefix.ends_with('\\') {
            s = prefix.to_string();
        } else if prefix.len() == 2
            && prefix.as_bytes()[0].is_ascii_alphabetic()
            && prefix.as_bytes()[1] == b':'
        {
            s = format!("{prefix}\\");
        } else if !prefix.is_empty() {
            s = prefix.to_string();
        }
    }
    s
}

/// Strip Windows extended-length verbatim disk prefix (`\\?\C:\...` -> `C:\...`) so shells like
/// `cmd.exe` and PowerShell receive a clean standard working directory.
#[cfg(any(windows, test))]
fn strip_windows_verbatim_disk_prefix(path: &Path) -> PathBuf {
    if let Some(s) = path.to_str()
        && let Some(rest) = s.strip_prefix(r"\\?\")
        && rest.len() >= 3
        && rest.as_bytes()[0].is_ascii_alphabetic()
        && rest.as_bytes()[1] == b':'
        && (rest.as_bytes()[2] == b'\\' || rest.as_bytes()[2] == b'/')
    {
        return PathBuf::from(rest);
    }
    path.to_path_buf()
}

/// Validate a working directory string (non-empty, bounded, no control chars or UNC/device paths).
pub fn validate_cwd_string(raw: &str) -> Result<String, String> {
    let normalized = normalize_explorer_cwd(raw);
    let trimmed = normalized.trim();
    if trimmed.is_empty() {
        return Err("Working directory must not be empty".to_string());
    }
    if trimmed.len() > MAX_CWD_LEN {
        return Err("Working directory path exceeds maximum length".to_string());
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("Working directory path contains disallowed control characters".to_string());
    }
    if is_unc_or_device_path(trimmed) {
        return Err("Refusing network UNC or device working directory path".to_string());
    }
    Ok(trimmed.to_string())
}

/// Resolve and validate an IPC-supplied `cwd` into an existing local directory `PathBuf`.
pub fn resolve_existing_cwd(raw: &str) -> Option<PathBuf> {
    let validated = validate_cwd_string(raw).ok()?;
    let expanded = if let Some(rest) = validated.strip_prefix("~/") {
        dirs::home_dir()?.join(rest)
    } else if validated == "~" {
        dirs::home_dir()?
    } else {
        PathBuf::from(&validated)
    };
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        if let Some(Component::Prefix(prefix)) = expanded.components().next()
            && !matches!(prefix.kind(), Prefix::Disk(_))
        {
            return None;
        }
    }
    let canonical = std::fs::canonicalize(&expanded).ok()?;
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        match canonical.components().next() {
            Some(Component::Prefix(prefix))
                if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)) => {}
            _ => return None,
        }
    }
    if canonical.is_dir() {
        #[cfg(windows)]
        {
            Some(strip_windows_verbatim_disk_prefix(&canonical))
        }
        #[cfg(not(windows))]
        {
            Some(canonical)
        }
    } else {
        None
    }
}

fn validate_command(cmd: &IpcCommand) -> Result<(), String> {
    match cmd {
        IpcCommand::NewTab { cwd }
        | IpcCommand::Split { cwd, .. }
        | IpcCommand::McpCreateTab { cwd }
        | IpcCommand::McpSplitPane { cwd, .. } => {
            if let Some(dir) = cwd {
                validate_cwd_string(dir)?;
            }
        }
        IpcCommand::Ssh { target, .. } | IpcCommand::Sftp { target } => {
            validate_target_string(target)?;
        }
        IpcCommand::McpFocusPane { pane_id } => {
            uuid::Uuid::parse_str(pane_id.trim())
                .map_err(|_| "Invalid `pane_id` UUID".to_string())?;
        }
        IpcCommand::McpReadPane { pane_id, max_lines } => {
            if let Some(id) = pane_id {
                uuid::Uuid::parse_str(id.trim())
                    .map_err(|_| "Invalid `pane_id` UUID".to_string())?;
            }
            if let Some(n) = max_lines
                && (*n == 0 || *n > 500)
            {
                return Err("`max_lines` must be between 1 and 500".to_string());
            }
        }
        IpcCommand::McpSendInput { pane_id, text, .. } => {
            if let Some(id) = pane_id {
                uuid::Uuid::parse_str(id.trim())
                    .map_err(|_| "Invalid `pane_id` UUID".to_string())?;
            }
            if text.len() > MAX_MCP_INPUT_BYTES {
                return Err(format!(
                    "`text` exceeds {MAX_MCP_INPUT_BYTES} byte limit"
                ));
            }
            if text.contains('\0') {
                return Err("`text` must not contain NUL bytes".to_string());
            }
        }
        IpcCommand::Focus | IpcCommand::ReloadConfig | IpcCommand::McpListWorkspace => {}
    }
    Ok(())
}

/// Private per-user directory for Fjord's IPC runtime files.
pub fn ipc_runtime_dir() -> Result<PathBuf, String> {
    #[cfg(unix)]
    {
        if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR")
            && !xdg.is_empty()
        {
            let candidate = PathBuf::from(xdg).join("fjord");
            if candidate.join("control.sock").as_os_str().len() <= 96 {
                return Ok(candidate);
            }
        }
        if let Some(base) = dirs::data_local_dir().or_else(dirs::config_dir) {
            let candidate = base.join("Fjord").join("run");
            if candidate.join("control.sock").as_os_str().len() <= 96 {
                return Ok(candidate);
            }
        }
        #[allow(unsafe_code)]
        // SAFETY: `geteuid()` is a standard POSIX syscall with no preconditions or pointer args.
        let uid = unsafe { libc::geteuid() };
        Ok(PathBuf::from(format!("/tmp/fjord-{uid}")))
    }
    #[cfg(not(unix))]
    {
        let base = dirs::data_local_dir()
            .or_else(dirs::config_dir)
            .ok_or_else(|| "Unable to determine local user data directory".to_string())?;
        Ok(base.join("Fjord").join("run"))
    }
}

/// Guard representing an active local IPC listener; cleans up its endpoint on drop.
pub struct IpcServerHandle {
    cleanup_path: PathBuf,
}

impl Drop for IpcServerHandle {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.cleanup_path);
    }
}

// ---------------------------------------------------------------------------
// Unix / macOS implementation: User-private Unix domain socket + peer UID check
// ---------------------------------------------------------------------------

#[cfg(unix)]
mod platform {
    use super::*;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};

    pub fn socket_path(dir: &Path) -> PathBuf {
        dir.join("control.sock")
    }

    #[allow(unsafe_code)]
    fn ensure_private_dir(dir: &Path) -> Result<(), String> {
        use std::os::unix::fs::DirBuilderExt;
        // SAFETY: `geteuid()` is a standard POSIX syscall with no preconditions or pointer args.
        let current_uid = unsafe { libc::geteuid() };
        if std::fs::symlink_metadata(dir).is_err() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| format!("Failed to create IPC runtime directory: {e}"))?;
        }
        let meta = std::fs::symlink_metadata(dir)
            .map_err(|e| format!("Failed to inspect IPC runtime directory: {e}"))?;
        if meta.file_type().is_symlink() {
            return Err("Refusing to use symlinked IPC runtime directory".to_string());
        }
        if !meta.is_dir() {
            return Err("IPC runtime path exists and is not a directory".to_string());
        }
        if meta.uid() != current_uid {
            return Err("Refusing to use IPC runtime directory owned by another user".to_string());
        }
        if (meta.mode() & 0o077) != 0 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("Failed to set 0700 permissions on IPC directory: {e}"))?;
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn verify_peer_same_user(stream: &UnixStream) -> Result<(), String> {
        // SAFETY: `geteuid()` / `getpeereid()` / `getsockopt(SO_PEERCRED)` operate on the live
        // `UnixStream` file descriptor and stack-allocated output buffers of matching size.
        let current_uid = unsafe { libc::geteuid() };
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        {
            let mut peer_uid: libc::uid_t = 0;
            let mut peer_gid: libc::gid_t = 0;
            let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut peer_uid, &mut peer_gid) };
            if rc != 0 {
                return Err("Failed to query Unix socket peer credentials".to_string());
            }
            if peer_uid != current_uid {
                return Err("Rejected IPC connection from different OS user".to_string());
            }
            Ok(())
        }
        #[cfg(target_os = "linux")]
        {
            let mut cred = libc::ucred {
                pid: 0,
                uid: u32::MAX,
                gid: u32::MAX,
            };
            let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    (&mut cred as *mut libc::ucred).cast(),
                    &mut len,
                )
            };
            if rc != 0 || len as usize != std::mem::size_of::<libc::ucred>() {
                return Err("Failed to query SO_PEERCRED on Unix socket".to_string());
            }
            if cred.uid != current_uid {
                return Err("Rejected IPC connection from different OS user".to_string());
            }
            Ok(())
        }
        #[cfg(not(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly",
            target_os = "linux"
        )))]
        {
            let _ = (stream, current_uid);
            Err("Unix peer credential verification is unsupported on this OS".to_string())
        }
    }

    pub fn start_server_in(
        dir: &Path,
        tx: async_channel::Sender<IpcEnvelope>,
    ) -> Result<IpcServerHandle, String> {
        ensure_private_dir(dir)?;
        let sock_path = socket_path(dir);

        if let Ok(meta) = std::fs::symlink_metadata(&sock_path) {
            if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                return Err("Refusing to overwrite non-socket file at IPC socket path".to_string());
            }
            // If an existing Fjord instance is actively listening, do not hijack its socket.
            if UnixStream::connect(&sock_path).is_ok() {
                return Err("Another Fjord IPC server is already active".to_string());
            }
            std::fs::remove_file(&sock_path)
                .map_err(|e| format!("Failed to remove stale IPC socket: {e}"))?;
        }

        let listener = UnixListener::bind(&sock_path)
            .map_err(|e| format!("Failed to bind IPC Unix socket: {e}"))?;
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("Failed to set 0600 permissions on IPC socket: {e}"))?;

        info!("Started local IPC control socket");

        std::thread::Builder::new()
            .name("fjord-ipc-server".to_string())
            .spawn(move || {
                let active_conns = Arc::new(AtomicUsize::new(0));
                for incoming in listener.incoming() {
                    let mut stream = match incoming {
                        Ok(s) => s,
                        Err(err) => {
                            debug!("IPC accept error: {err}");
                            continue;
                        }
                    };
                    if active_conns.fetch_add(1, Ordering::AcqRel) >= 4 {
                        active_conns.fetch_sub(1, Ordering::AcqRel);
                        drop(stream);
                        continue;
                    }
                    let tx = tx.clone();
                    let guard = ConnSlotGuard(Arc::clone(&active_conns));
                    if std::thread::Builder::new()
                        .name("fjord-ipc-conn".to_string())
                        .spawn(move || {
                            let _guard = guard;
                            let _ = stream.set_read_timeout(Some(IPC_IO_TIMEOUT));
                            let _ = stream.set_write_timeout(Some(IPC_IO_TIMEOUT));

                            if let Err(err) = verify_peer_same_user(&stream) {
                                warn!("IPC auth rejected: {err}");
                            } else {
                                let response = handle_stream(&stream, None, &tx);
                                if let Ok(json) = serde_json::to_string(&response) {
                                    let _ = writeln!(stream, "{json}");
                                    let _ = stream.flush();
                                }
                            }
                        })
                        .is_err()
                    {
                        debug!("Failed to spawn IPC connection handler thread");
                    }
                }
            })
            .map_err(|e| format!("Failed to spawn IPC listener thread: {e}"))?;

        Ok(IpcServerHandle {
            cleanup_path: sock_path,
        })
    }

    #[allow(unsafe_code)]
    pub fn send_query_in(
        dir: &Path,
        dispatched: &DispatchedCommand,
    ) -> Result<Option<Option<serde_json::Value>>, String> {
        // SAFETY: `geteuid()` is a standard POSIX syscall with no preconditions or pointer args.
        let current_uid = unsafe { libc::geteuid() };
        let dir_meta = match std::fs::symlink_metadata(dir) {
            Ok(m) => m,
            Err(_) => return Ok(None),
        };
        if dir_meta.file_type().is_symlink()
            || !dir_meta.is_dir()
            || dir_meta.uid() != current_uid
        {
            return Err("Refusing to connect via untrusted IPC runtime directory".to_string());
        }

        let sock_path = socket_path(dir);
        let meta = match std::fs::symlink_metadata(&sock_path) {
            Ok(m) => m,
            Err(_) => return Ok(None),
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
            return Err("Refusing to connect to non-socket IPC path".to_string());
        }
        if meta.uid() != current_uid {
            return Err("Refusing to connect to IPC socket owned by another user".to_string());
        }

        let mut stream = match UnixStream::connect(&sock_path) {
            Ok(s) => s,
            Err(_) => return Ok(None),
        };
        verify_peer_same_user(&stream)?;
        let _ = stream.set_read_timeout(Some(IPC_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IPC_IO_TIMEOUT));

        let req = IpcRequest {
            token: None,
            origin: dispatched.origin,
            command: dispatched.command.clone(),
        };
        let payload = serde_json::to_string(&req)
            .map_err(|e| format!("Failed to serialize IPC request: {e}"))?;
        writeln!(stream, "{payload}")
            .and_then(|()| stream.flush())
            .map_err(|e| format!("Failed to send IPC request: {e}"))?;

        read_ipc_response(&stream).map(Some)
    }

    pub fn send_command_in(dir: &Path, dispatched: &DispatchedCommand) -> Result<bool, String> {
        Ok(send_query_in(dir, dispatched)?.is_some())
    }
}

// ---------------------------------------------------------------------------
// Windows / non-Unix implementation: Loopback TCP + 256-bit random token file
// ---------------------------------------------------------------------------

#[cfg(not(unix))]
mod platform {
    use super::*;
    use std::net::{SocketAddr, TcpListener, TcpStream};

    #[derive(Debug, Serialize, Deserialize)]
    struct EndpointDescriptor {
        port: u16,
        token: String,
        #[allow(dead_code)]
        pid: u32,
    }

    pub fn descriptor_path(dir: &Path) -> PathBuf {
        dir.join("control.json")
    }

    fn generate_token() -> Result<String, String> {
        use std::fmt::Write as _;
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).map_err(|e| format!("Failed to generate IPC token: {e}"))?;
        let mut hex = String::with_capacity(64);
        for b in raw {
            let _ = write!(hex, "{b:02x}");
        }
        Ok(hex)
    }

    fn compute_ipc_mac(token: &str, client_nonce: &str, server_nonce: &str) -> String {
        use sha2::{Digest, Sha256};
        use std::fmt::Write as _;
        let mut h = Sha256::new();
        h.update(b"fjord-ipc-auth-v1\0");
        h.update(token.as_bytes());
        h.update(b"\0");
        h.update(client_nonce.as_bytes());
        h.update(b"\0");
        h.update(server_nonce.as_bytes());
        let digest = h.finalize();
        let mut hex = String::with_capacity(64);
        for b in digest {
            let _ = write!(hex, "{b:02x}");
        }
        hex
    }

    /// Perform mutual challenge-response server authentication over loopback TCP so a rogue
    /// local process squatting on a stale port can never receive `IpcRequest` or block startup.
    fn authenticate_server_handshake(stream: &mut TcpStream, token: &str) -> Result<(), String> {
        let client_nonce = generate_token()?;
        writeln!(stream, "HELLO {client_nonce}")
            .and_then(|()| stream.flush())
            .map_err(|e| format!("IPC handshake write failed: {e}"))?;

        let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
        let mut line = String::new();
        let n = reader
            .by_ref()
            .take(512)
            .read_line(&mut line)
            .map_err(|e| format!("IPC handshake read failed: {e}"))?;
        if n == 0 {
            return Err("IPC peer closed connection during handshake".to_string());
        }
        let mut parts = line.split_whitespace();
        if parts.next() != Some("AUTH") {
            return Err("IPC peer failed mutual authentication banner".to_string());
        }
        let Some(server_nonce) = parts.next() else {
            return Err("IPC peer omitted server nonce".to_string());
        };
        let Some(server_mac) = parts.next() else {
            return Err("IPC peer omitted server MAC".to_string());
        };
        if server_nonce.len() < 32 {
            return Err("IPC peer server nonce too short".to_string());
        }
        let expected = compute_ipc_mac(token, &client_nonce, server_nonce);
        if !ct_eq(server_mac.as_bytes(), expected.as_bytes()) {
            return Err("IPC server failed token authentication (stale/hijacked port)".to_string());
        }
        Ok(())
    }

    fn answer_client_handshake(stream: &mut TcpStream, token: &str) -> Result<bool, String> {
        let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
        let mut line = String::new();
        let n = reader
            .by_ref()
            .take(512)
            .read_line(&mut line)
            .map_err(|e| format!("IPC client hello read failed: {e}"))?;
        if n == 0 {
            return Err("EOF before IPC hello".to_string());
        }
        let trimmed = line.trim();
        let (is_probe, client_nonce) = if let Some(rest) = trimmed.strip_prefix("PROBE ") {
            (true, rest.trim())
        } else if let Some(rest) = trimmed.strip_prefix("HELLO ") {
            (false, rest.trim())
        } else {
            return Err("Invalid IPC handshake prefix".to_string());
        };
        if client_nonce.len() < 32 || client_nonce.len() > 128 {
            return Err("Invalid IPC client nonce length".to_string());
        }
        let server_nonce = generate_token()?;
        let mac = compute_ipc_mac(token, client_nonce, &server_nonce);
        writeln!(stream, "AUTH {server_nonce} {mac}")
            .and_then(|()| stream.flush())
            .map_err(|e| format!("IPC handshake reply failed: {e}"))?;
        Ok(is_probe)
    }

    pub fn start_server_in(
        dir: &Path,
        tx: async_channel::Sender<IpcEnvelope>,
    ) -> Result<IpcServerHandle, String> {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("Failed to create IPC runtime directory: {e}"))?;
        let desc_path = descriptor_path(dir);

        // Only treat an existing descriptor as live if the listener proves knowledge of
        // `existing.token` via challenge-response (prevents stale-port squatting takeover).
        if let Ok(existing) = read_descriptor(&desc_path) {
            let addr = SocketAddr::from(([127, 0, 0, 1], existing.port));
            if let Ok(mut probe) = TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
                let _ = probe.set_read_timeout(Some(Duration::from_millis(300)));
                let _ = probe.set_write_timeout(Some(Duration::from_millis(300)));
                if let Ok(nonce) = generate_token()
                    && writeln!(probe, "PROBE {nonce}").is_ok()
                    && probe.flush().is_ok()
                {
                    let reader = BufReader::new(&probe);
                    let mut line = String::new();
                    if reader.take(512).read_line(&mut line).is_ok() {
                        let mut parts = line.split_whitespace();
                        if parts.next() == Some("AUTH")
                            && let (Some(sn), Some(mac)) = (parts.next(), parts.next())
                            && sn.len() >= 32
                            && ct_eq(
                                mac.as_bytes(),
                                compute_ipc_mac(&existing.token, &nonce, sn).as_bytes(),
                            )
                        {
                            return Err("Another Fjord IPC server is already active".to_string());
                        }
                    }
                }
            }
        }

        let listener = TcpListener::bind(("127.0.0.1", 0))
            .map_err(|e| format!("Failed to bind local IPC listener: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("Failed to inspect IPC listener address: {e}"))?
            .port();
        let token = generate_token()?;

        let desc = EndpointDescriptor {
            port,
            token: token.clone(),
            pid: std::process::id(),
        };
        let encoded = serde_json::to_string(&desc)
            .map_err(|e| format!("Failed to serialize IPC descriptor: {e}"))?;
        let tmp_desc = dir.join(format!(".control.{}.tmp", uuid::Uuid::new_v4()));
        std::fs::write(&tmp_desc, &encoded)
            .map_err(|e| format!("Failed to write IPC descriptor temp file: {e}"))?;
        if let Err(err) = std::fs::rename(&tmp_desc, &desc_path) {
            let _ = std::fs::remove_file(&tmp_desc);
            return Err(format!("Failed to install IPC descriptor: {err}"));
        }

        info!(port, "Started local authenticated IPC loopback listener");

        std::thread::Builder::new()
            .name("fjord-ipc-server".to_string())
            .spawn(move || {
                let active_conns = Arc::new(AtomicUsize::new(0));
                for incoming in listener.incoming() {
                    let mut stream = match incoming {
                        Ok(s) => s,
                        Err(err) => {
                            debug!("IPC accept error: {err}");
                            continue;
                        }
                    };
                    if active_conns.fetch_add(1, Ordering::AcqRel) >= 4 {
                        active_conns.fetch_sub(1, Ordering::AcqRel);
                        drop(stream);
                        continue;
                    }
                    let token = token.clone();
                    let tx = tx.clone();
                    let guard = ConnSlotGuard(Arc::clone(&active_conns));
                    if std::thread::Builder::new()
                        .name("fjord-ipc-conn".to_string())
                        .spawn(move || {
                            let _guard = guard;
                            let _ = stream.set_read_timeout(Some(IPC_IO_TIMEOUT));
                            let _ = stream.set_write_timeout(Some(IPC_IO_TIMEOUT));

                            match answer_client_handshake(&mut stream, &token) {
                                Ok(true) => return, // Liveness probe completed.
                                Ok(false) => {}
                                Err(err) => {
                                    debug!("IPC handshake rejected: {err}");
                                    return;
                                }
                            }

                            let response = handle_stream(&stream, Some(&token), &tx);
                            if let Ok(json) = serde_json::to_string(&response) {
                                let _ = writeln!(stream, "{json}");
                                let _ = stream.flush();
                            }
                        })
                        .is_err()
                    {
                        debug!("Failed to spawn IPC connection handler thread");
                    }
                }
            })
            .map_err(|e| format!("Failed to spawn IPC listener thread: {e}"))?;

        Ok(IpcServerHandle {
            cleanup_path: desc_path,
        })
    }

    fn read_descriptor(path: &Path) -> Result<EndpointDescriptor, String> {
        let bytes = fjord_vault::read_bounded_regular_file(path, 4096).map_err(|e| e.to_string())?;
        serde_json::from_slice(&bytes).map_err(|e| e.to_string())
    }

    pub fn send_query_in(
        dir: &Path,
        dispatched: &DispatchedCommand,
    ) -> Result<Option<Option<serde_json::Value>>, String> {
        let desc_path = descriptor_path(dir);
        let desc = match read_descriptor(&desc_path) {
            Ok(d) => d,
            Err(_) => return Ok(None),
        };
        let addr = SocketAddr::from(([127, 0, 0, 1], desc.port));
        let mut stream = match TcpStream::connect_timeout(&addr, IPC_IO_TIMEOUT) {
            Ok(s) => s,
            Err(_) => return Ok(None),
        };
        let _ = stream.set_read_timeout(Some(IPC_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IPC_IO_TIMEOUT));

        // Authenticate the server BEFORE sending `IpcRequest` (prevents leaking token/targets to squatters).
        if authenticate_server_handshake(&mut stream, &desc.token).is_err() {
            return Ok(None);
        }

        let req = IpcRequest {
            token: Some(desc.token),
            origin: dispatched.origin,
            command: dispatched.command.clone(),
        };
        let payload = serde_json::to_string(&req)
            .map_err(|e| format!("Failed to serialize IPC request: {e}"))?;
        writeln!(stream, "{payload}")
            .and_then(|()| stream.flush())
            .map_err(|e| format!("Failed to send IPC request: {e}"))?;

        read_ipc_response(&stream).map(Some)
    }

    pub fn send_command_in(dir: &Path, dispatched: &DispatchedCommand) -> Result<bool, String> {
        Ok(send_query_in(dir, dispatched)?.is_some())
    }
}

struct ConnSlotGuard(Arc<AtomicUsize>);

impl Drop for ConnSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn handle_stream<R: Read>(
    mut stream: R,
    expected_token: Option<&str>,
    tx: &async_channel::Sender<IpcEnvelope>,
) -> IpcResponse {
    let err_resp = |msg: String| IpcResponse {
        ok: false,
        error: Some(msg),
        data: None,
    };
    // Enforce an overall wall-clock deadline (not just per-read timeout) to block Slowloris drip attacks.
    let deadline = Instant::now() + IPC_IO_TIMEOUT;
    let mut raw = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    loop {
        if Instant::now() > deadline {
            return err_resp("IPC request timed out".to_string());
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if raw.len() > MAX_IPC_MESSAGE_BYTES {
                    return err_resp("IPC request exceeds size limit".to_string());
                }
                if raw.contains(&b'\n') {
                    break;
                }
            }
            Err(err) => {
                return err_resp(format!("Failed to read IPC request: {err}"));
            }
        }
    }
    if raw.is_empty() {
        return err_resp("Empty IPC request".to_string());
    }
    let line = match std::str::from_utf8(&raw) {
        Ok(s) => s,
        Err(_) => return err_resp("IPC request is not valid UTF-8".to_string()),
    };

    let req: IpcRequest = match serde_json::from_str(line.trim()) {
        Ok(r) => r,
        Err(err) => return err_resp(format!("Invalid IPC request: {err}")),
    };

    if let Some(expected) = expected_token {
        let valid = req
            .token
            .as_deref()
            .is_some_and(|provided| ct_eq(provided.as_bytes(), expected.as_bytes()));
        if !valid {
            return err_resp("Unauthorized IPC request".to_string());
        }
    }

    if let Err(err) = validate_command(&req.command) {
        return err_resp(err);
    }

    if req.command.expects_reply() {
        if req.origin != CommandOrigin::Cli {
            return err_resp(
                "MCP session commands are only allowed from local CLI/MCP".to_string(),
            );
        }
        let (rtx, rrx) = std::sync::mpsc::sync_channel(1);
        let env = IpcEnvelope {
            dispatched: DispatchedCommand {
                origin: req.origin,
                command: req.command,
            },
            reply: Some(rtx),
        };
        match tx.try_send(env) {
            Ok(()) => match rrx.recv_timeout(Duration::from_millis(1800)) {
                Ok(Ok(data)) => IpcResponse {
                    ok: true,
                    error: None,
                    data: Some(data),
                },
                Ok(Err(err)) => err_resp(err),
                Err(_) => err_resp("Timed out waiting for Fjord window response".to_string()),
            },
            Err(async_channel::TrySendError::Full(_)) => {
                err_resp("IPC command queue is busy".to_string())
            }
            Err(async_channel::TrySendError::Closed(_)) => {
                err_resp("Fjord window is closing".to_string())
            }
        }
    } else {
        match tx.try_send(IpcEnvelope::fire_and_forget(DispatchedCommand {
            origin: req.origin,
            command: req.command,
        })) {
            Ok(()) => IpcResponse {
                ok: true,
                error: None,
                data: None,
            },
            Err(async_channel::TrySendError::Full(_)) => {
                err_resp("IPC command queue is busy".to_string())
            }
            Err(async_channel::TrySendError::Closed(_)) => {
                err_resp("Fjord window is closing".to_string())
            }
        }
    }
}

fn read_ipc_response<R: Read>(stream: R) -> Result<Option<serde_json::Value>, String> {
    let mut reader = BufReader::new(stream.take((MAX_IPC_RESPONSE_BYTES + 1) as u64));
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|e| format!("Failed to read IPC response: {e}"))?;
    let resp: IpcResponse = serde_json::from_str(line.trim())
        .map_err(|e| format!("Invalid IPC response from running instance: {e}"))?;
    if resp.ok {
        Ok(resp.data)
    } else {
        Err(resp
            .error
            .unwrap_or_else(|| "Running Fjord instance rejected command".to_string()))
    }
}

/// Start the local IPC server in Fjord's default user runtime directory.
pub fn start_ipc_server(
    tx: async_channel::Sender<IpcEnvelope>,
) -> Result<IpcServerHandle, String> {
    let dir = ipc_runtime_dir()?;
    platform::start_server_in(&dir, tx)
}

/// Send a command to an already-running Fjord instance.
///
/// Returns `Ok(true)` if delivered to a live instance, `Ok(false)` if no instance is running,
/// or `Err(...)` if the command was rejected or transport failed.
pub fn send_ipc_command(dispatched: &DispatchedCommand) -> Result<bool, String> {
    validate_command(&dispatched.command)?;
    let dir = ipc_runtime_dir()?;
    platform::send_command_in(&dir, dispatched)
}

/// Send a request/response query command to an already-running Fjord instance.
///
/// Returns `Ok(Some(data))` if answered by a live instance, `Ok(None)` if no instance is running,
/// or `Err(...)` if rejected or timed out.
pub fn send_ipc_query(dispatched: &DispatchedCommand) -> Result<Option<serde_json::Value>, String> {
    validate_command(&dispatched.command)?;
    let dir = ipc_runtime_dir()?;
    Ok(platform::send_query_in(&dir, dispatched)?.flatten())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cli_subcommands_and_flags() {
        assert_eq!(parse_cli_args(Vec::<&str>::new()).unwrap(), CliAction::LaunchGui);
        assert_eq!(parse_cli_args(["-psn_0_9999"]).unwrap(), CliAction::LaunchGui);
        assert_eq!(parse_cli_args(["--help"]).unwrap(), CliAction::ShowHelp);
        assert_eq!(parse_cli_args(["--version"]).unwrap(), CliAction::ShowVersion);
        assert_eq!(parse_cli_args(["--safe-mode"]).unwrap(), CliAction::LaunchGuiSafeMode);
        assert_eq!(parse_cli_args(["mcp"]).unwrap(), CliAction::RunMcpServer);
        assert_eq!(parse_cli_args(["mcp-config"]).unwrap(), CliAction::PrintMcpConfig);

        assert_eq!(
            parse_cli_args(["tab", "--cwd", "/tmp"]).unwrap(),
            CliAction::Dispatch(DispatchedCommand::from_cli(IpcCommand::NewTab {
                cwd: Some("/tmp".to_string())
            }))
        );
        assert_eq!(
            parse_cli_args(["split", "--down", "--cwd=/var/tmp"]).unwrap(),
            CliAction::Dispatch(DispatchedCommand::from_cli(IpcCommand::Split {
                direction: SplitDirection::Down,
                cwd: Some("/var/tmp".to_string()),
            }))
        );
        assert_eq!(
            parse_cli_args(["ssh", "prod-web", "--split", "right"]).unwrap(),
            CliAction::Dispatch(DispatchedCommand::from_cli(IpcCommand::Ssh {
                target: "prod-web".to_string(),
                split: Some(SplitDirection::Right),
            }))
        );
        assert_eq!(
            parse_cli_args(["sftp", "root@10.0.0.5:2222"]).unwrap(),
            CliAction::Dispatch(DispatchedCommand::from_cli(IpcCommand::Sftp {
                target: "root@10.0.0.5:2222".to_string(),
            }))
        );
        assert_eq!(
            parse_cli_args(["focus"]).unwrap(),
            CliAction::Dispatch(DispatchedCommand::from_cli(IpcCommand::Focus))
        );
        assert_eq!(
            parse_cli_args(["fjord://ssh/prod?split=down"]).unwrap(),
            CliAction::Dispatch(DispatchedCommand::from_external_url(IpcCommand::Ssh {
                target: "prod".to_string(),
                split: Some(SplitDirection::Down),
            }))
        );
    }

    #[test]
    fn parses_fjord_urls_and_rejects_invalid_or_malicious_inputs() {
        assert_eq!(
            parse_fjord_url("fjord://tab?cwd=%2Ftmp%2Fmy%20dir").unwrap(),
            IpcCommand::NewTab {
                cwd: Some("/tmp/my dir".to_string()),
            }
        );
        assert_eq!(
            parse_fjord_url("fjord://connect/root%4010.0.0.5%3A2222?split=right").unwrap(),
            IpcCommand::Ssh {
                target: "root@10.0.0.5:2222".to_string(),
                split: Some(SplitDirection::Right),
            }
        );
        assert_eq!(
            parse_fjord_url("fjord://split?direction=down").unwrap(),
            IpcCommand::Split {
                direction: SplitDirection::Down,
                cwd: None,
            }
        );
        assert_eq!(
            parse_fjord_url("fjord://sftp/prod").unwrap(),
            IpcCommand::Sftp {
                target: "prod".to_string(),
            }
        );
        assert_eq!(
            parse_fjord_url("fjord://focus").unwrap(),
            IpcCommand::Focus
        );

        // Unsupported / arbitrary-command-style schemes must be rejected.
        assert!(parse_fjord_url("fjord://exec/rm%20-rf").is_err());
        assert!(parse_fjord_url("https://example.com").is_err());
        assert!(parse_fjord_url("fjord://ssh/bad%00host").is_err());
        assert!(parse_fjord_url("fjord://ssh/bad%0Ahost").is_err());
        assert!(parse_fjord_url("fjord://ssh/").is_err());
        assert!(parse_fjord_url("fjord://tab?cwd=%5C%5Cattacker.example%5Cshare").is_err());
        assert!(validate_cwd_string("//attacker.example/share").is_err());
        assert_eq!(validate_cwd_string(r"C:\\.").unwrap(), r"C:\");
        assert_eq!(
            validate_cwd_string(r"C:\Users\Alex\My Projects\.").unwrap(),
            r"C:\Users\Alex\My Projects"
        );
        assert_eq!(validate_cwd_string("C:\"").unwrap(), r"C:\");
        assert_eq!(
            strip_windows_verbatim_disk_prefix(Path::new(r"\\?\C:\Users\Alex")),
            PathBuf::from(r"C:\Users\Alex")
        );
        assert_eq!(
            strip_windows_verbatim_disk_prefix(Path::new(r"\\?\UNC\server\share")),
            PathBuf::from(r"\\?\UNC\server\share")
        );
    }

    #[test]
    fn roundtrips_local_ipc_server_and_client() {
        let short_id = &uuid::Uuid::new_v4().simple().to_string()[..8];
        let dir = if cfg!(unix) {
            PathBuf::from(format!("/tmp/fjord-ipc-{short_id}"))
        } else {
            std::env::temp_dir().join(format!("fjord-ipc-{short_id}"))
        };
        let (tx, rx) = async_channel::bounded(8);
        let _server = platform::start_server_in(&dir, tx).expect("start ipc server");

        let cmd = DispatchedCommand::from_external_url(IpcCommand::Ssh {
            target: "root@10.0.0.5".to_string(),
            split: Some(SplitDirection::Right),
        });
        let sent = platform::send_command_in(&dir, &cmd).expect("send ipc command");
        assert!(sent);

        let received = rx.recv_blocking().expect("receive ipc command");
        assert_eq!(received.dispatched, cmd);

        drop(_server);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
