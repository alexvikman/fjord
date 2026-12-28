//! Fail-closed security policy engine for Fjord's MCP server.
//!
//! Responsibilities:
//! - Classify commands into `SafeReadOnly` vs `RequiresApproval` using strict per-command
//!   **flag allowlists** and a shell-agnostic safe-character subset (safe across POSIX `sh`/`bash`/
//!   `zsh`, `fish`, `csh`, and Windows `cmd.exe`/PowerShell).
//! - Normalize paths lexically (`//`, `.`, `..`) and canonically before sensitive-path matching
//!   and hard-denying Fjord's internal directories (case-insensitively on macOS/Windows).
//! - Format commands AND file diff lines for approval display with full fidelity (preserving
//!   newlines and making control/hidden Unicode characters explicitly visible).
//! - Sanitize multiline untrusted MCP output while preserving `\n` and `\t`.
//! - Compute clean unified diffs for `propose_file_edit`.

use std::path::{Component, Path, PathBuf};

/// Constant POSIX `sh` script used for atomic, symlink-refusing privileged file installation.
///
/// Receives `$1 = staged_tmp_file`, `$2 = target_dst_path`, `$3 = random_suffix`.
/// Immediately closes stdin (`exec </dev/null`) so even on narrow `NOPASSWD` hosts no password
/// bytes can ever be consumed, refuses symlink targets as `root` (closing TOCTOU), creates a
/// private (`umask 077`) staging sibling in the destination directory, copies existing
/// mode/ownership if `$2` exists (otherwise enforces `0600`), and atomically replaces `$2` via
/// `mv -f`.
pub const SUDO_ATOMIC_INSTALL_SCRIPT: &str = "\
exec </dev/null; \
if [ -L \"$2\" ]; then echo 'Refusing symlink target' >&2; exit 42; fi; \
dir=$(dirname -- \"$2\"); \
stage=\"$dir/.fjord-sudo-$3.tmp\"; \
(umask 077 && cat -- \"$1\" > \"$stage\") || { rm -f -- \"$stage\"; exit 1; }; \
if [ -e \"$2\" ]; then \
  chmod --reference=\"$2\" \"$stage\" 2>/dev/null || chmod \"$(stat -c '%a' \"$2\" 2>/dev/null || stat -f '%Lp' \"$2\" 2>/dev/null)\" \"$stage\" 2>/dev/null || true; \
  chown --reference=\"$2\" \"$stage\" 2>/dev/null || chown \"$(stat -c '%u:%g' \"$2\" 2>/dev/null || stat -f '%u:%g' \"$2\" 2>/dev/null)\" \"$stage\" 2>/dev/null || true; \
else \
  chmod 0600 \"$stage\"; \
fi; \
mv -f -- \"$stage\" \"$2\" || { rm -f -- \"$stage\"; exit 1; }";

/// Classification outcome for a requested MCP action before execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyVerdict {
    /// Eligible for auto-approval ONLY if both the global config and this specific shared session
    /// have opted into read-only auto-approval.
    SafeReadOnly,
    /// Must always prompt the user interactively in Fjord's native UI.
    RequiresApproval { reason: String },
    /// Permanently blocked regardless of user/session settings (e.g. Fjord's own vault/config).
    HardDenied { reason: String },
}

/// Protected local directories that local MCP tools may never read or write.
#[derive(Debug, Clone, Default)]
pub struct LocalProtectedPaths {
    pub protected_roots: Vec<PathBuf>,
}

impl LocalProtectedPaths {
    pub fn from_dirs(dirs: impl IntoIterator<Item = PathBuf>) -> Self {
        let mut roots = Vec::new();
        for dir in dirs {
            if let Ok(canon) = std::fs::canonicalize(&dir) {
                roots.push(canon);
            }
            roots.push(normalize_lexical_path(&dir));
        }
        Self {
            protected_roots: roots,
        }
    }

    /// Returns `Some(reason)` if `candidate` resolves inside any Fjord-protected directory.
    /// Compares case-insensitively on macOS/Windows and strips Windows `\\?\` verbatim prefixes.
    pub fn check_denied(&self, candidate: &Path) -> Option<String> {
        let lex = normalize_lexical_path(candidate);
        let canon = canonicalize_best_effort(candidate);
        for root in &self.protected_roots {
            if path_is_within(&lex, root) || path_is_within(&canon, root) {
                return Some(format!(
                    "Access to Fjord's protected internal directory ({}) is denied for MCP",
                    root.display()
                ));
            }
        }
        None
    }
}

fn strip_verbatim_prefix(raw: &str) -> &str {
    raw.strip_prefix(r"\\?\UNC\")
        .or_else(|| raw.strip_prefix(r"\\?\"))
        .or_else(|| raw.strip_prefix(r"\\.\"))
        .unwrap_or(raw)
}

fn path_is_within(candidate: &Path, root: &Path) -> bool {
    if candidate.starts_with(root) {
        return true;
    }
    let c_raw = candidate.to_string_lossy();
    let r_raw = root.to_string_lossy();
    let c_norm = strip_verbatim_prefix(&c_raw).replace('\\', "/");
    let r_norm = strip_verbatim_prefix(&r_raw)
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_string();
    if r_norm.is_empty() {
        return false;
    }
    #[cfg(any(target_os = "macos", windows))]
    {
        let c_low = c_norm.to_ascii_lowercase();
        let r_low = r_norm.to_ascii_lowercase();
        c_low == r_low || c_low.starts_with(&format!("{r_low}/"))
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        c_norm == r_norm || c_norm.starts_with(&format!("{r_norm}/"))
    }
}

/// Normalize `.` and `..` lexically without requiring the target file to exist.
pub fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Normalize a POSIX/generic path string lexically: collapse repeated `/` and resolve `.` / `..`.
pub fn normalize_posix_path_str(raw: &str) -> String {
    let replaced = raw.trim().replace('\\', "/");
    let is_abs = replaced.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in replaced.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if !parts.is_empty() {
                    parts.pop();
                }
            }
            other => parts.push(other),
        }
    }
    if is_abs {
        format!("/{}", parts.join("/"))
    } else {
        parts.join("/")
    }
}

/// Canonicalize existing ancestors of `path` (defending against symlink escapes even for new files).
pub fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    let mut cur = path.to_path_buf();
    let mut tail = Vec::new();
    while let Some(name) = cur.file_name() {
        tail.push(name.to_os_string());
        if !cur.pop() {
            break;
        }
        if let Ok(mut base) = std::fs::canonicalize(&cur) {
            for part in tail.into_iter().rev() {
                base.push(part);
            }
            return normalize_lexical_path(&base);
        }
    }
    normalize_lexical_path(path)
}

/// Returns `true` for invisible Unicode bidi overrides and zero-width format characters.
pub fn is_hidden_unicode_char(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{061C}'
            | '\u{00AD}'
    )
}

/// Returns `true` if `raw` looks like a Windows UNC share (`\\host\share`) or Win32 device path
/// (`\\?\...`, `\\.\...`).
pub fn is_unc_or_device_path(raw: &str) -> bool {
    raw.starts_with(r"\\")
        || raw.starts_with("//")
        || raw.starts_with("/\\")
        || raw.starts_with("\\/")
}

/// Reject empty paths, NUL bytes, any control characters (including `\n`/`\r`/`\t`), hidden
/// bidi/zero-width Unicode characters, and UNC/device paths on local targets.
pub fn validate_mcp_file_path(raw: &str, is_local: bool) -> Result<&str, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("File path must not be empty".to_string());
    }
    if trimmed.len() > 2048 {
        return Err("File path exceeds maximum length".to_string());
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || is_hidden_unicode_char(c))
    {
        return Err(
            "File path contains disallowed control or hidden Unicode characters".to_string(),
        );
    }
    if is_local && is_unc_or_device_path(trimmed) {
        return Err("Refusing network UNC or device file path for local MCP access".to_string());
    }
    Ok(trimmed)
}

/// Strict validation for remote `use_sudo` target paths: forbids quotes and shell metacharacters
/// so remote `sudo` staging cannot break out on non-POSIX login shells (`fish`, `csh`, `cmd.exe`).
pub fn validate_remote_sudo_path(raw: &str) -> Result<&str, String> {
    let trimmed = validate_mcp_file_path(raw, false)?;
    if trimmed.chars().any(|c| {
        matches!(
            c,
            '\'' | '"'
                | '\\'
                | ';'
                | '&'
                | '|'
                | '$'
                | '`'
                | '('
                | ')'
                | '{'
                | '}'
                | '<'
                | '>'
                | '%'
                | '!'
                | '^'
                | '*'
                | '?'
                | '['
                | ']'
                | '~'
                | '#'
        )
    }) {
        return Err(
            "Remote privileged (`use_sudo`) paths cannot contain quotes or shell metacharacters"
                .to_string(),
        );
    }
    Ok(trimmed)
}

/// Expand `~` or relative paths against an optional base working directory (for local sessions).
pub fn resolve_local_path(raw: &str, cwd: Option<&Path>) -> Result<PathBuf, String> {
    let trimmed = validate_mcp_file_path(raw, true)?;
    let expanded = if trimmed == "~" {
        dirs::home_dir().ok_or_else(|| "Unable to determine home directory".to_string())?
    } else if let Some(rest) = trimmed.strip_prefix("~/") {
        dirs::home_dir()
            .ok_or_else(|| "Unable to determine home directory".to_string())?
            .join(rest)
    } else {
        let p = PathBuf::from(trimmed);
        if p.is_absolute() {
            p
        } else if let Some(base) = cwd {
            base.join(p)
        } else {
            return Err("Relative path requires an active working directory".to_string());
        }
    };
    Ok(normalize_lexical_path(&expanded))
}

/// Returns `true` if a file path looks sensitive (keys, credentials, env files, shadow, proc env).
///
/// Always normalizes repeated slashes (`//`), `.`, and `..` first so `/etc//shadow`,
/// `/etc/./shadow`, `/etc/init.d/../shadow`, `///proc/self/environ`, and relative `.kube/config`
/// are all caught identically.
pub fn is_sensitive_path(raw: &str) -> bool {
    let trimmed = raw.trim().replace('\\', "/");
    if trimmed.is_empty() {
        return false;
    }
    let stripped = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("./"))
        .unwrap_or(&trimmed);
    let normalized = normalize_posix_path_str(stripped).to_ascii_lowercase();
    let norm = if normalized.starts_with('/') {
        normalized
    } else {
        format!("/{normalized}")
    };

    let sensitive_segments = [
        "/.ssh/",
        "/.ssh",
        "/.aws/",
        "/.aws",
        "/.gnupg/",
        "/.gnupg",
        "/.kube/",
        "/.kube",
        "/.docker/config.json",
        "/.config/gcloud",
        "/.config/1password",
        "/.config/gh/",
        "/.config/gh",
        "/.netrc",
        "/.npmrc",
        "/.pypirc",
        "/.git-credentials",
        "/.bash_history",
        "/.zsh_history",
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/master.passwd",
        "/etc/sudoers",
        "/etc/ssl/private",
        "/private/var/db/dslocal",
        "keychain",
        "/fjord/",
    ];
    for pat in sensitive_segments {
        if norm == pat || norm.ends_with(pat) || norm.contains(pat) {
            return true;
        }
    }

    if norm.starts_with("/proc/") && (norm.ends_with("/environ") || norm.ends_with("/maps")) {
        return true;
    }

    let file_name = norm.rsplit('/').next().unwrap_or(norm.as_str());
    file_name == ".env"
        || file_name.starts_with(".env.")
        || file_name.ends_with(".env")
        || file_name == ".netrc"
        || file_name == ".npmrc"
        || file_name == ".pypirc"
        || file_name == ".git-credentials"
        || file_name == "shadow"
        || file_name == "gshadow"
        || file_name == "sudoers"
        || file_name == "master.passwd"
        || file_name.ends_with(".pem")
        || file_name.ends_with(".key")
        || file_name.ends_with(".p12")
        || file_name.ends_with(".pfx")
        || file_name.ends_with(".kdbx")
        || file_name.ends_with(".fjord")
        || file_name.starts_with("id_rsa")
        || file_name.starts_with("id_ed25519")
        || file_name.starts_with("id_ecdsa")
        || file_name.contains("secret")
        || file_name.contains("credential")
        || file_name.contains("token")
        || (file_name.contains("passwd") && file_name != "passwd")
        || file_name.contains("password")
}

/// Evaluate policy for `read_file`.
///
/// For remote SSH sessions, callers should ALSO resolve `realpath` via SFTP and pass it as
/// `remote_canonical_path` so remote symlinks cannot bypass sensitive-path detection.
pub fn evaluate_read_file(
    raw_path: &str,
    is_local: bool,
    cwd: Option<&Path>,
    protected: &LocalProtectedPaths,
    remote_canonical_path: Option<&str>,
) -> PolicyVerdict {
    if let Err(reason) = validate_mcp_file_path(raw_path, is_local) {
        return PolicyVerdict::HardDenied { reason };
    }
    if is_local {
        match resolve_local_path(raw_path, cwd) {
            Ok(resolved) => {
                if let Some(reason) = protected.check_denied(&resolved) {
                    return PolicyVerdict::HardDenied { reason };
                }
                // Never auto-approve local file reads on Windows (keep manual confirmation).
                if cfg!(windows) {
                    return PolicyVerdict::RequiresApproval {
                        reason: "Local read-only auto-approval is disabled on Windows".to_string(),
                    };
                }
                let canon = canonicalize_best_effort(&resolved);
                if is_sensitive_path(&resolved.to_string_lossy())
                    || is_sensitive_path(&canon.to_string_lossy())
                {
                    return PolicyVerdict::RequiresApproval {
                        reason: "Resolved local path matches sensitive file/secret pattern"
                            .to_string(),
                    };
                }
            }
            Err(reason) => return PolicyVerdict::HardDenied { reason },
        }
    } else {
        // Remote SSH: reject parent traversal (`..`) from auto-approve, and check canonical realpath.
        if raw_path.split(['/', '\\']).any(|s| s == "..") {
            return PolicyVerdict::RequiresApproval {
                reason: "Remote path traversal (`..`) requires manual approval".to_string(),
            };
        }
        if let Some(canon) = remote_canonical_path
            && is_sensitive_path(canon)
        {
            return PolicyVerdict::RequiresApproval {
                reason: format!(
                    "Canonical remote path `{canon}` matches sensitive file/secret pattern"
                ),
            };
        }
    }
    if is_sensitive_path(raw_path) {
        return PolicyVerdict::RequiresApproval {
            reason: "Path matches sensitive file/secret pattern".to_string(),
        };
    }
    PolicyVerdict::SafeReadOnly
}

/// Evaluate policy for `propose_file_edit` (always requires approval; hard-denies Fjord internals,
/// control/hidden characters, and UNC/device paths).
pub fn evaluate_file_edit(
    raw_path: &str,
    is_local: bool,
    use_sudo: bool,
    cwd: Option<&Path>,
    protected: &LocalProtectedPaths,
) -> PolicyVerdict {
    if let Err(reason) = validate_mcp_file_path(raw_path, is_local) {
        return PolicyVerdict::HardDenied { reason };
    }
    if !is_local
        && use_sudo
        && let Err(reason) = validate_remote_sudo_path(raw_path)
    {
        return PolicyVerdict::HardDenied { reason };
    }
    if is_local {
        match resolve_local_path(raw_path, cwd) {
            Ok(resolved) => {
                if let Some(reason) = protected.check_denied(&resolved) {
                    return PolicyVerdict::HardDenied { reason };
                }
            }
            Err(reason) => return PolicyVerdict::HardDenied { reason },
        }
    }
    PolicyVerdict::RequiresApproval {
        reason: "File edits always require explicit user diff approval".to_string(),
    }
}

/// Returns `true` if the command appears to invoke `sudo`, `doas`, `pkexec`, or `su` anywhere,
/// including after env assignments (`FOO=1 sudo ...`), wrappers (`env sudo ...`, `command sudo`),
/// or quoted/escaped forms (`'sudo'`, `\sudo`).
pub fn command_uses_sudo(command: &str) -> bool {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return false;
    }
    for segment in trimmed.split([';', '|', '&', '\n', '\r']) {
        for raw_tok in segment.split_whitespace() {
            let unquoted = raw_tok
                .trim_matches(['\'', '"', '\\'])
                .rsplit('/')
                .next()
                .unwrap_or(raw_tok);
            if matches!(unquoted, "sudo" | "doas" | "pkexec" | "su") {
                return true;
            }
            // Skip leading env assignments (`KEY=VALUE`) and common command wrappers.
            if unquoted.contains('=')
                || matches!(unquoted, "env" | "command" | "nohup" | "nice" | "time" | "exec")
            {
                continue;
            }
            break;
        }
    }
    false
}

/// Returns `true` ONLY when the entire command is a single standalone `sudo <binary> <args>`
/// invocation with:
/// - No shell chaining/redirection/substitution operators, no quotes/backslashes (preventing
///   `fish` `\'` breakout and shell-interpreter tricks),
/// - No `-u` target-user override (which can skip password prompts),
/// - Target binary is NOT an interactive shell, script interpreter, or stdin reader.
pub fn command_supports_sudo_stdin(command: &str) -> bool {
    let trimmed = command.trim();
    let Some(rest) = trimmed.strip_prefix("sudo") else {
        return false;
    };
    if !rest.starts_with(' ') {
        return false;
    }
    // Reject any shell metacharacter, quote, backslash, or non-ASCII-space whitespace.
    if trimmed.chars().any(|c| {
        c.is_control()
            || is_hidden_unicode_char(c)
            || (c.is_whitespace() && c != ' ')
            || matches!(
                c,
                '\'' | '"'
                    | '\\'
                    | ';'
                    | '|'
                    | '&'
                    | '>'
                    | '<'
                    | '`'
                    | '$'
                    | '('
                    | ')'
                    | '{'
                    | '}'
                    | '%'
                    | '!'
                    | '^'
                    | '#'
            )
    }) {
        return false;
    }

    let tokens: Vec<&str> = trimmed.split(' ').filter(|s| !s.is_empty()).collect();
    if tokens.len() < 2 || tokens[0] != "sudo" {
        return false;
    }
    // Disallow `sudo` flags before the target binary (only optional `--` separator is allowed).
    let mut idx = 1;
    if let Some(&flag) = tokens.get(idx)
        && flag.starts_with('-')
    {
        if flag == "--" {
            idx += 1;
        } else {
            return false;
        }
    }
    let Some(raw_bin) = tokens.get(idx).copied() else {
        return false;
    };
    let bin = raw_bin.rsplit('/').next().unwrap_or(raw_bin);
    // Reject shells, interpreters, and stdin-reading utilities that could read/encode stdin.
    !matches!(
        bin,
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "ash"
            | "ksh"
            | "fish"
            | "csh"
            | "tcsh"
            | "python"
            | "python3"
            | "perl"
            | "ruby"
            | "node"
            | "php"
            | "awk"
            | "gawk"
            | "sed"
            | "env"
            | "xargs"
            | "cat"
            | "tee"
            | "dd"
            | "base64"
            | "xxd"
            | "od"
            | "hexdump"
            | "head"
            | "tail"
            | "read"
            | "sudo"
            | "su"
    )
}

/// Format an arbitrary command or diff line for Fjord's approval UI without silently dropping content.
///
/// Preserves `\n` as real multiline text so hidden second lines can never look like comments,
/// and renders all other control characters or invisible Unicode codepoints visibly (`\x1b`,
/// `␍`, `\u{200b}`, `\u{202e}`, etc.). Returns `(display_text, had_hidden_or_control_chars)`.
pub fn format_for_approval_display(raw: &str) -> (String, bool) {
    let mut out = String::with_capacity(raw.len());
    let mut flagged = false;
    for c in raw.chars() {
        match c {
            '\n' => out.push('\n'),
            '\t' => {
                flagged = true;
                out.push_str("⇥   ");
            }
            '\r' => {
                flagged = true;
                out.push('␍');
            }
            c if c.is_control() => {
                flagged = true;
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c if is_hidden_unicode_char(c) => {
                flagged = true;
                out.push_str(&format!("\\u{{{:04x}}}", c as u32));
            }
            c => out.push(c),
        }
    }
    (out, flagged)
}

/// Sanitize a single-line untrusted display label (client name, reason, target label), stripping
/// control characters and invisible zero-width/bidi Unicode characters.
pub fn sanitize_single_line_label(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control() && !is_hidden_unicode_char(*c))
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Sanitize multiline untrusted command/terminal output for MCP responses while PRESERVING
/// newlines (`\n`) and tabs (`\t`), stripping ANSI/OSC escape sequences, C0/C1 control chars,
/// and invisible bidi/zero-width Unicode characters.
pub fn sanitize_mcp_output(raw: &str, max_bytes: usize) -> (String, bool) {
    let mut cleaned = String::with_capacity(raw.len().min(max_bytes));
    let mut chars = raw.chars().peekable();
    let mut truncated = false;

    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for ch in chars.by_ref() {
                        if ('@'..='~').contains(&ch) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(ch) = chars.next() {
                        if ch == '\x07' {
                            break;
                        }
                        if ch == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        if c == '\r' {
            continue;
        }
        if (c.is_control() && c != '\n' && c != '\t') || is_hidden_unicode_char(c) {
            continue;
        }
        if cleaned.len() + c.len_utf8() > max_bytes {
            truncated = true;
            break;
        }
        cleaned.push(c);
    }

    (cleaned, truncated)
}

/// Fail-closed shell command classifier for optional read-only auto-approval.
///
/// Security design:
/// - Disabled completely for local sessions on Windows (`cmd.exe`).
/// - Rejects ALL quotes (`'`, `"`), shell operators, globs, tilde, backslashes, `%`, `!`, `^`, `#`,
///   and non-ASCII whitespace so commands are safe regardless of whether the remote login shell
///   is POSIX `sh`/`bash`/`zsh`, `fish`, `csh`, or Windows `cmd.exe`/PowerShell.
/// - Checks local `cwd` AND raw tokens against Fjord's protected directories BEFORE parsing so
///   `HardDenied` can never be downgraded to `RequiresApproval`.
/// - Uses strict **per-command flag allowlists** (never denylists).
pub fn evaluate_command(
    command: &str,
    is_local: bool,
    cwd: Option<&Path>,
    protected: &LocalProtectedPaths,
) -> PolicyVerdict {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return PolicyVerdict::HardDenied {
            reason: "Command must not be empty".to_string(),
        };
    }
    if trimmed.contains('\0') {
        return PolicyVerdict::HardDenied {
            reason: "Command must not contain NUL bytes".to_string(),
        };
    }

    // Check local Fjord hard-deny invariants FIRST (before `parse_safe_pipeline` can downgrade
    // to `RequiresApproval`).
    if is_local {
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("mcp.sock")
            || lower.contains("control.sock")
            || lower.contains("mcp.token")
            || lower.contains("ipc.token")
        {
            return PolicyVerdict::HardDenied {
                reason: "Commands referencing Fjord's internal IPC/MCP endpoints are denied"
                    .to_string(),
            };
        }
        if let Some(dir) = cwd
            && let Some(reason) = protected.check_denied(dir)
        {
            return PolicyVerdict::HardDenied { reason };
        }
        // Scan raw tokens (splitting on whitespace & common shell separators, unescaping `\ `)
        // so commands like `cat /vault/host.fjord; true` remain HardDenied.
        let unescaped = trimmed.replace("\\ ", " ");
        for seg in unescaped.split([';', '|', '&', '\n', '\r']) {
            for raw_tok in seg.split_whitespace() {
                let candidate = raw_tok.trim_matches(['\'', '"']);
                if candidate.is_empty() || candidate.starts_with('-') {
                    continue;
                }
                if let Ok(resolved) = resolve_local_path(candidate, cwd)
                    && let Some(reason) = protected.check_denied(&resolved)
                {
                    return PolicyVerdict::HardDenied { reason };
                }
            }
        }
        // Also check the full unescaped command against known protected root strings (handles
        // paths containing spaces like `~/Library/Application Support/Fjord/config.json`).
        let expanded_home = dirs::home_dir()
            .map(|h| unescaped.replace("~/", &format!("{}/", h.display())))
            .unwrap_or_else(|| unescaped.clone());
        let cmd_norm = expanded_home.replace('\\', "/").to_ascii_lowercase();
        for root in &protected.protected_roots {
            let r = strip_verbatim_prefix(&root.to_string_lossy())
                .replace('\\', "/")
                .trim_end_matches('/')
                .to_ascii_lowercase();
            if !r.is_empty() && cmd_norm.contains(&r) {
                return PolicyVerdict::HardDenied {
                    reason: format!(
                        "Access to Fjord's protected internal directory ({}) is denied for MCP",
                        root.display()
                    ),
                };
            }
        }
    }

    // Never auto-approve `cmd.exe` local commands on Windows.
    #[cfg(windows)]
    if is_local {
        return PolicyVerdict::RequiresApproval {
            reason: "Local read-only auto-approval is disabled on Windows".to_string(),
        };
    }

    // If a shared local pane's current working directory is itself sensitive (e.g. `~/.ssh`),
    // never auto-approve even zero-arg commands like `ls -la`.
    if is_local
        && let Some(dir) = cwd
    {
        let canon_cwd = canonicalize_best_effort(dir);
        if is_sensitive_path(&dir.to_string_lossy())
            || is_sensitive_path(&canon_cwd.to_string_lossy())
        {
            return PolicyVerdict::RequiresApproval {
                reason: "Working directory is inside a sensitive path".to_string(),
            };
        }
    }

    if trimmed.len() > 2048 {
        return PolicyVerdict::RequiresApproval {
            reason: "Long command requires explicit approval".to_string(),
        };
    }

    let parsed_stages = match parse_safe_pipeline(trimmed) {
        Ok(stages) if !stages.is_empty() => stages,
        Ok(_) => {
            return PolicyVerdict::RequiresApproval {
                reason: "Empty or unsupported command structure".to_string(),
            };
        }
        Err(reason) => return PolicyVerdict::RequiresApproval { reason },
    };

    if parsed_stages.len() > 3 {
        return PolicyVerdict::RequiresApproval {
            reason: "Complex pipeline requires manual approval".to_string(),
        };
    }

    for (idx, tokens) in parsed_stages.iter().enumerate() {
        if tokens.is_empty() {
            return PolicyVerdict::RequiresApproval {
                reason: "Empty pipeline stage".to_string(),
            };
        }

        for tok in tokens.iter().skip(1) {
            if !is_local && tok.split(['/', '\\']).any(|s| s == "..") {
                return PolicyVerdict::RequiresApproval {
                    reason: format!("Remote path traversal `{tok}` requires manual approval"),
                };
            }
            if is_local
                && !tok.starts_with('-')
                && let Ok(resolved) = resolve_local_path(tok, cwd)
            {
                if let Some(reason) = protected.check_denied(&resolved) {
                    return PolicyVerdict::HardDenied { reason };
                }
                let canon = canonicalize_best_effort(&resolved);
                if is_sensitive_path(&resolved.to_string_lossy())
                    || is_sensitive_path(&canon.to_string_lossy())
                {
                    return PolicyVerdict::RequiresApproval {
                        reason: format!("Argument `{tok}` resolves to a sensitive path/secret"),
                    };
                }
            }
            if is_sensitive_path(tok) {
                return PolicyVerdict::RequiresApproval {
                    reason: format!("Argument `{tok}` matches sensitive path/secret pattern"),
                };
            }
        }

        let ok = if idx == 0 {
            is_allowlisted_readonly_primary(tokens)
        } else {
            is_allowlisted_readonly_filter(tokens)
        };
        if !ok {
            return PolicyVerdict::RequiresApproval {
                reason: format!("Command `{}` requires manual user approval", tokens[0]),
            };
        }
    }

    PolicyVerdict::SafeReadOnly
}

/// Strictly tokenize a simple shell-agnostic pipeline for read-only auto-approval.
///
/// Rejects ALL quotes (`'`, `"`), shell operators, globs, tilde, backslashes, `%`, `!`, `^`, `#`,
/// control/hidden characters, and non-ASCII whitespace (`\u{00A0}` etc.), restricting tokens to a
/// tiny safe character subset that behaves identically across `sh`, `bash`, `zsh`, `fish`, `csh`,
/// and Windows `cmd.exe`/PowerShell.
fn parse_safe_pipeline(input: &str) -> Result<Vec<Vec<String>>, String> {
    let mut stages: Vec<Vec<String>> = Vec::new();
    let mut cur_stage: Vec<String> = Vec::new();
    let mut cur_tok = String::new();
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if c == ' ' {
            if !cur_tok.is_empty() {
                cur_stage.push(std::mem::take(&mut cur_tok));
            }
            continue;
        }
        if c == '|' {
            if chars.peek() == Some(&'|') {
                return Err("Shell operator `||` requires manual approval".to_string());
            }
            if !cur_tok.is_empty() {
                cur_stage.push(std::mem::take(&mut cur_tok));
            }
            if cur_stage.is_empty() {
                return Err("Unexpected pipe token".to_string());
            }
            stages.push(std::mem::take(&mut cur_stage));
            continue;
        }
        let is_safe_char = c.is_ascii_alphanumeric()
            || matches!(c, '_' | '.' | '/' | ':' | '@' | ',' | '=' | '-' | '+');
        if !is_safe_char {
            return Err(format!(
                "Character `{c}` is not permitted in auto-approved read-only commands"
            ));
        }
        cur_tok.push(c);
    }

    if !cur_tok.is_empty() {
        cur_stage.push(cur_tok);
    }
    if !cur_stage.is_empty() {
        stages.push(cur_stage);
    }
    Ok(stages)
}

/// Validate combined short flags (e.g. `-la`, `-n20`) and `--long` flags strictly against allowlists.
fn parse_strict_flags<'a>(
    args: &'a [String],
    allowed_short_bool: &str,
    allowed_short_value: &str,
    allowed_long_bool: &[&str],
    allowed_long_value: &[&str],
) -> Result<Vec<&'a str>, ()> {
    let mut positional = Vec::new();
    let mut i = 0;
    let mut after_double_dash = false;
    while i < args.len() {
        let arg = args[i].as_str();
        if after_double_dash {
            positional.push(arg);
            i += 1;
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            i += 1;
            continue;
        }
        if let Some(long) = arg.strip_prefix("--") {
            if let Some((name, _val)) = long.split_once('=') {
                if !allowed_long_value.contains(&name) {
                    return Err(());
                }
            } else if allowed_long_bool.contains(&long) {
                // ok
            } else if allowed_long_value.contains(&long) {
                if i + 1 >= args.len() {
                    return Err(());
                }
                i += 1;
            } else {
                return Err(());
            }
            i += 1;
            continue;
        }
        if let Some(shorts) = arg.strip_prefix('-')
            && !shorts.is_empty()
        {
            let mut chars = shorts.chars().peekable();
            while let Some(ch) = chars.next() {
                if allowed_short_bool.contains(ch) {
                    continue;
                }
                if allowed_short_value.contains(ch) {
                    if chars.peek().is_some() {
                        break;
                    }
                    if i + 1 >= args.len() {
                        return Err(());
                    }
                    i += 1;
                    break;
                }
                return Err(());
            }
            i += 1;
            continue;
        }
        positional.push(arg);
        i += 1;
    }
    Ok(positional)
}

fn is_allowlisted_readonly_filter(tokens: &[String]) -> bool {
    let cmd = tokens[0].as_str();
    let args = &tokens[1..];
    match cmd {
        "head" | "tail" => {
            parse_strict_flags(args, "qv", "nc", &["quiet", "silent", "verbose"], &["lines", "bytes"])
                .is_ok()
        }
        "grep" | "egrep" | "fgrep" => parse_strict_flags(
            args,
            "ivncElFwxoHh",
            "ABCme",
            &[
                "ignore-case",
                "invert-match",
                "line-number",
                "count",
                "extended-regexp",
                "fixed-strings",
                "word-regexp",
                "line-regexp",
                "only-matching",
            ],
            &["after-context", "before-context", "context", "max-count", "regexp"],
        )
        .is_ok(),
        "wc" => parse_strict_flags(args, "lwcmL", "", &["lines", "words", "bytes", "chars"], &[]).is_ok(),
        "cut" => parse_strict_flags(args, "s", "dfcb", &["only-delimited"], &["delimiter", "fields", "characters", "bytes"]).is_ok(),
        "tr" => parse_strict_flags(args, "dsct", "", &["delete", "squeeze-repeats", "complement"], &[]).is_ok(),
        // `sort` and `uniq` are strictly stdin-only pipe filters (no positional file args, no `-o`,
        // no `--compress-program`, no `--files0-from`) so they can never write or execute files.
        "sort" => parse_strict_flags(
            args,
            "rnufbhV",
            "tk",
            &[
                "reverse",
                "numeric-sort",
                "unique",
                "ignore-case",
                "ignore-leading-blanks",
                "human-numeric-sort",
                "version-sort",
            ],
            &["field-separator", "key"],
        )
        .is_ok_and(|p| p.is_empty()),
        "uniq" => parse_strict_flags(
            args,
            "cdiu",
            "",
            &["count", "repeated", "ignore-case", "unique"],
            &[],
        )
        .is_ok_and(|p| p.is_empty()),
        _ => false,
    }
}

/// Strictly allow only read-only `ip` queries (e.g. `ip a`, `ip -br addr show`, `ip route`,
/// `ip link show dev eth0`, `ip neigh show`). Never allows `add`/`del`/`set`/`change`/`flush`.
fn is_allowlisted_ip_command(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if matches!(
            a,
            "-4" | "-6"
                | "-o"
                | "-oneline"
                | "--oneline"
                | "-br"
                | "-brief"
                | "--brief"
                | "-c"
                | "-color"
                | "--color"
                | "-j"
                | "-json"
                | "--json"
                | "-p"
                | "-pretty"
                | "--pretty"
                | "-s"
                | "-stats"
                | "-statistics"
                | "-d"
                | "-details"
                | "-h"
                | "-human"
                | "-human-readable"
        ) {
            i += 1;
            continue;
        }
        break;
    }
    let Some(obj) = args.get(i).map(String::as_str) else {
        return false;
    };
    if !matches!(
        obj,
        "a" | "addr" | "address" | "l" | "link" | "r" | "route" | "n" | "neigh" | "neighbour" | "rule"
    ) {
        return false;
    }
    let rest: Vec<&str> = args[i + 1..].iter().map(String::as_str).collect();
    match rest.as_slice() {
        [] | ["show"] | ["list"] | ["show", "up"] | ["list", "up"] => true,
        ["show", "dev", dev] | ["list", "dev", dev] | ["dev", dev] => !dev.starts_with('-'),
        _ => false,
    }
}

/// Strictly allow only non-environment `ps` listings (`ps aux`, `ps ax`, `ps -ef`,
/// `ps -eo pid,user,comm`, `ps -C smbd -o pid,user,args`). Rejects BSD `e` / `auxe` which
/// dump process environment variables.
fn is_allowlisted_ps_command(args: &[String]) -> bool {
    if matches!(
        args.iter().map(String::as_str).collect::<Vec<_>>().as_slice(),
        ["aux"] | ["ax"]
    ) {
        return true;
    }
    parse_strict_flags(
        args,
        "efaxwHl",
        "puoC",
        &["no-headers", "forest", "headers"],
        &["pid", "user", "format", "sort"],
    )
    .is_ok_and(|p| p.is_empty())
}

fn is_allowlisted_readonly_primary(tokens: &[String]) -> bool {
    let cmd = tokens[0].as_str();
    let args = &tokens[1..];

    if !matches!(cmd, "sort" | "uniq") && is_allowlisted_readonly_filter(tokens) {
        return true;
    }

    match cmd {
        "whoami" | "pwd" => args.is_empty(),
        "mount" => args.is_empty() || matches!(args.iter().map(String::as_str).collect::<Vec<_>>().as_slice(), ["-l"]),
        "uptime" => parse_strict_flags(args, "ps", "", &["pretty", "since"], &[]).is_ok_and(|p| p.is_empty()),
        "id" => parse_strict_flags(args, "ugGn", "", &["user", "group", "groups", "name"], &[]).is_ok_and(|p| p.len() <= 1),
        "groups" => args.len() <= 1 && args.iter().all(|a| !a.starts_with('-')),
        "uname" => parse_strict_flags(args, "asnrvmpio", "", &["all", "kernel-name", "kernel-release", "machine"], &[]).is_ok_and(|p| p.is_empty()),
        "hostname" => parse_strict_flags(
            args,
            "fsiIdA",
            "",
            &["fqdn", "short", "ip-address", "all-ip-addresses", "domain", "all-fqdns"],
            &[],
        )
        .is_ok_and(|p| p.is_empty()),
        "date" => parse_strict_flags(
            args,
            "uRI",
            "",
            &["utc", "universal", "rfc-email", "iso-8601"],
            &[],
        )
        .is_ok_and(|p| p.is_empty()),
        "lsb_release" => parse_strict_flags(
            args,
            "adscir",
            "",
            &["all", "description", "short", "codename", "release", "id"],
            &[],
        )
        .is_ok_and(|p| p.is_empty()),
        "timedatectl" => {
            args.is_empty()
                || matches!(
                    args.iter().map(String::as_str).collect::<Vec<_>>().as_slice(),
                    ["status"] | ["timesync-status"]
                )
        }
        "which" => parse_strict_flags(args, "a", "", &[], &[]).is_ok_and(|p| !p.is_empty()),
        "getent" => {
            matches!(
                args.first().map(String::as_str),
                Some("passwd" | "group" | "hosts" | "services" | "protocols" | "networks")
            ) && args.len() <= 2
                && args.iter().skip(1).all(|a| !a.starts_with('-'))
        }
        "ls" => parse_strict_flags(
            args,
            "laAhtrS1dF",
            "",
            &["all", "almost-all", "human-readable", "directory", "reverse"],
            &["color"],
        )
        .is_ok(),
        "stat" => parse_strict_flags(
            args,
            "Lf",
            "c",
            &["dereference", "file-system"],
            &["format"],
        )
        .is_ok_and(|p| !p.is_empty()),
        "df" => parse_strict_flags(args, "hHTiPkm", "", &["human-readable", "print-type", "inodes", "portability"], &["type"]).is_ok(),
        "du" => parse_strict_flags(
            args,
            "shckmbxL",
            "d",
            &["summarize", "human-readable", "total", "one-file-system"],
            &["max-depth"],
        )
        .is_ok(),
        "free" => parse_strict_flags(args, "hmgkb", "", &["human", "mega", "giga", "kilo", "bytes"], &[]).is_ok_and(|p| p.is_empty()),
        "lsblk" => parse_strict_flags(args, "afplrn", "o", &["all", "fs", "paths", "list", "raw", "noheadings"], &["output"]).is_ok(),
        "blkid" => parse_strict_flags(
            args,
            "pi",
            "os",
            &["probe", "info"],
            &["output", "match-tag"],
        )
        .is_ok(),
        "findmnt" => parse_strict_flags(
            args,
            "lnruDa",
            "toTS",
            &["list", "noheadings", "raw", "uniq", "df", "ascii"],
            &["types", "target", "output", "source"],
        )
        .is_ok(),
        "getfacl" => parse_strict_flags(
            args,
            "adceEnptLPR",
            "",
            &[
                "access",
                "default",
                "omit-header",
                "all-effective",
                "no-effective",
                "numeric",
                "absolute-names",
                "tabular",
                "logical",
                "physical",
                "recursive",
            ],
            &[],
        )
        .is_ok_and(|p| !p.is_empty()),
        "getfattr" => parse_strict_flags(
            args,
            "dh",
            "mne",
            &["dump", "no-dereference", "absolute-names", "only-values"],
            &["match", "name", "encoding"],
        )
        .is_ok_and(|p| !p.is_empty()),
        "cat" => parse_strict_flags(args, "nbs", "", &["number", "number-nonblank", "squeeze-blank"], &[])
            .is_ok_and(|p| !p.is_empty()),
        "exportfs" => parse_strict_flags(args, "vs", "", &[], &[]).is_ok_and(|p| p.is_empty()),
        "showmount" => parse_strict_flags(args, "ead", "", &["exports", "all", "directories"], &[])
            .is_ok_and(|p| p.len() <= 1),
        // Excludes `-z`/`--zero` (which resets counters).
        "nfsstat" => parse_strict_flags(
            args,
            "csnm234lorv",
            "",
            &["client", "server", "nfs", "mounts", "list", "rpc", "verbose", "all"],
            &[],
        )
        .is_ok_and(|p| p.is_empty()),
        // Excludes `-d` (delete registration) and `-b` (broadcast).
        "rpcinfo" => parse_strict_flags(args, "psm", "", &[], &[]).is_ok_and(|p| p.len() <= 1),
        // Samba read-only diagnostics: `smbd` only prints version/build info (never starts daemon),
        // `testparm` only validates default `/etc/samba/smb.conf` (no positional file override),
        // and `smbstatus` only reads current share/lock state.
        "smbd" => matches!(
            args.iter().map(String::as_str).collect::<Vec<_>>().as_slice(),
            ["--version"] | ["-V"] | ["-b"]
        ),
        "testparm" => parse_strict_flags(
            args,
            "svVl",
            "",
            &[
                "suppress-prompt",
                "verbose",
                "version",
                "skip-logic-checks",
                "show-all-parameters",
            ],
            &["parameter-name", "section-name"],
        )
        .is_ok_and(|p| p.is_empty()),
        "smbstatus" => parse_strict_flags(
            args,
            "bvSpLNnVfj",
            "",
            &[
                "brief",
                "verbose",
                "shares",
                "processes",
                "locks",
                "notify",
                "numeric",
                "version",
                "fast",
                "json",
            ],
            &[],
        )
        .is_ok_and(|p| p.is_empty()),
        "ip" => is_allowlisted_ip_command(args),
        // Excludes `-K`/`--kill` (kills sockets) and `-F`/`--filter` (reads filter file).
        "ss" => parse_strict_flags(
            args,
            "tulnpaeomr46Hs",
            "",
            &[
                "tcp",
                "udp",
                "listening",
                "numeric",
                "processes",
                "all",
                "extended",
                "options",
                "memory",
                "resolve",
                "ipv4",
                "ipv6",
                "no-header",
                "summary",
            ],
            &[],
        )
        .is_ok_and(|p| p.is_empty()),
        "ps" => is_allowlisted_ps_command(args),
        // Note: `cat` intentionally excluded from `systemctl` verbs to avoid exposing inline
        // `Environment=` secrets in unit files without user approval.
        "systemctl" => {
            let Some(verb) = args.first().map(String::as_str) else {
                return false;
            };
            if !matches!(
                verb,
                "status"
                    | "is-active"
                    | "is-enabled"
                    | "is-failed"
                    | "list-units"
                    | "list-unit-files"
                    | "list-sockets"
                    | "list-timers"
            ) {
                return false;
            }
            parse_strict_flags(
                &args[1..],
                "laq",
                "tn",
                &["no-pager", "plain", "full", "all", "failed", "quiet"],
                &["type", "state", "lines"],
            )
            .is_ok()
        }
        "journalctl" => parse_strict_flags(
            args,
            "rxek",
            "unbpSUt",
            &["no-pager", "reverse", "catalog", "pager-end", "dmesg", "utc"],
            &["unit", "lines", "boot", "priority", "since", "until", "identifier"],
        )
        .is_ok_and(|p| p.is_empty()),
        "ufw" => matches!(
            args.iter().map(String::as_str).collect::<Vec<_>>().as_slice(),
            ["status"] | ["status", "verbose"] | ["status", "numbered"]
        ),
        "dpkg" => matches!(
            args.first().map(String::as_str),
            Some("-l" | "--list" | "-s" | "--status" | "-L" | "--listfiles")
        ) && parse_strict_flags(args, "lsL", "", &["list", "status", "listfiles"], &[]).is_ok(),
        "apt-cache" => matches!(args.first().map(String::as_str), Some("policy" | "show"))
            && args.iter().skip(1).all(|a| !a.starts_with('-')),
        "docker" => match args.first().map(String::as_str) {
            Some("ps") => parse_strict_flags(&args[1..], "aq", "n", &["all", "quiet", "no-trunc"], &["filter", "format", "last"]).is_ok_and(|p| p.is_empty()),
            Some("images") => parse_strict_flags(&args[1..], "aq", "", &["all", "quiet", "no-trunc"], &["filter", "format"]).is_ok_and(|p| p.len() <= 1),
            Some("info" | "version") => args.len() == 1,
            Some("logs") => parse_strict_flags(&args[1..], "t", "n", &["timestamps"], &["tail", "since", "until"]).is_ok_and(|p| p.len() == 1),
            _ => false,
        },
        _ => false,
    }
}

/// Single line of a unified diff for rendering in Fjord's approval UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffLine {
    Context(String),
    Removed(String),
    Added(String),
}

/// Compute a clean line-oriented diff between `old_text` and `new_text`.
pub fn compute_line_diff(old_text: &str, new_text: &str) -> Vec<DiffLine> {
    let old_lines: Vec<&str> = old_text.lines().collect();
    let new_lines: Vec<&str> = new_text.lines().collect();

    let mut prefix = 0usize;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix + prefix < old_lines.len()
        && suffix + prefix < new_lines.len()
        && old_lines[old_lines.len() - 1 - suffix] == new_lines[new_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let old_mid = &old_lines[prefix..old_lines.len() - suffix];
    let new_mid = &new_lines[prefix..new_lines.len() - suffix];

    let mut out = Vec::new();
    for line in &old_lines[..prefix] {
        out.push(DiffLine::Context((*line).to_string()));
    }

    if old_mid.len() * new_mid.len() <= 250_000 {
        let m = old_mid.len();
        let n = new_mid.len();
        let mut dp = vec![vec![0u32; n + 1]; m + 1];
        for i in (0..m).rev() {
            for j in (0..n).rev() {
                dp[i][j] = if old_mid[i] == new_mid[j] {
                    dp[i + 1][j + 1] + 1
                } else {
                    dp[i + 1][j].max(dp[i][j + 1])
                };
            }
        }
        let mut i = 0;
        let mut j = 0;
        while i < m && j < n {
            if old_mid[i] == new_mid[j] {
                out.push(DiffLine::Context(old_mid[i].to_string()));
                i += 1;
                j += 1;
            } else if dp[i + 1][j] >= dp[i][j + 1] {
                out.push(DiffLine::Removed(old_mid[i].to_string()));
                i += 1;
            } else {
                out.push(DiffLine::Added(new_mid[j].to_string()));
                j += 1;
            }
        }
        while i < m {
            out.push(DiffLine::Removed(old_mid[i].to_string()));
            i += 1;
        }
        while j < n {
            out.push(DiffLine::Added(new_mid[j].to_string()));
            j += 1;
        }
    } else {
        for line in old_mid {
            out.push(DiffLine::Removed((*line).to_string()));
        }
        for line in new_mid {
            out.push(DiffLine::Added((*line).to_string()));
        }
    }

    for line in &old_lines[old_lines.len() - suffix..] {
        out.push(DiffLine::Context((*line).to_string()));
    }

    out
}

/// Filter a full `DiffLine` list down to hunks with `context_lines` surrounding each change,
/// escaping any hidden Unicode or control characters for faithful approval display.
pub fn compact_diff_hunks(
    lines: &[DiffLine],
    context_lines: usize,
) -> (Vec<Option<DiffLine>>, bool) {
    let changed: Vec<bool> = lines
        .iter()
        .map(|l| !matches!(l, DiffLine::Context(_)))
        .collect();
    if !changed.iter().any(|&c| c) {
        return (Vec::new(), false);
    }
    let mut keep = vec![false; lines.len()];
    for (idx, &is_chg) in changed.iter().enumerate() {
        if is_chg {
            let start = idx.saturating_sub(context_lines);
            let end = (idx + context_lines + 1).min(lines.len());
            for flag in &mut keep[start..end] {
                *flag = true;
            }
        }
    }
    let mut out = Vec::new();
    let mut skipped_prev = false;
    let mut any_hidden = false;
    for (idx, line) in lines.iter().enumerate() {
        if keep[idx] {
            if skipped_prev && !out.is_empty() {
                out.push(None);
            }
            skipped_prev = false;
            let sanitized = match line {
                DiffLine::Context(s) => {
                    let (d, h) = format_for_approval_display(s);
                    any_hidden |= h;
                    DiffLine::Context(d)
                }
                DiffLine::Removed(s) => {
                    let (d, h) = format_for_approval_display(s);
                    any_hidden |= h;
                    DiffLine::Removed(d)
                }
                DiffLine::Added(s) => {
                    let (d, h) = format_for_approval_display(s);
                    any_hidden |= h;
                    DiffLine::Added(d)
                }
            };
            out.push(Some(sanitized));
        } else {
            skipped_prev = true;
        }
    }
    (out, any_hidden)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_protected() -> LocalProtectedPaths {
        LocalProtectedPaths::default()
    }

    #[test]
    fn classifies_safe_readonly_nfs_and_system_commands() {
        let p = empty_protected();
        let safe = [
            "exportfs -v",
            "exportfs -s",
            "showmount -e localhost",
            "nfsstat -m",
            "rpcinfo -p localhost",
            "smbd --version",
            "testparm -s",
            "testparm -sv | grep -i fruit",
            "smbstatus -b",
            "df -Th",
            "mount | grep apfs",
            "findmnt -T /srv/share",
            "blkid -o list",
            "getfacl /srv/share",
            "getfattr -d /srv/share",
            "du -sh /srv/share",
            "ip -br addr show",
            "ip route",
            "ss -tulnp",
            "ps aux | grep smbd",
            "ps -ef",
            "hostname -I",
            "lsb_release -a",
            "getent group sambashare",
            "groups alexander",
            "ls -la /srv/nfs | sort -r | uniq -c",
            "systemctl status nfs-kernel-server",
            "systemctl status --no-pager nfs-kernel-server",
            "cat /etc/exports",
            "mount",
            "df -h | head -n 20",
            "journalctl -u nfs-kernel-server -n 50 --no-pager | grep -i denied",
            "ls -la /srv/nfs",
            "ufw status",
            "ufw status verbose",
            "docker ps -a",
        ];
        for cmd in safe {
            assert_eq!(
                evaluate_command(cmd, false, None, &p),
                PolicyVerdict::SafeReadOnly,
                "expected `{cmd}` to be SafeReadOnly"
            );
        }
    }

    #[test]
    fn blocks_non_posix_shell_and_review_round2_bypasses() {
        let p = empty_protected();
        let bypasses = [
            // Round 2 #1: Windows cmd.exe & fish single-quote breakouts
            "cat 'x&calc.exe'",
            "whoami '&calc.exe'",
            "cat 'x\\' ';id;#'",
            "cat %USERPROFILE%",
            "ls\u{00A0}-la",
            // Round 2 #2: Unnormalized remote paths (`//`, `/./`, `/../`)
            "cat /etc//shadow",
            "cat /etc/./shadow",
            "cat /etc/init.d/../shadow",
            "cat ///proc/self/environ",
            "cat /etc//sudoers",
            "cat /home/u/.docker//config.json",
            "cat /home/u/.config//gh/hosts.yml",
            "cat /etc/ssl//private/ca.crt",
            // Round 2 #12: systemctl cat exposes Environment= secrets
            "systemctl cat my-secret.service",
            // Newly added diagnostic commands: dangerous flags/subcommands MUST require approval
            "smbd -D",
            "smbd",
            "testparm -s /etc/shadow",
            "smbstatus -s /etc/shadow",
            "nfsstat -z",
            "rpcinfo -d 100003 3",
            "rpcinfo -b 100003 3",
            "blkid -w /tmp/cache",
            "ip addr add 10.0.0.1/24 dev eth0",
            "ip link set eth0 down",
            "ip route flush all",
            "ss -K",
            "ss -F /etc/shadow",
            "ps auxe",
            "ps e",
            "hostname evil-host",
            "date -s 2026-01-01",
            "getent shadow",
            "getent gshadow",
            "mount /dev/sda1 /mnt",
            "ls | sort -o /tmp/out",
            "ls | sort --compress-program=sh",
            "ls | uniq /tmp/in /tmp/out",
            "sort /etc/hosts",
            "uniq /etc/hosts",
            // Round 1 bypasses
            "uniq /dev/null /tmp/important.file",
            "sort -o/tmp/x /etc/hosts",
            "sort -S1 --compress-program=sh /etc/hosts",
            "git diff --output=/tmp/pwn",
            "systemctl -p status stop nginx",
            "tail -qf /var/log/syslog | grep err",
            "cat ~/.ss?/i[d]_ed25519",
            "grep -r foo /etc",
        ];
        for cmd in bypasses {
            assert!(
                matches!(
                    evaluate_command(cmd, false, None, &p),
                    PolicyVerdict::RequiresApproval { .. }
                ),
                "expected `{cmd}` to require approval"
            );
        }
    }

    #[test]
    fn normalizes_remote_paths_and_honors_remote_canonical_realpath() {
        let p = empty_protected();
        for path in [
            "/etc//shadow",
            "/etc/./shadow",
            "/etc/init.d/../shadow",
            "///proc/self/environ",
            "/etc//sudoers",
            "/home/u/.docker//config.json",
            "/home/u/.config//gh/hosts.yml",
            ".kube/config",
            ".netrc",
        ] {
            assert!(
                matches!(
                    evaluate_read_file(path, false, None, &p, None),
                    PolicyVerdict::RequiresApproval { .. }
                ),
                "expected remote read `{path}` to require approval"
            );
        }
        // Benign alias `/tmp/notes` resolving via SFTP realpath to `/etc/shadow` MUST require approval.
        assert!(matches!(
            evaluate_read_file("/tmp/notes", false, None, &p, Some("/etc/shadow")),
            PolicyVerdict::RequiresApproval { .. }
        ));
    }

    #[test]
    fn hard_denies_local_fjord_paths_even_with_shell_operators_or_cwd_or_unc() {
        let root = std::env::temp_dir().join(format!("fjord-mcp-r2-{}", uuid::Uuid::new_v4()));
        let cfg_dir = root.join("FjordConfig");
        let vault_dir = root.join("FjordVault");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::create_dir_all(&vault_dir).unwrap();
        let protected = LocalProtectedPaths::from_dirs([cfg_dir.clone(), vault_dir.clone()]);

        // Must NOT downgrade HardDenied to RequiresApproval when `;` is appended!
        assert!(matches!(
            evaluate_command(
                &format!("cat {}; true", vault_dir.join("host.fjord").display()),
                true,
                Some(&root),
                &protected
            ),
            PolicyVerdict::HardDenied { .. }
        ));
        // Zero-arg `ls -la` when cwd is inside Fjord vault must be HardDenied!
        assert!(matches!(
            evaluate_command("ls -la", true, Some(&vault_dir), &protected),
            PolicyVerdict::HardDenied { .. }
        ));
        // Local UNC / Win32 device paths must be HardDenied!
        assert!(matches!(
            evaluate_read_file(r"\\attacker\share\x", true, Some(&root), &protected, None),
            PolicyVerdict::HardDenied { .. }
        ));
        assert!(matches!(
            evaluate_read_file(r"\\?\C:\Users\a\x", true, Some(&root), &protected, None),
            PolicyVerdict::HardDenied { .. }
        ));
        // Remote sudo path with fish-breaking quote/backslash must be HardDenied!
        assert!(matches!(
            evaluate_file_edit(r"/tmp/a\';id;#", false, true, None, &protected),
            PolicyVerdict::HardDenied { .. }
        ));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn detects_obfuscated_sudo_and_restricts_sudo_stdin_strictly() {
        assert!(command_uses_sudo("FOO=1 sudo exportfs -ra"));
        assert!(command_uses_sudo("env sudo systemctl reload nfs"));
        assert!(command_uses_sudo("'sudo' id"));
        assert!(command_uses_sudo("pkexec id"));

        assert!(command_supports_sudo_stdin("sudo exportfs -ra"));
        assert!(command_supports_sudo_stdin("sudo systemctl reload nfs-kernel-server"));
        assert!(!command_supports_sudo_stdin("sudo sh -c 'base64'"));
        assert!(!command_supports_sudo_stdin("sudo cat /etc/exports"));
        assert!(!command_supports_sudo_stdin("sudo echo 'x\\' '; head -c 100; #'"));
        assert!(!command_supports_sudo_stdin("sudo -u root id"));
        assert!(!command_supports_sudo_stdin("head -c 100; sudo true"));
    }

    #[test]
    fn escapes_bidi_and_hidden_chars_in_diff_hunks() {
        let old = "allow = false\n";
        let new = "allow = true \u{202E}# hidden\n";
        let diff = compute_line_diff(old, new);
        let (hunks, had_hidden) = compact_diff_hunks(&diff, 2);
        assert!(had_hidden);
        assert!(hunks.iter().any(|h| matches!(
            h,
            Some(DiffLine::Added(s)) if s.contains("\\u{202e}")
        )));
    }
}
