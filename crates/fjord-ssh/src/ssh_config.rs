//! Parser for OpenSSH client configuration files (`~/.ssh/config`).

use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::ssh::{validate_ssh_env_var, validate_ssh_host, validate_ssh_username};

const MAX_SSH_CONFIG_BYTES: u64 = 1024 * 1024;
const MAX_IMPORTED_HOSTS: usize = 2_000;

/// A concrete host entry parsed from `~/.ssh/config`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedSshHost {
    pub alias: String,
    pub hostname: String,
    pub port: u16,
    pub username: Option<String>,
    pub proxy_jump: Option<String>,
    pub forward_agent: bool,
    pub env_vars: Vec<(String, String)>,
}

/// Default location of the user's OpenSSH config (`~/.ssh/config`).
pub fn default_ssh_config_path() -> Option<PathBuf> {
    #[cfg(unix)]
    let home = std::env::var_os("HOME").map(PathBuf::from);
    #[cfg(windows)]
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from);
    home.map(|h| h.join(".ssh").join("config"))
}

/// Load and parse `~/.ssh/config` from the user's home directory.
pub fn load_default_ssh_config() -> Result<Vec<ImportedSshHost>, String> {
    let Some(path) = default_ssh_config_path() else {
        return Err("Could not determine home directory".to_string());
    };
    load_ssh_config_file(&path)
}

/// Load and parse a specific OpenSSH config file (refusing symlinks and files > 1 MiB).
pub fn load_ssh_config_file(path: &Path) -> Result<Vec<ImportedSshHost>, String> {
    if let Some(parent) = path.parent()
        && let Ok(pmeta) = fs::symlink_metadata(parent)
        && (pmeta.file_type().is_symlink() || !pmeta.file_type().is_dir())
    {
        return Err(format!(
            "Refusing symlinked SSH config parent directory: {}",
            parent.display()
        ));
    }
    let lmeta = fs::symlink_metadata(path)
        .map_err(|err| format!("Could not inspect {}: {err}", path.display()))?;
    if !lmeta.file_type().is_file() {
        return Err(format!(
            "Refusing to read symlink or non-regular file: {}",
            path.display()
        ));
    }
    if lmeta.len() > MAX_SSH_CONFIG_BYTES {
        return Err(format!(
            "SSH config file exceeds {} bytes limit",
            MAX_SSH_CONFIG_BYTES
        ));
    }

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|err| format!("Could not open {}: {err}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|err| format!("Could not stat {}: {err}", path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err("Refusing to read non-regular SSH config".to_string());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err("SSH config changed while opening".to_string());
        }
        if (fmeta.mode() & 0o022) != 0 {
            return Err(format!(
                "Refusing group/world-writable SSH config: {}",
                path.display()
            ));
        }
        if let Ok(uid) = crate::agent::current_user_uid()
            && fmeta.uid() != uid
            && fmeta.uid() != 0
        {
            return Err(format!(
                "Refusing SSH config owned by another user: {}",
                path.display()
            ));
        }
    }

    let mut bytes = Vec::with_capacity((fmeta.len() as usize).min(64 * 1024));
    file.take(MAX_SSH_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| format!("Could not read {}: {err}", path.display()))?;
    if bytes.len() as u64 > MAX_SSH_CONFIG_BYTES {
        return Err(format!(
            "SSH config file exceeds {} bytes limit",
            MAX_SSH_CONFIG_BYTES
        ));
    }

    let content = String::from_utf8(bytes)
        .map_err(|_| format!("{} is not valid UTF-8", path.display()))?;
    Ok(parse_ssh_config_str(&content))
}

#[derive(Default)]
struct BlockState {
    patterns: Vec<String>,
    hostname: Option<String>,
    user: Option<String>,
    port: Option<u16>,
    /// Preserves explicit `ProxyJump none` so a later wildcard block cannot re-enable a jump host.
    proxy_jump: Option<String>,
    forward_agent: Option<bool>,
    env_vars: Vec<(String, String)>,
}

fn is_concrete_host_alias(alias: &str) -> bool {
    !alias.is_empty()
        && alias.len() <= 253
        && !alias.starts_with('-')
        && !alias.starts_with('!')
        && !alias.contains('*')
        && !alias.contains('?')
        && !alias.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, '/' | '\\' | '@' | '\0' | ',' | '#' | '|' | '[' | ']' | ':')
        })
}

/// Match an OpenSSH `Host` pattern list (`*`, `?`, and `!negation`, case-insensitive).
fn host_matches_block_patterns(alias: &str, patterns: &[String]) -> bool {
    let target = alias.to_ascii_lowercase();
    let mut matched = false;
    for raw in patterns {
        if raw.is_empty() {
            continue;
        }
        if let Some(neg) = raw.strip_prefix('!') {
            if wildcard_match_ascii(&neg.to_ascii_lowercase(), &target) {
                return false;
            }
        } else if wildcard_match_ascii(&raw.to_ascii_lowercase(), &target) {
            matched = true;
        }
    }
    matched
}

/// Returns `true` when `patterns` explicitly names `alias` (no wildcards) and does not negate it.
fn host_explicitly_named_in_block(alias: &str, patterns: &[String]) -> bool {
    let target = alias.to_ascii_lowercase();
    let mut exact = false;
    for raw in patterns {
        if let Some(neg) = raw.strip_prefix('!') {
            if wildcard_match_ascii(&neg.to_ascii_lowercase(), &target) {
                return false;
            }
        } else if !raw.contains('*') && !raw.contains('?') && raw.to_ascii_lowercase() == target {
            exact = true;
        }
    }
    exact
}

fn wildcard_match_ascii(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_idx = Some(pi);
            match_ti = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_ti += 1;
            ti = match_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Parse OpenSSH config text into concrete (non-wildcard) host definitions.
///
/// Follows OpenSSH first-match-wins semantics per parameter across duplicate `Host` blocks
/// and matching wildcard blocks (`Host *.example.com`, `Host *`, `!negation`).
/// Security boundary: `ForwardAgent` is only honored from explicit concrete `Host` blocks
/// (never inherited from wildcard patterns such as `Host *`).
pub fn parse_ssh_config_str(input: &str) -> Vec<ImportedSshHost> {
    let mut blocks: Vec<BlockState> = Vec::new();
    let mut current: Option<BlockState> = None;

    for raw_line in input.lines() {
        let line = strip_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        let Some((keyword, value)) = split_keyword_value(line) else {
            continue;
        };
        let key_lower = keyword.to_ascii_lowercase();
        match key_lower.as_str() {
            "host" => {
                if let Some(block) = current.take() {
                    blocks.push(block);
                }
                let patterns = value
                    .split_whitespace()
                    .map(|s| s.trim_matches('"').to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                current = Some(BlockState {
                    patterns,
                    ..Default::default()
                });
            }
            "match" => {
                if let Some(block) = current.take() {
                    blocks.push(block);
                }
            }
            "hostname" => {
                if let Some(block) = current.as_mut()
                    && block.hostname.is_none()
                {
                    block.hostname = Some(value.trim_matches('"').to_string());
                }
            }
            "user" => {
                if let Some(block) = current.as_mut()
                    && block.user.is_none()
                {
                    block.user = Some(value.trim_matches('"').to_string());
                }
            }
            "port" => {
                if let Some(block) = current.as_mut()
                    && block.port.is_none()
                    && let Ok(port) = value.trim_matches('"').parse::<u16>()
                {
                    block.port = Some(port);
                }
            }
            "proxyjump" => {
                if let Some(block) = current.as_mut()
                    && block.proxy_jump.is_none()
                {
                    let trimmed = value.trim_matches('"').trim();
                    if trimmed.eq_ignore_ascii_case("none") {
                        block.proxy_jump = Some("none".to_string());
                    } else if !trimmed.is_empty() && trimmed.len() <= 512 {
                        let hops: Vec<&str> = trimmed.split(',').map(str::trim).collect();
                        if !hops.is_empty()
                            && hops.len() <= 4
                            && hops
                                .iter()
                                .all(|h| crate::ssh::SshConfig::parse_target(h).is_ok())
                        {
                            block.proxy_jump = Some(hops.join(","));
                        }
                    }
                }
            }
            "forwardagent" => {
                if let Some(block) = current.as_mut()
                    && block.forward_agent.is_none()
                {
                    let trimmed = value.trim_matches('"').trim();
                    if trimmed.eq_ignore_ascii_case("yes") {
                        block.forward_agent = Some(true);
                    } else if trimmed.eq_ignore_ascii_case("no") {
                        block.forward_agent = Some(false);
                    }
                }
            }
            "setenv" => {
                if let Some(block) = current.as_mut() {
                    for (k, v) in parse_openssh_setenv_tokens(value) {
                        if block.env_vars.len() < 32
                            && !block.env_vars.iter().any(|(ek, _)| ek == &k)
                        {
                            block.env_vars.push((k, v));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if let Some(block) = current.take() {
        blocks.push(block);
    }

    // Collect distinct concrete host aliases in declaration order.
    let mut concrete_aliases: Vec<String> = Vec::new();
    let mut seen_aliases = HashSet::new();
    for block in &blocks {
        for pat in &block.patterns {
            if concrete_aliases.len() >= MAX_IMPORTED_HOSTS {
                break;
            }
            if is_concrete_host_alias(pat) && seen_aliases.insert(pat.to_ascii_lowercase()) {
                concrete_aliases.push(pat.clone());
            }
        }
    }

    let mut results = Vec::with_capacity(concrete_aliases.len());
    for alias in concrete_aliases {
        let mut hostname: Option<String> = None;
        let mut user: Option<String> = None;
        let mut port: Option<u16> = None;
        let mut proxy_jump: Option<String> = None;
        let mut forward_agent: Option<bool> = None;
        let mut env_vars: Vec<(String, String)> = Vec::new();

        for block in &blocks {
            if !host_matches_block_patterns(&alias, &block.patterns) {
                continue;
            }
            let explicit = host_explicitly_named_in_block(&alias, &block.patterns);
            if hostname.is_none() && explicit && let Some(h) = &block.hostname {
                hostname = Some(h.clone());
            }
            if user.is_none() && let Some(u) = &block.user {
                user = Some(u.clone());
            }
            if port.is_none() && let Some(p) = block.port {
                port = Some(p);
            }
            if proxy_jump.is_none() && let Some(pj) = &block.proxy_jump {
                proxy_jump = Some(pj.clone());
            }
            if forward_agent.is_none()
                && let Some(fa) = block.forward_agent
                && (!fa || explicit)
            {
                forward_agent = Some(fa);
            }
            for (k, v) in &block.env_vars {
                if env_vars.len() < 32 && !env_vars.iter().any(|(ek, _)| ek == k) {
                    env_vars.push((k.clone(), v.clone()));
                }
            }
        }

        let resolved_hostname = hostname.unwrap_or_else(|| alias.clone());
        if validate_ssh_host(&resolved_hostname).is_err() {
            continue;
        }
        let resolved_port = port.unwrap_or(22);
        if resolved_port == 0 {
            continue;
        }
        let resolved_username = user.filter(|u| validate_ssh_username(u).is_ok());
        let resolved_proxy_jump =
            proxy_jump.filter(|pj| !pj.eq_ignore_ascii_case("none") && !pj.trim().is_empty());

        results.push(ImportedSshHost {
            alias,
            hostname: resolved_hostname,
            port: resolved_port,
            username: resolved_username,
            proxy_jump: resolved_proxy_jump,
            forward_agent: forward_agent.unwrap_or(false),
            env_vars,
        });
    }

    results
}

fn strip_comment(line: &str) -> &str {
    match line.find('#') {
        Some(idx) => &line[..idx],
        None => line,
    }
}

/// Parse OpenSSH `SetEnv` tokens (whitespace-separated `KEY=VALUE` or `KEY="val with spaces"`).
fn parse_openssh_setenv_tokens(value: &str) -> Vec<(String, String)> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    for ch in value.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_ascii_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }

    let mut out = Vec::new();
    for tok in tokens {
        if let Some((k, v)) = tok.split_once('=')
            && validate_ssh_env_var(k, v).is_ok()
        {
            out.push((k.to_string(), v.to_string()));
        }
    }
    out
}

fn split_keyword_value(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut split_idx = None;
    for (i, &b) in bytes.iter().enumerate() {
        if b.is_ascii_whitespace() || b == b'=' {
            split_idx = Some(i);
            break;
        }
    }
    let idx = split_idx?;
    let key = line[..idx].trim();
    let rest = line[idx + 1..].trim_start_matches([' ', '\t', '=']).trim();
    if key.is_empty() || rest.is_empty() {
        return None;
    }
    Some((key, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hosts_and_skips_wildcards() {
        let cfg = r#"
# Global defaults
Host *
    ServerAliveInterval 60

Host prod-api
    HostName 10.20.30.40
    User deploy
    Port 2222
    ProxyJump bastion.example.com

Host staging=backup
    HostName=staging.internal
    User=ops

Host web-* !web-bad
    User ignored
"#;
        let hosts = parse_ssh_config_str(cfg);
        assert_eq!(hosts.len(), 2);
        assert_eq!(hosts[0].alias, "prod-api");
        assert_eq!(hosts[0].hostname, "10.20.30.40");
        assert_eq!(hosts[0].username.as_deref(), Some("deploy"));
        assert_eq!(hosts[0].port, 2222);
        assert_eq!(hosts[0].proxy_jump.as_deref(), Some("bastion.example.com"));

        assert_eq!(hosts[1].alias, "staging=backup");
        assert_eq!(hosts[1].hostname, "staging.internal");
        assert_eq!(hosts[1].username.as_deref(), Some("ops"));
        assert_eq!(hosts[1].port, 22);
    }

    #[test]
    fn skips_malicious_or_invalid_ssh_config_entries() {
        let cfg = r#"
Host -evil-flag
    HostName good.example.com

Host bad-port
    HostName good.example.com
    Port 0

Host bad-host
    HostName -oProxyCommand=evil

Host safe-host
    HostName ok.example.com
    User -baduser
    Port 2200
"#;
        let hosts = parse_ssh_config_str(cfg);
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].alias, "safe-host");
        assert_eq!(hosts[0].hostname, "ok.example.com");
        assert_eq!(hosts[0].port, 2200);
        // Invalid leading-dash username is stripped rather than imported.
        assert!(hosts[0].username.is_none());
    }

    #[test]
    fn merges_duplicate_host_blocks_and_wildcard_defaults_first_match_wins() {
        let cfg = r#"
Host prod-api
    HostName 10.0.1.50
    User primary

Host prod-api
    User ignored-second-user
    Port 2222
    ForwardAgent yes

Host direct.prod
    HostName 10.0.1.60
    ProxyJump none

Host api.prod
    HostName 10.0.1.70

Host legacy.prod
    HostName 10.0.1.80

Host *.prod !legacy.prod
    User ops
    Port 2200
    ProxyJump bastion.example.com
    ForwardAgent yes

Host *
    User fallback
    Port 2299
"#;
        let hosts = parse_ssh_config_str(cfg);
        assert_eq!(hosts.len(), 4);

        // Duplicate `Host prod-api` blocks merge unset fields (first-match-wins).
        let prod = hosts.iter().find(|h| h.alias == "prod-api").unwrap();
        assert_eq!(prod.hostname, "10.0.1.50");
        assert_eq!(prod.username.as_deref(), Some("primary"));
        assert_eq!(prod.port, 2222);
        assert!(prod.forward_agent);

        // Explicit `ProxyJump none` overrides later wildcard `ProxyJump`.
        let direct = hosts.iter().find(|h| h.alias == "direct.prod").unwrap();
        assert_eq!(direct.username.as_deref(), Some("ops"));
        assert_eq!(direct.port, 2200);
        assert_eq!(direct.proxy_jump, None);
        assert!(!direct.forward_agent);

        // Wildcard block supplies User/Port/ProxyJump, but never auto-enables ForwardAgent.
        let api = hosts.iter().find(|h| h.alias == "api.prod").unwrap();
        assert_eq!(api.username.as_deref(), Some("ops"));
        assert_eq!(api.port, 2200);
        assert_eq!(api.proxy_jump.as_deref(), Some("bastion.example.com"));
        assert!(!api.forward_agent);

        // Negated `!legacy.prod` skips `*.prod` block and falls through to `Host *`.
        let legacy = hosts.iter().find(|h| h.alias == "legacy.prod").unwrap();
        assert_eq!(legacy.username.as_deref(), Some("fallback"));
        assert_eq!(legacy.port, 2299);
        assert_eq!(legacy.proxy_jump, None);
        assert!(!legacy.forward_agent);
    }

    #[test]
    fn parses_openssh_setenv_with_quotes_and_first_match_wins() {
        let cfg = r#"
Host app
    HostName 10.1.2.3
    SetEnv EDITOR=nvim GREETING="hello world"

Host *
    SetEnv EDITOR=nano LANG=en_US.UTF-8
"#;
        let hosts = parse_ssh_config_str(cfg);
        assert_eq!(hosts.len(), 1);
        assert_eq!(
            hosts[0].env_vars,
            vec![
                ("EDITOR".to_string(), "nvim".to_string()),
                ("GREETING".to_string(), "hello world".to_string()),
                ("LANG".to_string(), "en_US.UTF-8".to_string()),
            ]
        );
    }

    #[test]
    fn wildcard_forward_agent_no_takes_precedence_over_later_yes() {
        let cfg = r#"
Host *
    ForwardAgent no

Host bastion
    HostName 10.10.0.1
    ForwardAgent yes
"#;
        let hosts = parse_ssh_config_str(cfg);
        assert_eq!(hosts.len(), 1);
        assert!(
            !hosts[0].forward_agent,
            "earlier Host * ForwardAgent no must win per OpenSSH first-match-wins"
        );
    }
}
