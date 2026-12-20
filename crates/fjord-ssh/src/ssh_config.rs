//! Parser for OpenSSH client configuration files (`~/.ssh/config`).

use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::ssh::{validate_ssh_host, validate_ssh_username};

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
    aliases: Vec<String>,
    hostname: Option<String>,
    user: Option<String>,
    port: Option<u16>,
    proxy_jump: Option<String>,
    forward_agent: Option<bool>,
}

/// Parse OpenSSH config text into concrete (non-wildcard) host definitions.
pub fn parse_ssh_config_str(input: &str) -> Vec<ImportedSshHost> {
    let mut results = Vec::new();
    let mut seen_aliases = HashSet::new();
    let mut current: Option<BlockState> = None;

    let flush = |block: Option<BlockState>,
                 results: &mut Vec<ImportedSshHost>,
                 seen: &mut HashSet<String>| {
        let Some(block) = block else {
            return;
        };
        for alias in block.aliases {
            if results.len() >= MAX_IMPORTED_HOSTS {
                break;
            }
            if alias.contains('*')
                || alias.contains('?')
                || alias.starts_with('!')
                || alias.is_empty()
                || validate_ssh_host(&alias).is_err()
            {
                continue;
            }
            if !seen.insert(alias.to_lowercase()) {
                continue;
            }
            let hostname = block.hostname.clone().unwrap_or_else(|| alias.clone());
            if validate_ssh_host(&hostname).is_err() {
                continue;
            }
            let port = block.port.unwrap_or(22);
            if port == 0 {
                continue;
            }
            let username = block
                .user
                .clone()
                .filter(|u| validate_ssh_username(u).is_ok());
            let proxy_jump = block
                .proxy_jump
                .clone()
                .filter(|pj| !pj.eq_ignore_ascii_case("none") && !pj.trim().is_empty());
            results.push(ImportedSshHost {
                alias,
                hostname,
                port,
                username,
                proxy_jump,
                forward_agent: block.forward_agent.unwrap_or(false),
            });
        }
    };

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
                flush(current.take(), &mut results, &mut seen_aliases);
                let aliases = value
                    .split_whitespace()
                    .map(|s| s.trim_matches('"').to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                current = Some(BlockState {
                    aliases,
                    ..Default::default()
                });
            }
            "match" => {
                flush(current.take(), &mut results, &mut seen_aliases);
            }
            "hostname" => {
                if let Some(block) = current.as_mut()
                    && block.hostname.is_none() {
                        block.hostname = Some(value.trim_matches('"').to_string());
                    }
            }
            "user" => {
                if let Some(block) = current.as_mut()
                    && block.user.is_none() {
                        block.user = Some(value.trim_matches('"').to_string());
                    }
            }
            "port" => {
                if let Some(block) = current.as_mut()
                    && block.port.is_none()
                        && let Ok(port) = value.trim_matches('"').parse::<u16>() {
                            block.port = Some(port);
                        }
            }
            "proxyjump" => {
                if let Some(block) = current.as_mut()
                    && block.proxy_jump.is_none()
                {
                    let trimmed = value.trim_matches('"').trim();
                    if !trimmed.is_empty()
                        && trimmed.len() <= 512
                        && !trimmed.eq_ignore_ascii_case("none")
                    {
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
            _ => {}
        }
    }

    flush(current, &mut results, &mut seen_aliases);
    results
}

fn strip_comment(line: &str) -> &str {
    match line.find('#') {
        Some(idx) => &line[..idx],
        None => line,
    }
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
}
