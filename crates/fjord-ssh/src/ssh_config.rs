//! Parser for OpenSSH client configuration files (`~/.ssh/config`).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

/// A concrete host entry parsed from `~/.ssh/config`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedSshHost {
    pub alias: String,
    pub hostname: String,
    pub port: u16,
    pub username: Option<String>,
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

/// Load and parse a specific OpenSSH config file.
pub fn load_ssh_config_file(path: &Path) -> Result<Vec<ImportedSshHost>, String> {
    let content = fs::read_to_string(path)
        .map_err(|err| format!("Could not read {}: {err}", path.display()))?;
    Ok(parse_ssh_config_str(&content))
}

#[derive(Default)]
struct BlockState {
    aliases: Vec<String>,
    hostname: Option<String>,
    user: Option<String>,
    port: Option<u16>,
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
            if alias.contains('*')
                || alias.contains('?')
                || alias.starts_with('!')
                || alias.is_empty()
            {
                continue;
            }
            if !seen.insert(alias.to_lowercase()) {
                continue;
            }
            let hostname = block.hostname.clone().unwrap_or_else(|| alias.clone());
            results.push(ImportedSshHost {
                alias,
                hostname,
                port: block.port.unwrap_or(22),
                username: block.user.clone(),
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
                if let Some(block) = current.as_mut() {
                    if block.hostname.is_none() {
                        block.hostname = Some(value.trim_matches('"').to_string());
                    }
                }
            }
            "user" => {
                if let Some(block) = current.as_mut() {
                    if block.user.is_none() {
                        block.user = Some(value.trim_matches('"').to_string());
                    }
                }
            }
            "port" => {
                if let Some(block) = current.as_mut() {
                    if block.port.is_none() {
                        if let Ok(port) = value.trim_matches('"').parse::<u16>() {
                            block.port = Some(port);
                        }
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

        assert_eq!(hosts[1].alias, "staging=backup");
        assert_eq!(hosts[1].hostname, "staging.internal");
        assert_eq!(hosts[1].username.as_deref(), Some("ops"));
        assert_eq!(hosts[1].port, 22);
    }
}
