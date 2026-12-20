//! OpenSSH `known_hosts` `@cert-authority` and `@revoked` verification.
//!
//! Supplements `russh::keys::known_hosts` (which checks plain host keys and hashed
//! `|1|...` hostnames) with OpenSSH certificate authority validation and revocation
//! enforcement.

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use russh::keys::ssh_key::certificate::CertType;
use russh::keys::{Certificate, HashAlg, PublicKey, parse_public_key_base64};

/// Result of checking a server-presented OpenSSH host certificate against `known_hosts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertCheckOutcome {
    /// Certificate was signed by a trusted `@cert-authority`, valid at `now`, and matches the host.
    TrustedCa { ca_fingerprint: String },
    /// Either the certificate's public key or its signing CA is listed under `@revoked`.
    Revoked { line: usize },
    /// A matching `@cert-authority` exists (or cert itself is malformed/invalid), and verification failed.
    Invalid(String),
    /// No `@cert-authority` entry in `known_hosts` matches this host/port.
    NoMatchingCa,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Marker {
    CertAuthority,
    Revoked,
}

#[derive(Debug, Clone)]
struct MarkedEntry {
    line: usize,
    marker: Marker,
    patterns: String,
    key: PublicKey,
}

/// Default path to the user's OpenSSH `known_hosts` file (`~/.ssh/known_hosts`).
pub fn default_known_hosts_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    #[cfg(windows)]
    let home = std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .or(home);
    home.map(|dir| dir.join(".ssh").join("known_hosts"))
}

/// Returns `true` if `~/.ssh/known_hosts` contains at least one `@cert-authority` matching `(host, port)`.
pub fn has_cert_authority_for_host(host: &str, port: u16) -> bool {
    let Some(path) = default_known_hosts_path() else {
        return false;
    };
    has_cert_authority_for_host_in_path(host, port, &path)
}

pub fn has_cert_authority_for_host_in_path(host: &str, port: u16, path: &Path) -> bool {
    let Ok(entries) = load_marked_entries(path) else {
        return false;
    };
    entries
        .iter()
        .any(|e| e.marker == Marker::CertAuthority && match_host_patterns(host, port, &e.patterns))
}

/// Returns the 1-based line number if `key` is explicitly `@revoked` for `(host, port)` in `~/.ssh/known_hosts`.
pub fn check_revoked(host: &str, port: u16, key: &PublicKey) -> Option<usize> {
    let path = default_known_hosts_path()?;
    check_revoked_in_path(host, port, key, &path)
}

pub fn check_revoked_in_path(
    host: &str,
    port: u16,
    key: &PublicKey,
    path: &Path,
) -> Option<usize> {
    let entries = load_marked_entries(path).ok()?;
    for entry in entries {
        if entry.marker == Marker::Revoked
            && match_host_patterns(host, port, &entry.patterns)
            && entry.key.key_data() == key.key_data()
        {
            return Some(entry.line);
        }
    }
    None
}

/// Validate a server-presented OpenSSH host certificate against `~/.ssh/known_hosts`.
pub fn verify_server_certificate(host: &str, port: u16, cert: &Certificate) -> CertCheckOutcome {
    let Some(path) = default_known_hosts_path() else {
        return CertCheckOutcome::NoMatchingCa;
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    verify_server_certificate_in_path(host, port, cert, now, &path)
}

pub fn verify_server_certificate_in_path(
    host: &str,
    port: u16,
    cert: &Certificate,
    now_unix: u64,
    path: &Path,
) -> CertCheckOutcome {
    let entries = match load_marked_entries(path) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return CertCheckOutcome::NoMatchingCa;
        }
        Err(err) => {
            return CertCheckOutcome::Invalid(format!("failed to read known_hosts: {err}"));
        }
    };

    // 1. Honor `@revoked` for both the host key inside the cert and the signing CA key.
    let cert_pubkey = PublicKey::from(cert.public_key().clone());
    let ca_pubkey = PublicKey::from(cert.signature_key().clone());
    for entry in &entries {
        if entry.marker == Marker::Revoked
            && match_host_patterns(host, port, &entry.patterns)
            && (entry.key.key_data() == cert_pubkey.key_data()
                || entry.key.key_data() == ca_pubkey.key_data())
        {
            return CertCheckOutcome::Revoked { line: entry.line };
        }
    }

    // 2. Collect trusted `@cert-authority` fingerprints matching `(host, port)`.
    let ca_fps: Vec<_> = entries
        .iter()
        .filter(|e| {
            e.marker == Marker::CertAuthority && match_host_patterns(host, port, &e.patterns)
        })
        .map(|e| e.key.fingerprint(HashAlg::Sha256))
        .collect();

    if ca_fps.is_empty() {
        return CertCheckOutcome::NoMatchingCa;
    }

    // 3. Require a Host certificate (never accept a User cert for a server).
    if cert.cert_type() != CertType::Host {
        return CertCheckOutcome::Invalid(format!(
            "server presented non-host certificate type ({:?})",
            cert.cert_type()
        ));
    }

    // 4. Verify host principal matches (empty valid_principals = wildcard cert in OpenSSH).
    let principals = cert.valid_principals();
    if !principals.is_empty()
        && !principals
            .iter()
            .any(|p| p.eq_ignore_ascii_case(host))
    {
        return CertCheckOutcome::Invalid(format!(
            "host certificate principals do not include `{host}`"
        ));
    }

    // 5. Cryptographically verify CA signature, trusted CA fingerprint, and validity window.
    if let Err(err) = cert.validate_at(now_unix, ca_fps.iter()) {
        return CertCheckOutcome::Invalid(format!("host certificate validation failed: {err}"));
    }

    CertCheckOutcome::TrustedCa {
        ca_fingerprint: ca_pubkey.fingerprint(HashAlg::Sha256).to_string(),
    }
}

fn load_marked_entries(path: &Path) -> std::io::Result<Vec<MarkedEntry>> {
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    let mut out = Vec::new();
    for (idx, line_res) in reader.lines().enumerate() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(first) = parts.next() else {
            continue;
        };
        let marker = match first {
            "@cert-authority" => Marker::CertAuthority,
            "@revoked" => Marker::Revoked,
            _ => continue,
        };
        let (Some(patterns), Some(_key_type), Some(key_b64)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if let Ok(key) = parse_public_key_base64(key_b64) {
            out.push(MarkedEntry {
                line: idx + 1,
                marker,
                patterns: patterns.to_string(),
                key,
            });
        }
    }
    Ok(out)
}

/// Match `(host, port)` against an OpenSSH comma-separated `known_hosts` pattern list
/// supporting `*`, `?`, `[host]:port`, and `!negation`.
pub fn match_host_patterns(host: &str, port: u16, patterns: &str) -> bool {
    let target = if port == 22 {
        host.to_ascii_lowercase()
    } else {
        format!("[{}]:{port}", host.to_ascii_lowercase())
    };
    let mut matched = false;
    for raw in patterns.split(',') {
        let pat = raw.trim();
        if pat.is_empty() {
            continue;
        }
        if let Some(neg) = pat.strip_prefix('!') {
            if wildcard_match(&neg.to_ascii_lowercase(), &target) {
                return false;
            }
        } else if wildcard_match(&pat.to_ascii_lowercase(), &target) {
            matched = true;
        }
    }
    matched
}

/// Iterative glob matcher supporting `*` (0+ chars) and `?` (1 char) without backtracking blowup.
fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::PrivateKey;
    use russh::keys::ssh_key::certificate;

    fn test_ed25519_key(seed: u8) -> PrivateKey {
        let kp = russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&[seed; 32]);
        PrivateKey::from(kp)
    }

    fn build_host_cert(
        host_key: &PrivateKey,
        ca_key: &PrivateKey,
        cert_type: CertType,
        principals: &[&str],
        valid_after: u64,
        valid_before: u64,
    ) -> Certificate {
        let nonce = [0x42u8; 32];
        let mut builder = certificate::Builder::new(
            nonce,
            host_key.public_key(),
            valid_after,
            valid_before,
        )
        .expect("cert builder");
        builder.serial(42).expect("serial");
        builder.key_id("test-host-cert").expect("key_id");
        builder.cert_type(cert_type).expect("cert_type");
        for p in principals {
            builder.valid_principal(*p).expect("principal");
        }
        builder.sign(ca_key).expect("sign cert")
    }

    #[test]
    fn matches_openssh_host_patterns_with_wildcards_ports_and_negation() {
        assert!(match_host_patterns("prod.example.com", 22, "*.example.com"));
        assert!(!match_host_patterns(
            "staging.example.com",
            22,
            "*.example.com,!staging.example.com"
        ));
        assert!(match_host_patterns(
            "db.internal",
            2222,
            "[*.internal]:2222"
        ));
        assert!(!match_host_patterns("db.internal", 22, "[*.internal]:2222"));
        assert!(match_host_patterns("node1.lan", 22, "node?.lan"));
    }

    #[test]
    fn verifies_host_certificates_and_enforces_revocation_and_principals() {
        let ca = test_ed25519_key(0x11);
        let other_ca = test_ed25519_key(0x22);
        let host = test_ed25519_key(0x33);

        let dir = std::env::temp_dir().join(format!("fjord-kh-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let kh = dir.join("known_hosts");

        let ca_line = format!(
            "@cert-authority *.example.com {}\n",
            ca.public_key().to_openssh().unwrap()
        );
        std::fs::write(&kh, &ca_line).unwrap();

        assert!(has_cert_authority_for_host_in_path(
            "app.example.com",
            22,
            &kh
        ));
        assert!(!has_cert_authority_for_host_in_path("other.org", 22, &kh));

        let good_cert = build_host_cert(
            &host,
            &ca,
            CertType::Host,
            &["app.example.com"],
            1_000,
            2_000,
        );
        assert!(matches!(
            verify_server_certificate_in_path("app.example.com", 22, &good_cert, 1_500, &kh),
            CertCheckOutcome::TrustedCa { .. }
        ));

        // Expired certificate fails closed.
        assert!(matches!(
            verify_server_certificate_in_path("app.example.com", 22, &good_cert, 2_500, &kh),
            CertCheckOutcome::Invalid(_)
        ));

        // Principal mismatch fails closed.
        assert!(matches!(
            verify_server_certificate_in_path("wrong.example.com", 22, &good_cert, 1_500, &kh),
            CertCheckOutcome::Invalid(_)
        ));

        // User cert presented as host cert fails closed.
        let user_cert = build_host_cert(
            &host,
            &ca,
            CertType::User,
            &["app.example.com"],
            1_000,
            2_000,
        );
        assert!(matches!(
            verify_server_certificate_in_path("app.example.com", 22, &user_cert, 1_500, &kh),
            CertCheckOutcome::Invalid(_)
        ));

        // Untrusted CA fails closed.
        let untrusted_cert = build_host_cert(
            &host,
            &other_ca,
            CertType::Host,
            &["app.example.com"],
            1_000,
            2_000,
        );
        assert!(matches!(
            verify_server_certificate_in_path("app.example.com", 22, &untrusted_cert, 1_500, &kh),
            CertCheckOutcome::Invalid(_)
        ));

        // Revoked host key fails closed even when signed by trusted CA.
        let revoked_line = format!(
            "{}@revoked *.example.com {}\n",
            ca_line,
            host.public_key().to_openssh().unwrap()
        );
        std::fs::write(&kh, &revoked_line).unwrap();
        assert!(matches!(
            verify_server_certificate_in_path("app.example.com", 22, &good_cert, 1_500, &kh),
            CertCheckOutcome::Revoked { line: 2 }
        ));
        assert_eq!(
            check_revoked_in_path("app.example.com", 22, host.public_key(), &kh),
            Some(2)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
