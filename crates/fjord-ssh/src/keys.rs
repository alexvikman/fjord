//! Pure-Rust SSH key generation, OpenSSH private-key import, and one-click `authorized_keys`
//! deployment over SSH (`ssh-copy-id` equivalent with zero shell-argument interpolation).

use std::time::Duration;

use russh::ChannelMsg;
use russh::keys::ssh_key::LineEnding;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::{Algorithm, HashAlg, PrivateKey, PublicKey, decode_secret_key};
use zeroize::{Zeroize, Zeroizing};

use crate::ssh::{SshConfig, acquire_pooled_session, runtime};

const MAX_IMPORTED_PEM_BYTES: usize = 64 * 1024;
const DEPLOY_KEY_TIMEOUT: Duration = Duration::from_secs(20);

/// Generated or imported SSH keypair ready to be stored encrypted inside `fjord-vault`.
#[derive(Clone)]
pub struct GeneratedSshKey {
    /// Human-readable algorithm label (e.g. `"Ed25519"`, `"ECDSA"`, `"RSA"`).
    pub algorithm: String,
    /// Canonical single-line OpenSSH public key (`ssh-ed25519 AAAA... comment`).
    pub public_key: String,
    /// Unencrypted OpenSSH private key PEM (zeroized on drop; encrypted at rest by `fjord-vault`).
    pub private_key_pem: Zeroizing<String>,
    /// Canonical SHA-256 fingerprint (`SHA256:...`).
    pub fingerprint: String,
    /// Sanitized comment attached to the key.
    pub comment: String,
}

impl std::fmt::Debug for GeneratedSshKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratedSshKey")
            .field("algorithm", &self.algorithm)
            .field("fingerprint", &self.fingerprint)
            .field("private_key_pem", &"[REDACTED]")
            .finish()
    }
}

/// Outcome of deploying a public key to a remote host's `~/.ssh/authorized_keys`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeployKeyOutcome {
    /// Key was newly appended to `~/.ssh/authorized_keys`.
    Installed,
    /// Key was already present in `~/.ssh/authorized_keys` (no duplicate added).
    AlreadyPresent,
}

fn sanitize_key_comment(comment: &str) -> String {
    comment
        .chars()
        .filter(|&c| !c.is_control() && c != '\n' && c != '\r')
        .take(128)
        .collect::<String>()
        .trim()
        .to_string()
}

fn algorithm_display_name(alg: &Algorithm) -> String {
    match alg {
        Algorithm::Ed25519 => "Ed25519".to_string(),
        Algorithm::Rsa { .. } => "RSA".to_string(),
        Algorithm::Ecdsa { curve } => format!("ECDSA ({curve})"),
        other => other.to_string(),
    }
}

fn build_key_summary(key: &PrivateKey, comment_override: Option<&str>) -> Result<GeneratedSshKey, String> {
    let comment = comment_override
        .map(sanitize_key_comment)
        .unwrap_or_else(|| sanitize_key_comment(key.comment().as_ref()));

    let mut pub_key = key.public_key().clone();
    pub_key.set_comment(comment.clone());
    let public_key = pub_key
        .to_openssh()
        .map_err(|err| format!("Failed to format OpenSSH public key: {err}"))?;
    let fingerprint = pub_key.fingerprint(HashAlg::Sha256).to_string();
    let algorithm = algorithm_display_name(&pub_key.algorithm());

    let mut priv_for_pem = key.clone();
    priv_for_pem.set_comment(comment.clone());
    let pem_zeroizing = priv_for_pem
        .to_openssh(LineEnding::LF)
        .map_err(|err| format!("Failed to encode OpenSSH private key: {err}"))?;
    let private_key_pem = Zeroizing::new(pem_zeroizing.to_string());

    Ok(GeneratedSshKey {
        algorithm,
        public_key,
        private_key_pem,
        fingerprint,
        comment,
    })
}

/// Generate a fresh Ed25519 SSH keypair using the OS CSPRNG (`getrandom`).
pub fn generate_ed25519_key(comment: &str) -> Result<GeneratedSshKey, String> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|err| format!("OS CSPRNG error: {err}"))?;
    let keypair = Ed25519Keypair::from_seed(&seed);
    seed.zeroize();

    let clean_comment = sanitize_key_comment(comment);
    let key = PrivateKey::new(
        russh::keys::ssh_key::private::KeypairData::Ed25519(keypair),
        clean_comment.clone(),
    )
    .map_err(|err| format!("Failed to construct Ed25519 key: {err}"))?;

    build_key_summary(&key, Some(&clean_comment))
}

/// Import and validate an OpenSSH or PEM private key (optionally decrypting with `passphrase`).
///
/// The returned `private_key_pem` is normalized into unencrypted OpenSSH PEM format so it can be
/// stored directly inside `fjord-vault`'s Argon2id + XChaCha20-Poly1305 encrypted container.
pub fn import_private_key_pem(
    pem: &str,
    passphrase: Option<&str>,
) -> Result<GeneratedSshKey, String> {
    let trimmed = pem.trim();
    if trimmed.is_empty() {
        return Err("Private key text is empty".to_string());
    }
    if trimmed.len() > MAX_IMPORTED_PEM_BYTES {
        return Err("Private key exceeds 64 KiB safety limit".to_string());
    }
    let clean_pass = passphrase.filter(|p| !p.is_empty());
    let key = decode_secret_key(trimmed, clean_pass)
        .map_err(|err| format!("Could not decode SSH private key: {err}"))?;
    build_key_summary(&key, None)
}

/// Compute the canonical `SHA256:...` fingerprint from an unencrypted OpenSSH private key PEM.
pub(crate) fn fingerprint_from_private_key_pem(pem: &str) -> Option<String> {
    let key = decode_secret_key(pem.trim(), None).ok()?;
    Some(key.public_key().fingerprint(HashAlg::Sha256).to_string())
}

/// Strictly validate and canonicalize a single-line OpenSSH public key suitable for
/// `~/.ssh/authorized_keys` (rejects newlines, control characters, and malformed keys).
pub fn validate_authorized_key_line(public_key: &str) -> Result<String, String> {
    let trimmed = public_key.trim();
    if trimmed.is_empty() {
        return Err("Public key is empty".to_string());
    }
    if trimmed.contains('\n') || trimmed.contains('\r') || trimmed.contains('\0') {
        return Err("Public key must be a single line".to_string());
    }
    let mut parsed = PublicKey::from_openssh(trimmed)
        .map_err(|err| format!("Invalid OpenSSH public key: {err}"))?;
    let clean_comment = sanitize_key_comment(parsed.comment().as_ref());
    parsed.set_comment(clean_comment);
    let canonical = parsed
        .to_openssh()
        .map_err(|err| format!("Failed to serialize OpenSSH public key: {err}"))?;
    if canonical.contains('\n') || canonical.contains('\r') {
        return Err("Canonical OpenSSH public key unexpectedly contains newline".to_string());
    }
    Ok(canonical)
}

/// POSIX shell command that reads one OpenSSH public key line from stdin and idempotently appends
/// it to `$HOME/.ssh/authorized_keys` with strict `0700`/`0600` permissions.
const DEPLOY_KEY_REMOTE_CMD: &str = concat!(
    "sh -c 'umask 077 && mkdir -p \"$HOME/.ssh\" && chmod 700 \"$HOME/.ssh\" && ",
    "KEY=$(cat) && [ -n \"$KEY\" ] && ",
    "if [ -f \"$HOME/.ssh/authorized_keys\" ] && grep -qxF -- \"$KEY\" \"$HOME/.ssh/authorized_keys\"; then ",
    "echo FJORD_KEY_EXISTS; ",
    "else printf \"%s\\n\" \"$KEY\" >> \"$HOME/.ssh/authorized_keys\" && ",
    "chmod 600 \"$HOME/.ssh/authorized_keys\" && echo FJORD_KEY_ADDED; fi'"
);

/// Deploy an OpenSSH public key to a remote host's `~/.ssh/authorized_keys` over SSH.
///
/// The public key is validated locally and transmitted exclusively over channel stdin (never
/// interpolated into a shell command string), creating `~/.ssh` (`0700`) and `authorized_keys`
/// (`0600`) idempotently without duplicating an already-installed key.
pub fn deploy_authorized_key_blocking(
    config: SshConfig,
    public_key: &str,
) -> Result<DeployKeyOutcome, String> {
    let canonical_line = validate_authorized_key_line(public_key)?;
    config.validate()?;

    runtime().block_on(async move {
        let mut sink = |_bytes: &[u8]| {};
        let acquired = tokio::time::timeout(
            DEPLOY_KEY_TIMEOUT,
            acquire_pooled_session(&config, &mut sink),
        )
        .await
        .map_err(|_| "Timed out connecting to remote host while deploying SSH key".to_string())??;

        let exec_result = async {
            let mut channel = tokio::time::timeout(
                DEPLOY_KEY_TIMEOUT,
                acquired.handle.channel_open_session(),
            )
            .await
            .map_err(|_| "Timed out opening SSH session channel".to_string())?
            .map_err(|err| format!("Failed to open SSH session channel: {err}"))?;

            tokio::time::timeout(
                DEPLOY_KEY_TIMEOUT,
                channel.exec(true, DEPLOY_KEY_REMOTE_CMD),
            )
            .await
            .map_err(|_| "Timed out starting remote key-install command".to_string())?
            .map_err(|err| format!("Remote exec rejected: {err}"))?;

            let mut payload = canonical_line.into_bytes();
            payload.push(b'\n');
            tokio::time::timeout(DEPLOY_KEY_TIMEOUT, channel.data(payload.as_slice()))
                .await
                .map_err(|_| "Timed out sending public key to remote host".to_string())?
                .map_err(|err| format!("Failed sending public key: {err}"))?;
            tokio::time::timeout(DEPLOY_KEY_TIMEOUT, channel.eof())
                .await
                .map_err(|_| "Timed out closing stdin on remote host".to_string())?
                .map_err(|err| format!("Failed sending EOF: {err}"))?;

            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let mut exit_status: Option<u32> = None;

            let read_res = tokio::time::timeout(DEPLOY_KEY_TIMEOUT, async {
                while let Some(msg) = channel.wait().await {
                    match msg {
                        ChannelMsg::Data { data } => {
                            if stdout.len() < 4096 {
                                stdout.extend_from_slice(&data);
                            }
                        }
                        ChannelMsg::ExtendedData { data, ext: 1 } => {
                            if stderr.len() < 4096 {
                                stderr.extend_from_slice(&data);
                            }
                        }
                        ChannelMsg::ExitStatus { exit_status: code } => {
                            exit_status = Some(code);
                        }
                        ChannelMsg::Close => break,
                        _ => {}
                    }
                }
            })
            .await;

            let _ = channel.close().await;
            if read_res.is_err() {
                return Err("Timed out waiting for remote host to install SSH key".to_string());
            }

            let out_str = String::from_utf8_lossy(&stdout);
            if exit_status == Some(0) || exit_status.is_none() {
                if out_str.contains("FJORD_KEY_EXISTS") {
                    return Ok(DeployKeyOutcome::AlreadyPresent);
                }
                if out_str.contains("FJORD_KEY_ADDED") {
                    return Ok(DeployKeyOutcome::Installed);
                }
            }
            let err_str = crate::sanitize_terminal_text(String::from_utf8_lossy(&stderr).trim());
            let code_desc = exit_status
                .map(|c| format!("exit {c}"))
                .unwrap_or_else(|| "unknown exit status".to_string());
            if err_str.is_empty() {
                Err(format!("Failed to install SSH key on remote host ({code_desc})"))
            } else {
                Err(format!("Failed to install SSH key ({code_desc}): {err_str}"))
            }
        }
        .await;

        if acquired.handle.is_closed() {
            acquired.mark_broken();
        }
        acquired.release().await;
        exec_result
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_and_reimports_ed25519_keypair_with_matching_fingerprint() {
        let generated = generate_ed25519_key("alice@workstation\nmalicious").expect("generate");
        assert_eq!(generated.algorithm, "Ed25519");
        assert!(generated.public_key.starts_with("ssh-ed25519 "));
        assert!(generated.public_key.ends_with(" alice@workstationmalicious"));
        assert!(!generated.public_key.contains('\n'));
        assert!(generated.fingerprint.starts_with("SHA256:"));
        assert!(generated.private_key_pem.contains("BEGIN OPENSSH PRIVATE KEY"));

        // Debug output must never leak private key PEM material.
        let dbg = format!("{generated:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("BEGIN OPENSSH PRIVATE KEY"));

        let imported = import_private_key_pem(&generated.private_key_pem, None).expect("import");
        assert_eq!(imported.fingerprint, generated.fingerprint);
        assert_eq!(imported.public_key, generated.public_key);
        assert_eq!(
            fingerprint_from_private_key_pem(&generated.private_key_pem).as_deref(),
            Some(generated.fingerprint.as_str())
        );
    }

    #[test]
    fn validates_authorized_key_lines_and_rejects_injection() {
        let generated = generate_ed25519_key("prod-key").unwrap();
        let canonical = validate_authorized_key_line(&generated.public_key).unwrap();
        assert_eq!(canonical, generated.public_key);

        // Reject multi-line injection attempts and malformed keys.
        assert!(
            validate_authorized_key_line(&format!("{}\nssh-ed25519 AAAA evil", generated.public_key))
                .is_err()
        );
        assert!(validate_authorized_key_line("not-a-valid-key").is_err());
        assert!(validate_authorized_key_line("").is_err());
    }
}
