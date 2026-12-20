//! End-to-end vault cryptography: `Argon2id` key derivation + `XChaCha20-Poly1305` AEAD.

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::VaultError;

/// Current encrypted envelope schema version.
pub const ENVELOPE_VERSION: u32 = 1;

/// Nonce length for XChaCha20-Poly1305 (192 bits).
pub const NONCE_LEN: usize = 24;

/// Salt length for Argon2id (256 bits).
pub const SALT_LEN: usize = 32;

/// Memory-zeroized 256-bit vault encryption key.
#[derive(Clone)]
pub struct VaultKey(Zeroizing<[u8; 32]>);

impl VaultKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self, VaultError> {
        if slice.len() != 32 {
            return Err(VaultError::Corrupted("unexpected key length".to_string()));
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(slice);
        Ok(Self(key))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_base64(&self) -> Zeroizing<String> {
        Zeroizing::new(BASE64.encode(self.0.as_ref()))
    }

    pub fn from_base64(encoded: &str) -> Result<Self, VaultError> {
        let decoded = Zeroizing::new(
            BASE64
                .decode(encoded.trim())
                .map_err(|_| VaultError::Corrupted("invalid base64 key material".to_string()))?,
        );
        Self::from_slice(&decoded)
    }
}

impl std::fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VaultKey([REDACTED])")
    }
}

/// Persisted Argon2id parameters stored in `vault.meta.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Memory cost in KiB (default: 65,536 KiB = 64 MiB).
    pub memory_kib: u32,
    /// Number of iterations (default: 3).
    pub iterations: u32,
    /// Degree of parallelism (default: 1).
    pub parallelism: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 1,
        }
    }
}

impl KdfParams {
    /// Validate KDF parameters against safe security & DoS bounds before running Argon2id.
    pub fn validate(self) -> Result<(), VaultError> {
        #[cfg(test)]
        let (min_mem, min_iter) = (1024, 1);
        #[cfg(not(test))]
        let (min_mem, min_iter) = (32_768, 2); // >= 32 MiB and >= 2 iterations in production

        const MAX_MEM_KIB: u32 = 262_144; // <= 256 MiB
        const MAX_ITERATIONS: u32 = 10;
        const MAX_WORK_FACTOR_KIB_ITERS: u64 = 1_048_576; // <= 1 GiB-pass combined work ceiling
        if !(min_mem..=MAX_MEM_KIB).contains(&self.memory_kib) {
            return Err(VaultError::Crypto(format!(
                "unsafe Argon2id memory parameter: {} KiB",
                self.memory_kib
            )));
        }
        if !(min_iter..=MAX_ITERATIONS).contains(&self.iterations) {
            return Err(VaultError::Crypto(format!(
                "unsafe Argon2id iteration count: {}",
                self.iterations
            )));
        }
        if !(1..=16).contains(&self.parallelism) {
            return Err(VaultError::Crypto(format!(
                "unsafe Argon2id parallelism: {}",
                self.parallelism
            )));
        }
        let combined = (self.memory_kib as u64).saturating_mul(self.iterations as u64);
        if combined > MAX_WORK_FACTOR_KIB_ITERS {
            return Err(VaultError::Crypto(format!(
                "unsafe Argon2id combined work factor: {combined} KiB-iterations"
            )));
        }
        Ok(())
    }

    /// Fast parameters for unit tests only.
    #[cfg(test)]
    pub fn fast_for_tests() -> Self {
        Self {
            memory_kib: 1024,
            iterations: 1,
            parallelism: 1,
        }
    }
}

/// Encrypted file envelope written to disk as JSON.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    pub version: u32,
    pub nonce: String,
    pub ciphertext: String,
}

/// Fill a byte buffer with cryptographically secure OS randomness.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], VaultError> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|err| VaultError::Crypto(err.to_string()))?;
    Ok(buf)
}

/// Derive a 256-bit `VaultKey` from a master passphrase using Argon2id.
pub fn derive_key(
    passphrase: &str,
    salt: &[u8; SALT_LEN],
    params: KdfParams,
) -> Result<VaultKey, VaultError> {
    params.validate()?;
    let argon_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(32),
    )
    .map_err(|err| VaultError::Crypto(err.to_string()))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, key_bytes.as_mut())
        .map_err(|err| VaultError::Crypto(err.to_string()))?;

    Ok(VaultKey(key_bytes))
}

/// Encrypt `plaintext` with `XChaCha20-Poly1305` and authenticated associated data (`aad`).
pub fn encrypt_envelope(
    key: &VaultKey,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<EncryptedEnvelope, VaultError> {
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let nonce_bytes = random_bytes::<NONCE_LEN>()?;
    let nonce = XNonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| VaultError::Crypto("encryption failed".to_string()))?;

    Ok(EncryptedEnvelope {
        version: ENVELOPE_VERSION,
        nonce: BASE64.encode(nonce_bytes),
        ciphertext: BASE64.encode(ciphertext),
    })
}

/// Decrypt an `EncryptedEnvelope` and verify its AEAD authentication tag against `aad`.
pub fn decrypt_envelope(
    key: &VaultKey,
    aad: &[u8],
    envelope: &EncryptedEnvelope,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if envelope.version != ENVELOPE_VERSION {
        return Err(VaultError::UnsupportedVersion(envelope.version));
    }

    let nonce_vec = BASE64
        .decode(envelope.nonce.trim())
        .map_err(|_| VaultError::Corrupted("invalid base64 nonce".to_string()))?;
    if nonce_vec.len() != NONCE_LEN {
        return Err(VaultError::Corrupted("invalid nonce length".to_string()));
    }

    let ciphertext = BASE64
        .decode(envelope.ciphertext.trim())
        .map_err(|_| VaultError::Corrupted("invalid base64 ciphertext".to_string()))?;

    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let nonce = XNonce::from_slice(&nonce_vec);

    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &ciphertext,
                aad,
            },
        )
        .map_err(|_| VaultError::InvalidPassphraseOrTampered)?;

    Ok(Zeroizing::new(plaintext))
}
