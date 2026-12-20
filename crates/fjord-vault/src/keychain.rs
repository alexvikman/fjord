//! Optional OS secure key storage (macOS Keychain & Windows Credential Manager).

use keyring::Entry;
use tracing::debug;
use zeroize::Zeroizing;

use crate::VaultError;
use crate::crypto::VaultKey;

const KEYRING_SERVICE: &str = "com.fjord.terminal.vault";

fn entry_for(vault_id: &str) -> Result<Entry, VaultError> {
    Entry::new(KEYRING_SERVICE, vault_id).map_err(|err| VaultError::Keychain(err.to_string()))
}

/// Persist the derived 256-bit unlock key as raw secret bytes in the OS keychain / Credential Manager.
pub fn store_unlock_key(vault_id: &str, key: &VaultKey) -> Result<(), VaultError> {
    entry_for(vault_id)?
        .set_secret(key.as_bytes())
        .map_err(|err| VaultError::Keychain(err.to_string()))?;
    debug!(%vault_id, "stored vault unlock key in OS keychain");
    Ok(())
}

/// Load a previously saved unlock key from the OS keychain / Credential Manager, if present.
/// Supports both raw 32-byte secrets and legacy base64-encoded entries.
pub fn load_unlock_key(vault_id: &str) -> Result<Option<VaultKey>, VaultError> {
    let entry = entry_for(vault_id)?;
    match entry.get_secret() {
        Ok(raw) => {
            let raw = Zeroizing::new(raw);
            if raw.len() == 32 {
                return Ok(Some(VaultKey::from_slice(&raw)?));
            }
            if let Ok(as_str) = std::str::from_utf8(&raw) {
                return Ok(Some(VaultKey::from_base64(as_str)?));
            }
            Err(VaultError::Corrupted("unexpected keychain key format".to_string()))
        }
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(err) => Err(VaultError::Keychain(err.to_string())),
    }
}

/// Remove a stored unlock key from the OS keychain / Credential Manager.
pub fn delete_unlock_key(vault_id: &str) -> Result<(), VaultError> {
    let entry = entry_for(vault_id)?;
    match entry.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(err) => Err(VaultError::Keychain(err.to_string())),
    }
}
