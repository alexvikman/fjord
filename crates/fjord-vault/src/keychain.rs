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

/// Persist the derived 256-bit unlock key in the OS keychain / Credential Manager.
pub fn store_unlock_key(vault_id: &str, key: &VaultKey) -> Result<(), VaultError> {
    let encoded = key.to_base64();
    entry_for(vault_id)?
        .set_password(&encoded)
        .map_err(|err| VaultError::Keychain(err.to_string()))?;
    debug!(%vault_id, "stored vault unlock key in OS keychain");
    Ok(())
}

/// Load a previously saved unlock key from the OS keychain / Credential Manager, if present.
pub fn load_unlock_key(vault_id: &str) -> Result<Option<VaultKey>, VaultError> {
    let entry = entry_for(vault_id)?;
    match entry.get_password() {
        Ok(encoded) => {
            let encoded = Zeroizing::new(encoded);
            Ok(Some(VaultKey::from_base64(&encoded)?))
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
