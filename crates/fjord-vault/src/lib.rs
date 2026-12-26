//! Encrypted file-per-object vault for hosts, groups, snippets, port forwards, and device
//! session backups, paired with plaintext sync-folder dotfiles for global and per-OS settings.
//!
//! Uses `Argon2id` for master key derivation and `XChaCha20-Poly1305` (with per-file random
//! 192-bit nonces and UUID-bound AEAD associated data) so each sensitive object lives in its own
//! encrypted file for conflict-free folder syncing (Dropbox, iCloud Drive, OneDrive, Syncthing, Git).

#![forbid(unsafe_code)]

pub mod config;
pub mod crypto;
pub mod keychain;
pub mod model;
pub mod store;

use thiserror::Error;

pub use config::{
    CURRENT_CONFIG_VERSION, ConfigLoadNotice, ConfigLoadResult, LocalAppConfig,
    OutputTriggerConfig, PaneHeaderWidget, SftpViewPrefs, SyncedGlobalSettings, SyncedOsSettings,
    UiLayoutConfig, custom_layout_file_path, custom_layout_file_path_for, custom_mods_dir,
    custom_mods_dir_for, custom_themes_dir, custom_themes_dir_for, default_vault_dir,
    expand_user_path, is_allowed_shell_id, migrate_local_customization_to_vault,
    read_bounded_regular_file, validate_vault_dir, window_state_file_path,
    write_private_file_atomic,
};
pub use crypto::KdfParams;
pub use model::{
    DeviceProfile, ForwardDirection, HostGroup, HostPortForward, HostProfile, PortForwardRule,
    Snippet, VaultSnapshot, current_os_id, format_host_port_forwards, parse_host_port_forwards,
};
pub use notify::RecommendedWatcher as VaultWatcher;
pub use store::{VaultStore, watch_customization_dir};

/// Errors returned by vault operations.
#[derive(Debug, Error)]
pub enum VaultError {
    #[error("vault is locked")]
    Locked,

    #[error("passphrase must be at least 8 characters and not blank")]
    WeakPassphrase,

    #[error("invalid master passphrase or corrupted/tampered vault data")]
    InvalidPassphraseOrTampered,

    #[error("unsupported vault envelope version: {0}")]
    UnsupportedVersion(u32),

    #[error("corrupted vault file: {0}")]
    Corrupted(String),

    #[error("cryptographic error: {0}")]
    Crypto(String),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("OS keychain error: {0}")]
    Keychain(String),

    #[error("file watcher error: {0}")]
    Watch(String),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}
