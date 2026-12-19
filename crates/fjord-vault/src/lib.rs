//! Encrypted file-per-object vault for hosts, groups, snippets, and settings.
//!
//! Core schema types live here; end-to-end encryption (`Argon2id` + `XChaCha20-Poly1305`)
//! and sync-folder watching will be implemented in Milestone 3.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// Errors returned by vault operations.
#[derive(Debug, Error)]
pub enum VaultError {
    #[error("vault is locked")]
    Locked,

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

/// Saved SSH host profile metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostProfile {
    pub id: Uuid,
    pub name: String,
    pub hostname: String,
    pub port: u16,
    pub username: Option<String>,
    pub group_id: Option<Uuid>,
}

/// Logical folder/group for organizing hosts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostGroup {
    pub id: Uuid,
    pub name: String,
    pub parent_id: Option<Uuid>,
}
