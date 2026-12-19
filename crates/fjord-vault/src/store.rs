//! Conflict-free file-per-object encrypted vault store with atomic writes and live file watching.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json;
use tracing::{debug, warn};
use uuid::Uuid;

use crate::VaultError;
use crate::config::{set_dir_permissions, set_file_permissions};
use crate::crypto::{
    ENVELOPE_VERSION, EncryptedEnvelope, KdfParams, SALT_LEN, VaultKey, decrypt_envelope,
    derive_key, encrypt_envelope, random_bytes,
};
use crate::keychain;
use crate::model::{
    HostGroup, HostProfile, PortForwardRule, Snippet, VaultSettings, VaultSnapshot, now_millis,
};

const META_FILENAME: &str = "vault.meta.json";
const SETTINGS_FILENAME: &str = "settings.fjord";
const CANARY_PLAINTEXT: &[u8] = b"fjord-vault-canary-v1";
const CANARY_AAD: &[u8] = b"fjord:v1:meta:canary";

const DIR_HOSTS: &str = "hosts";
const DIR_GROUPS: &str = "groups";
const DIR_SNIPPETS: &str = "snippets";
const DIR_FORWARDS: &str = "forwards";

/// Unencrypted vault header stored alongside encrypted object files in the sync folder.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct VaultMeta {
    pub version: u32,
    pub vault_id: Uuid,
    pub salt: String,
    pub kdf: KdfParams,
    pub canary: EncryptedEnvelope,
}

impl VaultMeta {
    fn decode_salt(&self) -> Result<[u8; SALT_LEN], VaultError> {
        let bytes = BASE64
            .decode(self.salt.trim())
            .map_err(|_| VaultError::Corrupted("invalid base64 salt in vault.meta.json".into()))?;
        if bytes.len() != SALT_LEN {
            return Err(VaultError::Corrupted("invalid salt length".into()));
        }
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&bytes);
        Ok(salt)
    }
}

/// Manages an encrypted file-per-object vault directory.
pub struct VaultStore {
    root: PathBuf,
    meta: Option<VaultMeta>,
    key: Option<VaultKey>,
    snapshot: VaultSnapshot,
}

impl VaultStore {
    /// Open a handle targeting `root` (vault may or may not exist yet).
    pub fn open(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let meta = read_meta(&root).ok();
        Self {
            root,
            meta,
            key: None,
            snapshot: VaultSnapshot::default(),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns `true` if `vault.meta.json` already exists in `root`.
    pub fn exists(&self) -> bool {
        self.root.join(META_FILENAME).is_file()
    }

    pub fn is_unlocked(&self) -> bool {
        self.key.is_some()
    }

    pub fn snapshot(&self) -> &VaultSnapshot {
        &self.snapshot
    }

    /// Create a new encrypted vault in `root` with the given master passphrase.
    pub fn initialize(
        &mut self,
        passphrase: &str,
        remember_in_keychain: bool,
    ) -> Result<(), VaultError> {
        self.initialize_with_params(passphrase, KdfParams::default(), remember_in_keychain)
    }

    /// Create a new encrypted vault with explicit KDF parameters.
    pub fn initialize_with_params(
        &mut self,
        passphrase: &str,
        kdf: KdfParams,
        remember_in_keychain: bool,
    ) -> Result<(), VaultError> {
        if passphrase.len() < 4 {
            return Err(VaultError::WeakPassphrase);
        }

        ensure_vault_dirs(&self.root)?;

        let salt = random_bytes::<SALT_LEN>()?;
        let key = derive_key(passphrase, &salt, kdf)?;
        let canary = encrypt_envelope(&key, CANARY_AAD, CANARY_PLAINTEXT)?;

        let meta = VaultMeta {
            version: ENVELOPE_VERSION,
            vault_id: Uuid::new_v4(),
            salt: BASE64.encode(salt),
            kdf,
            canary,
        };

        let meta_json = serde_json::to_vec_pretty(&meta)
            .map_err(|err| VaultError::Serialization(err.to_string()))?;
        atomic_write(&self.root.join(META_FILENAME), &meta_json)?;

        if remember_in_keychain
            && let Err(err) = keychain::store_unlock_key(&meta.vault_id.to_string(), &key) {
                warn!("could not save vault unlock key to OS keychain: {err}");
            }

        self.meta = Some(meta);
        self.key = Some(key);
        self.snapshot = VaultSnapshot::default();
        self.save_settings(VaultSettings::default())?;
        Ok(())
    }

    /// Attempt silent unlock using the OS keychain / Windows Credential Manager.
    pub fn try_unlock_from_keychain(&mut self) -> Result<bool, VaultError> {
        let meta = match read_meta(&self.root) {
            Ok(m) => m,
            Err(_) => return Ok(false),
        };
        let Some(key) = keychain::load_unlock_key(&meta.vault_id.to_string())? else {
            return Ok(false);
        };
        if verify_canary(&key, &meta.canary).is_err() {
            return Ok(false);
        }
        self.meta = Some(meta);
        self.key = Some(key);
        self.reload()?;
        Ok(true)
    }

    /// Unlock an existing vault with its master passphrase.
    pub fn unlock_with_passphrase(
        &mut self,
        passphrase: &str,
        remember_in_keychain: bool,
    ) -> Result<(), VaultError> {
        let meta = read_meta(&self.root)?;
        let salt = meta.decode_salt()?;
        let key = derive_key(passphrase, &salt, meta.kdf)?;
        verify_canary(&key, &meta.canary)?;

        if remember_in_keychain
            && let Err(err) = keychain::store_unlock_key(&meta.vault_id.to_string(), &key) {
                warn!("could not save vault unlock key to OS keychain: {err}");
            }

        self.meta = Some(meta);
        self.key = Some(key);
        self.reload()?;
        Ok(())
    }

    /// Lock the vault and zeroize the in-memory key and cached decrypted objects.
    pub fn lock(&mut self, forget_keychain: bool) {
        if forget_keychain
            && let Some(meta) = &self.meta {
                let _ = keychain::delete_unlock_key(&meta.vault_id.to_string());
            }
        self.key = None;
        self.snapshot = VaultSnapshot::default();
    }

    /// Reload all encrypted object files from disk (used on startup and when sync folders update).
    pub fn reload(&mut self) -> Result<(), VaultError> {
        let key = self.key.as_ref().ok_or(VaultError::Locked)?;
        ensure_vault_dirs(&self.root)?;

        let mut hosts: Vec<HostProfile> = load_collection(&self.root.join(DIR_HOSTS), DIR_HOSTS, key)?;
        hosts.retain(|h| !h.deleted);
        hosts.sort_by_key(|a| a.name.to_lowercase());

        let mut groups: Vec<HostGroup> =
            load_collection(&self.root.join(DIR_GROUPS), DIR_GROUPS, key)?;
        groups.retain(|g| !g.deleted);
        groups.sort_by_key(|a| a.name.to_lowercase());

        let mut snippets: Vec<Snippet> =
            load_collection(&self.root.join(DIR_SNIPPETS), DIR_SNIPPETS, key)?;
        snippets.retain(|s| !s.deleted);
        snippets.sort_by_key(|a| a.name.to_lowercase());

        let mut forwards: Vec<PortForwardRule> =
            load_collection(&self.root.join(DIR_FORWARDS), DIR_FORWARDS, key)?;
        forwards.retain(|f| !f.deleted);
        forwards.sort_by_key(|a| a.name.to_lowercase());

        let settings = load_single::<VaultSettings>(
            &self.root.join(SETTINGS_FILENAME),
            b"fjord:v1:settings",
            key,
        )?
        .unwrap_or_default();

        self.snapshot = VaultSnapshot {
            hosts,
            groups,
            snippets,
            forwards,
            settings,
        };
        Ok(())
    }

    pub fn save_host(&mut self, mut host: HostProfile) -> Result<(), VaultError> {
        let key = self.key.as_ref().ok_or(VaultError::Locked)?;
        host.updated_at = now_millis();
        write_object(&self.root.join(DIR_HOSTS), DIR_HOSTS, host.id, &host, key)?;
        upsert_sorted(&mut self.snapshot.hosts, host, |h| h.id, |h| &h.name);
        Ok(())
    }

    pub fn delete_host(&mut self, id: Uuid) -> Result<(), VaultError> {
        let key = self.key.as_ref().ok_or(VaultError::Locked)?;
        if let Some(pos) = self.snapshot.hosts.iter().position(|h| h.id == id) {
            let mut existing = self.snapshot.hosts.remove(pos);
            existing.deleted = true;
            existing.updated_at = now_millis();
            write_object(
                &self.root.join(DIR_HOSTS),
                DIR_HOSTS,
                existing.id,
                &existing,
                key,
            )?;
        }
        Ok(())
    }

    pub fn save_group(&mut self, mut group: HostGroup) -> Result<(), VaultError> {
        let key = self.key.as_ref().ok_or(VaultError::Locked)?;
        group.updated_at = now_millis();
        write_object(&self.root.join(DIR_GROUPS), DIR_GROUPS, group.id, &group, key)?;
        upsert_sorted(&mut self.snapshot.groups, group, |g| g.id, |g| &g.name);
        Ok(())
    }

    pub fn delete_group(&mut self, id: Uuid) -> Result<(), VaultError> {
        let key = self.key.as_ref().ok_or(VaultError::Locked)?;
        if let Some(pos) = self.snapshot.groups.iter().position(|g| g.id == id) {
            let mut existing = self.snapshot.groups.remove(pos);
            existing.deleted = true;
            existing.updated_at = now_millis();
            write_object(
                &self.root.join(DIR_GROUPS),
                DIR_GROUPS,
                existing.id,
                &existing,
                key,
            )?;
            // Ungroup hosts that belonged to the deleted group.
            for host in &mut self.snapshot.hosts {
                if host.group_id == Some(id) {
                    host.group_id = None;
                    host.updated_at = now_millis();
                    write_object(&self.root.join(DIR_HOSTS), DIR_HOSTS, host.id, host, key)?;
                }
            }
        }
        Ok(())
    }

    pub fn save_snippet(&mut self, mut snippet: Snippet) -> Result<(), VaultError> {
        let key = self.key.as_ref().ok_or(VaultError::Locked)?;
        snippet.updated_at = now_millis();
        write_object(
            &self.root.join(DIR_SNIPPETS),
            DIR_SNIPPETS,
            snippet.id,
            &snippet,
            key,
        )?;
        upsert_sorted(&mut self.snapshot.snippets, snippet, |s| s.id, |s| &s.name);
        Ok(())
    }

    pub fn delete_snippet(&mut self, id: Uuid) -> Result<(), VaultError> {
        let key = self.key.as_ref().ok_or(VaultError::Locked)?;
        if let Some(pos) = self.snapshot.snippets.iter().position(|s| s.id == id) {
            let mut existing = self.snapshot.snippets.remove(pos);
            existing.deleted = true;
            existing.updated_at = now_millis();
            write_object(
                &self.root.join(DIR_SNIPPETS),
                DIR_SNIPPETS,
                existing.id,
                &existing,
                key,
            )?;
        }
        Ok(())
    }

    pub fn save_forward(&mut self, mut rule: PortForwardRule) -> Result<(), VaultError> {
        let key = self.key.as_ref().ok_or(VaultError::Locked)?;
        rule.updated_at = now_millis();
        write_object(
            &self.root.join(DIR_FORWARDS),
            DIR_FORWARDS,
            rule.id,
            &rule,
            key,
        )?;
        upsert_sorted(&mut self.snapshot.forwards, rule, |f| f.id, |f| &f.name);
        Ok(())
    }

    pub fn delete_forward(&mut self, id: Uuid) -> Result<(), VaultError> {
        let key = self.key.as_ref().ok_or(VaultError::Locked)?;
        if let Some(pos) = self.snapshot.forwards.iter().position(|f| f.id == id) {
            let mut existing = self.snapshot.forwards.remove(pos);
            existing.deleted = true;
            existing.updated_at = now_millis();
            write_object(
                &self.root.join(DIR_FORWARDS),
                DIR_FORWARDS,
                existing.id,
                &existing,
                key,
            )?;
        }
        Ok(())
    }

    pub fn save_settings(&mut self, mut settings: VaultSettings) -> Result<(), VaultError> {
        let key = self.key.as_ref().ok_or(VaultError::Locked)?;
        settings.updated_at = now_millis();
        write_single(
            &self.root.join(SETTINGS_FILENAME),
            b"fjord:v1:settings",
            &settings,
            key,
        )?;
        self.snapshot.settings = settings;
        Ok(())
    }

    /// Start watching the vault directory for external sync changes (Dropbox, iCloud, OneDrive, etc.).
    pub fn watch<F>(&self, on_change: F) -> Result<RecommendedWatcher, VaultError>
    where
        F: Fn() + Send + Sync + 'static,
    {
        ensure_vault_dirs(&self.root)?;
        let callback = Arc::new(on_change);
        let mut watcher = notify::recommended_watcher(move |res: Result<Event, notify::Error>| {
            if let Ok(event) = res {
                let is_relevant = event.paths.iter().any(|p| {
                    p.extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|ext| ext == "fjord" || ext == "json")
                });
                if is_relevant {
                    debug!(kind = ?event.kind, "vault file change detected");
                    callback();
                }
            }
        })
        .map_err(|err| VaultError::Watch(err.to_string()))?;

        watcher
            .watch(&self.root, RecursiveMode::Recursive)
            .map_err(|err| VaultError::Watch(err.to_string()))?;
        Ok(watcher)
    }
}

fn upsert_sorted<T, FId, FName>(items: &mut Vec<T>, item: T, id_fn: FId, name_fn: FName)
where
    FId: Fn(&T) -> Uuid,
    FName: Fn(&T) -> &str,
{
    let target_id = id_fn(&item);
    if let Some(existing) = items.iter_mut().find(|entry| id_fn(entry) == target_id) {
        *existing = item;
    } else {
        items.push(item);
    }
    items.sort_by_key(|a| name_fn(a).to_lowercase());
}

fn read_meta(root: &Path) -> Result<VaultMeta, VaultError> {
    let path = root.join(META_FILENAME);
    let data = fs::read(&path)?;
    let meta: VaultMeta =
        serde_json::from_slice(&data).map_err(|err| VaultError::Corrupted(err.to_string()))?;
    if meta.version != ENVELOPE_VERSION {
        return Err(VaultError::UnsupportedVersion(meta.version));
    }
    Ok(meta)
}

fn verify_canary(key: &VaultKey, canary: &EncryptedEnvelope) -> Result<(), VaultError> {
    let plaintext = decrypt_envelope(key, CANARY_AAD, canary)?;
    if plaintext.as_slice() != CANARY_PLAINTEXT {
        return Err(VaultError::InvalidPassphraseOrTampered);
    }
    Ok(())
}

fn ensure_vault_dirs(root: &Path) -> Result<(), VaultError> {
    fs::create_dir_all(root)?;
    set_dir_permissions(root);
    for sub in [DIR_HOSTS, DIR_GROUPS, DIR_SNIPPETS, DIR_FORWARDS] {
        let dir = root.join(sub);
        fs::create_dir_all(&dir)?;
        set_dir_permissions(&dir);
    }
    Ok(())
}

fn object_aad(collection: &str, id: Uuid) -> Vec<u8> {
    format!("fjord:v1:{collection}:{id}").into_bytes()
}

fn write_object<T: Serialize>(
    dir: &Path,
    collection: &str,
    id: Uuid,
    value: &T,
    key: &VaultKey,
) -> Result<(), VaultError> {
    let path = dir.join(format!("{id}.fjord"));
    let aad = object_aad(collection, id);
    write_single(&path, &aad, value, key)
}

fn write_single<T: Serialize>(
    path: &Path,
    aad: &[u8],
    value: &T,
    key: &VaultKey,
) -> Result<(), VaultError> {
    let plaintext = zeroize::Zeroizing::new(
        serde_json::to_vec(value).map_err(|err| VaultError::Serialization(err.to_string()))?,
    );
    let envelope = encrypt_envelope(key, aad, &plaintext)?;
    let bytes = serde_json::to_vec_pretty(&envelope)
        .map_err(|err| VaultError::Serialization(err.to_string()))?;
    atomic_write(path, &bytes)
}

fn load_single<T: DeserializeOwned>(
    path: &Path,
    aad: &[u8],
    key: &VaultKey,
) -> Result<Option<T>, VaultError> {
    if !path.is_file() {
        return Ok(None);
    }
    let raw = fs::read(path)?;
    let envelope: EncryptedEnvelope =
        serde_json::from_slice(&raw).map_err(|err| VaultError::Corrupted(err.to_string()))?;
    let plaintext = decrypt_envelope(key, aad, &envelope)?;
    let parsed = serde_json::from_slice(&plaintext)
        .map_err(|err| VaultError::Corrupted(err.to_string()))?;
    Ok(Some(parsed))
}

fn load_collection<T: DeserializeOwned>(
    dir: &Path,
    collection: &str,
    key: &VaultKey,
) -> Result<Vec<T>, VaultError> {
    let mut items = Vec::new();
    if !dir.is_dir() {
        return Ok(items);
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("fjord") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let Ok(id) = Uuid::parse_str(stem) else {
            warn!(?path, "ignoring non-UUID .fjord file");
            continue;
        };
        let aad = object_aad(collection, id);
        match load_single::<T>(&path, &aad, key) {
            Ok(Some(item)) => items.push(item),
            Ok(None) => {}
            Err(err) => {
                warn!(?path, "skipping unreadable vault object: {err}");
            }
        }
    }
    Ok(items)
}

/// Write `bytes` to a sibling temp file, fsync it, set restrictive permissions, and atomically rename.
fn atomic_write(dest: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    let parent = dest
        .parent()
        .ok_or_else(|| VaultError::Io(std::io::Error::other("missing parent directory")))?;
    fs::create_dir_all(parent)?;
    set_dir_permissions(parent);

    let tmp_name = format!(
        ".{}.{}.tmp",
        dest.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("fjord"),
        Uuid::new_v4()
    );
    let tmp_path = parent.join(tmp_name);

    {
        let mut file = File::create(&tmp_path)?;
        set_file_permissions(&tmp_path);
        file.write_all(bytes)?;
        file.sync_all()?;
    }

    fs::rename(&tmp_path, dest)?;
    set_file_permissions(dest);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn roundtrip_file_per_object_encryption_and_sync_reload() {
        let dir = tempdir().unwrap();
        let mut store = VaultStore::open(dir.path());
        assert!(!store.exists());

        store
            .initialize_with_params("correct horse battery staple", KdfParams::fast_for_tests(), false)
            .unwrap();
        assert!(store.exists());
        assert!(store.is_unlocked());

        let group = HostGroup::new("Production", None);
        store.save_group(group.clone()).unwrap();

        let host = HostProfile::new(
            "Web 01",
            "web01.example.com",
            22,
            Some("deploy".into()),
            Some(group.id),
        );
        store.save_host(host.clone()).unwrap();

        let snippet = Snippet::new("Disk usage", "df -h\n", "Check mounted filesystems");
        store.save_snippet(snippet.clone()).unwrap();

        // Confirm separate encrypted files exist on disk and do not contain plaintext!
        let host_file = dir.path().join("hosts").join(format!("{}.fjord", host.id));
        assert!(host_file.is_file());
        let raw = fs::read_to_string(&host_file).unwrap();
        assert!(!raw.contains("web01.example.com"));
        assert!(!raw.contains("deploy"));

        // Re-open from a second device / process using the same folder & passphrase.
        let mut second = VaultStore::open(dir.path());
        assert!(second.unlock_with_passphrase("wrong password", false).is_err());
        second
            .unlock_with_passphrase("correct horse battery staple", false)
            .unwrap();

        assert_eq!(second.snapshot().groups.len(), 1);
        assert_eq!(second.snapshot().hosts.len(), 1);
        assert_eq!(second.snapshot().hosts[0].hostname, "web01.example.com");
        assert_eq!(second.snapshot().snippets.len(), 1);

        // Soft-delete creates a tombstone that syncs cleanly.
        second.delete_host(host.id).unwrap();
        store.reload().unwrap();
        assert!(store.snapshot().hosts.is_empty());
    }

    #[test]
    fn detects_file_swap_tampering_via_aad() {
        let dir = tempdir().unwrap();
        let mut store = VaultStore::open(dir.path());
        store
            .initialize_with_params("hunter2-strong-pass", KdfParams::fast_for_tests(), false)
            .unwrap();

        let h1 = HostProfile::new("Alpha", "a.internal", 22, None, None);
        let h2 = HostProfile::new("Beta", "b.internal", 22, None, None);
        store.save_host(h1.clone()).unwrap();
        store.save_host(h2.clone()).unwrap();

        // Swap ciphertext of h1 into h2's filename — AAD binds UUID so decryption MUST reject it!
        let p1 = dir.path().join("hosts").join(format!("{}.fjord", h1.id));
        let p2 = dir.path().join("hosts").join(format!("{}.fjord", h2.id));
        let h1_bytes = fs::read(&p1).unwrap();
        fs::write(&p2, h1_bytes).unwrap();

        store.reload().unwrap();
        // Only the untampered h1 survives; the swapped h2 is rejected by AEAD AAD check.
        assert_eq!(store.snapshot().hosts.len(), 1);
        assert_eq!(store.snapshot().hosts[0].id, h1.id);
    }

    #[test]
    fn rejects_unsafe_kdf_parameters_from_tampered_meta() {
        let salt = [7u8; SALT_LEN];
        let dos_params = KdfParams {
            memory_kib: 4_000_000, // 4 GiB DoS attempt
            iterations: 3,
            parallelism: 1,
        };
        assert!(derive_key("passphrase", &salt, dos_params).is_err());

        let downgrade_params = KdfParams {
            memory_kib: 64, // Weak downgrade attempt
            iterations: 1,
            parallelism: 1,
        };
        assert!(derive_key("passphrase", &salt, downgrade_params).is_err());
    }
}
