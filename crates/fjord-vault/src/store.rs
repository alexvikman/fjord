//! Conflict-free file-per-object encrypted vault store with atomic writes and live file watching.

use std::fs;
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
use crate::config::{
    atomic_write_private, create_private_dir_all, read_bounded_regular_file, set_dir_permissions,
};
use crate::crypto::{
    ENVELOPE_VERSION, EncryptedEnvelope, KdfParams, SALT_LEN, VaultKey, decrypt_envelope,
    derive_key, encrypt_envelope, random_bytes,
};
use crate::keychain;
use crate::model::{
    DeviceProfile, HostGroup, HostProfile, PortForwardRule, Snippet, SshKeyRecord, VaultSnapshot,
    now_millis,
};

const META_FILENAME: &str = "vault.meta.json";
const CANARY_PLAINTEXT: &[u8] = b"fjord-vault-canary-v1";
const MAX_META_BYTES: u64 = 64 * 1024;
const MAX_OBJECT_BYTES: u64 = 1024 * 1024;

const DIR_HOSTS: &str = "hosts";
const DIR_GROUPS: &str = "groups";
const DIR_SNIPPETS: &str = "snippets";
const DIR_FORWARDS: &str = "forwards";
const DIR_DEVICES: &str = "devices";
const DIR_KEYS: &str = "keys";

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

    /// Returns `true` if a regular (non-symlink) `vault.meta.json` already exists in `root`.
    pub fn exists(&self) -> bool {
        fs::symlink_metadata(self.root.join(META_FILENAME))
            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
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
        if passphrase.trim().chars().count() < 8 {
            return Err(VaultError::WeakPassphrase);
        }
        if self.exists() {
            return Err(VaultError::Corrupted(
                "vault already exists in target directory; refusing to overwrite vault.meta.json"
                    .to_string(),
            ));
        }

        ensure_vault_dirs(&self.root)?;

        let vault_id = Uuid::new_v4();
        let salt = random_bytes::<SALT_LEN>()?;
        let salt_b64 = BASE64.encode(salt);
        let key = derive_key(passphrase, &salt, kdf)?;
        let aad = canary_aad(ENVELOPE_VERSION, vault_id, &salt_b64, kdf);
        let canary = encrypt_envelope(&key, &aad, CANARY_PLAINTEXT)?;

        let meta = VaultMeta {
            version: ENVELOPE_VERSION,
            vault_id,
            salt: salt_b64,
            kdf,
            canary,
        };

        let meta_json = serde_json::to_vec_pretty(&meta)
            .map_err(|err| VaultError::Serialization(err.to_string()))?;
        atomic_write_private(&self.root.join(META_FILENAME), &meta_json)?;

        if remember_in_keychain {
            if let Err(err) = keychain::store_unlock_key(&meta.vault_id.to_string(), &key) {
                warn!("could not save vault unlock key to OS keychain: {err}");
            }
        } else {
            let _ = keychain::delete_unlock_key(&meta.vault_id.to_string());
        }

        self.meta = Some(meta);
        self.key = Some(key);
        self.snapshot = VaultSnapshot::default();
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
        if verify_canary(&key, &meta).is_err() {
            // Purge stale/invalid key material from OS keychain on verification mismatch.
            let _ = keychain::delete_unlock_key(&meta.vault_id.to_string());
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
        verify_canary(&key, &meta)?;

        if remember_in_keychain {
            if let Err(err) = keychain::store_unlock_key(&meta.vault_id.to_string(), &key) {
                warn!("could not save vault unlock key to OS keychain: {err}");
            }
        } else {
            let _ = keychain::delete_unlock_key(&meta.vault_id.to_string());
        }

        self.meta = Some(meta);
        self.key = Some(key);
        self.reload()?;
        Ok(())
    }

    /// Lock the vault and zeroize the in-memory key and cached decrypted objects.
    pub fn lock(&mut self, forget_keychain: bool) {
        if forget_keychain {
            self.forget_keychain_key();
        }
        self.key = None;
        self.snapshot = VaultSnapshot::default();
    }

    /// Delete any saved unlock key for this vault from the OS keychain / Credential Manager.
    /// Works both while unlocked and while locked (reads `vault.meta.json` if needed).
    pub fn forget_keychain_key(&self) {
        let vault_id = self
            .meta
            .as_ref()
            .map(|m| m.vault_id)
            .or_else(|| read_meta(&self.root).ok().map(|m| m.vault_id));
        if let Some(id) = vault_id
            && let Err(err) = keychain::delete_unlock_key(&id.to_string())
        {
            warn!("could not delete vault unlock key from OS keychain: {err}");
        }
    }

    /// Persist the currently unlocked vault key in the OS keychain / Credential Manager.
    pub fn remember_keychain_key(&self) {
        if let (Some(meta), Some(key)) = (&self.meta, &self.key)
            && let Err(err) = keychain::store_unlock_key(&meta.vault_id.to_string(), key)
        {
            warn!("could not save vault unlock key to OS keychain: {err}");
        }
    }

    /// Reload all encrypted object files from disk (used on startup and when sync folders update).
    pub fn reload(&mut self) -> Result<(), VaultError> {
        let meta_valid = {
            let expected_meta = self.meta.as_ref().ok_or(VaultError::Locked)?;
            let key = self.key.as_ref().ok_or(VaultError::Locked)?;
            match read_meta(&self.root) {
                Ok(disk_meta) => {
                    if disk_meta.vault_id == expected_meta.vault_id
                        && disk_meta.salt == expected_meta.salt
                        && disk_meta.kdf == expected_meta.kdf
                        && verify_canary(key, &disk_meta).is_ok()
                    {
                        Ok(())
                    } else {
                        Err(VaultError::InvalidPassphraseOrTampered)
                    }
                }
                Err(err) => Err(err),
            }
        };
        if let Err(err) = meta_valid {
            warn!(
                root = %self.root.display(),
                "vault.meta.json failed integrity verification during reload; locking vault: {err}"
            );
            self.lock(false);
            return Err(err);
        }

        let key = self.key.as_ref().ok_or(VaultError::Locked)?;
        ensure_vault_dirs(&self.root)?;

        let mut hosts: Vec<HostProfile> =
            load_collection(&self.root.join(DIR_HOSTS), DIR_HOSTS, key, |h: &HostProfile| h.id)?;
        hosts.retain(|h| !h.deleted);
        hosts.sort_by_cached_key(|a| a.name.to_lowercase());

        let mut groups: Vec<HostGroup> =
            load_collection(&self.root.join(DIR_GROUPS), DIR_GROUPS, key, |g: &HostGroup| g.id)?;
        groups.retain(|g| !g.deleted);
        groups.sort_by_cached_key(|a| a.name.to_lowercase());

        let mut snippets: Vec<Snippet> =
            load_collection(&self.root.join(DIR_SNIPPETS), DIR_SNIPPETS, key, |s: &Snippet| s.id)?;
        snippets.retain(|s| !s.deleted);
        snippets.sort_by_cached_key(|a| a.name.to_lowercase());

        let mut forwards: Vec<PortForwardRule> = load_collection(
            &self.root.join(DIR_FORWARDS),
            DIR_FORWARDS,
            key,
            |f: &PortForwardRule| f.id,
        )?;
        forwards.retain(|f| !f.deleted);
        forwards.sort_by_cached_key(|a| a.name.to_lowercase());

        let mut devices: Vec<DeviceProfile> = load_collection(
            &self.root.join(DIR_DEVICES),
            DIR_DEVICES,
            key,
            |d: &DeviceProfile| d.id,
        )?;
        devices.retain(|d| !d.deleted);
        for d in &mut devices {
            d.sanitize();
        }
        devices.sort_by(|a, b| b.updated_at.cmp(&a.updated_at).then_with(|| a.name.cmp(&b.name)));

        let mut ssh_keys: Vec<SshKeyRecord> =
            load_collection(&self.root.join(DIR_KEYS), DIR_KEYS, key, |k: &SshKeyRecord| k.id)?;
        ssh_keys.retain(|k| !k.deleted);
        ssh_keys.sort_by_cached_key(|a| a.name.to_lowercase());

        self.snapshot = VaultSnapshot {
            hosts,
            groups,
            snippets,
            forwards,
            devices,
            ssh_keys,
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
            let mut tombstone = self.snapshot.hosts[pos].clone();
            // Scrub and zeroize sensitive metadata before writing the sync tombstone.
            use zeroize::Zeroize as _;
            tombstone.zeroize();
            tombstone.deleted = true;
            tombstone.updated_at = now_millis();
            // Write tombstone to disk first so a failed write never drops the host from memory.
            write_object(
                &self.root.join(DIR_HOSTS),
                DIR_HOSTS,
                tombstone.id,
                &tombstone,
                key,
            )?;
            self.snapshot.hosts.remove(pos);
            // Clear dangling ProxyJump references on any remaining hosts pointing at this bastion.
            for host in &mut self.snapshot.hosts {
                if host.jump_host_id == Some(id) {
                    host.jump_host_id = None;
                    host.updated_at = now_millis();
                    write_object(&self.root.join(DIR_HOSTS), DIR_HOSTS, host.id, host, key)?;
                }
            }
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
            let mut tombstone = self.snapshot.groups[pos].clone();
            use zeroize::Zeroize as _;
            tombstone.zeroize();
            tombstone.deleted = true;
            tombstone.updated_at = now_millis();
            write_object(
                &self.root.join(DIR_GROUPS),
                DIR_GROUPS,
                tombstone.id,
                &tombstone,
                key,
            )?;
            self.snapshot.groups.remove(pos);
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
            let mut tombstone = self.snapshot.snippets[pos].clone();
            use zeroize::Zeroize as _;
            tombstone.zeroize();
            tombstone.deleted = true;
            tombstone.updated_at = now_millis();
            write_object(
                &self.root.join(DIR_SNIPPETS),
                DIR_SNIPPETS,
                tombstone.id,
                &tombstone,
                key,
            )?;
            self.snapshot.snippets.remove(pos);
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
            let mut tombstone = self.snapshot.forwards[pos].clone();
            use zeroize::Zeroize as _;
            tombstone.zeroize();
            tombstone.deleted = true;
            tombstone.updated_at = now_millis();
            write_object(
                &self.root.join(DIR_FORWARDS),
                DIR_FORWARDS,
                tombstone.id,
                &tombstone,
                key,
            )?;
            self.snapshot.forwards.remove(pos);
        }
        Ok(())
    }

    /// Persist this machine's encrypted device/session backup (`devices/<device-id>.fjord`).
    pub fn save_device_profile(&mut self, mut profile: DeviceProfile) -> Result<(), VaultError> {
        let key = self.key.as_ref().ok_or(VaultError::Locked)?;
        ensure_real_dir(&self.root.join(DIR_DEVICES))?;
        profile.sanitize();
        profile.deleted = false;
        profile.updated_at = now_millis();
        write_object(
            &self.root.join(DIR_DEVICES),
            DIR_DEVICES,
            profile.id,
            &profile,
            key,
        )?;
        if let Some(existing) = self
            .snapshot
            .devices
            .iter_mut()
            .find(|d| d.id == profile.id)
        {
            *existing = profile;
        } else {
            self.snapshot.devices.push(profile);
        }
        self.snapshot
            .devices
            .sort_by(|a, b| b.updated_at.cmp(&a.updated_at).then_with(|| a.name.cmp(&b.name)));
        Ok(())
    }

    /// Scrub and tombstone an old device profile (`devices/<device-id>.fjord`).
    pub fn delete_device_profile(&mut self, id: Uuid) -> Result<(), VaultError> {
        let key = self.key.as_ref().ok_or(VaultError::Locked)?;
        if let Some(pos) = self.snapshot.devices.iter().position(|d| d.id == id) {
            let mut tombstone = self.snapshot.devices[pos].clone();
            use zeroize::Zeroize as _;
            tombstone.zeroize();
            tombstone.deleted = true;
            tombstone.updated_at = now_millis();
            write_object(
                &self.root.join(DIR_DEVICES),
                DIR_DEVICES,
                tombstone.id,
                &tombstone,
                key,
            )?;
            self.snapshot.devices.remove(pos);
        }
        Ok(())
    }

    pub fn save_ssh_key(&mut self, mut record: SshKeyRecord) -> Result<(), VaultError> {
        let key = self.key.as_ref().ok_or(VaultError::Locked)?;
        record.updated_at = now_millis();
        write_object(&self.root.join(DIR_KEYS), DIR_KEYS, record.id, &record, key)?;
        upsert_sorted(&mut self.snapshot.ssh_keys, record, |k| k.id, |k| &k.name);
        Ok(())
    }

    pub fn delete_ssh_key(&mut self, id: Uuid) -> Result<(), VaultError> {
        let key = self.key.as_ref().ok_or(VaultError::Locked)?;
        if let Some(pos) = self.snapshot.ssh_keys.iter().position(|k| k.id == id) {
            let mut tombstone = self.snapshot.ssh_keys[pos].clone();
            use zeroize::Zeroize as _;
            tombstone.zeroize();
            tombstone.deleted = true;
            tombstone.updated_at = now_millis();
            write_object(
                &self.root.join(DIR_KEYS),
                DIR_KEYS,
                tombstone.id,
                &tombstone,
                key,
            )?;
            self.snapshot.ssh_keys.remove(pos);
            // Clear dangling vault_key_id references on any hosts referencing the deleted key.
            for host in &mut self.snapshot.hosts {
                if host.vault_key_id == Some(id) {
                    host.vault_key_id = None;
                    host.updated_at = now_millis();
                    write_object(&self.root.join(DIR_HOSTS), DIR_HOSTS, host.id, host, key)?;
                }
            }
        }
        Ok(())
    }

    /// Start watching the vault directory for external sync changes (Dropbox, iCloud, OneDrive, etc.).
    pub fn watch<F>(&self, on_change: F) -> Result<RecommendedWatcher, VaultError>
    where
        F: Fn() + Send + Sync + 'static,
    {
        ensure_vault_dirs(&self.root)?;
        let callback = Arc::new(on_change);
        let root_for_watch = self.root.clone();
        // macOS FSEvents resolves symlinked ancestors (e.g. `~/Dropbox` ->
        // `~/Library/CloudStorage/Dropbox`, `/var` -> `/private/var`), so match against both
        // the canonical real path and the configured path.
        let canonical_root = fs::canonicalize(&self.root).unwrap_or_else(|_| self.root.clone());
        let watch_target = canonical_root.clone();
        let mut watcher = notify::recommended_watcher(move |res: Result<Event, notify::Error>| {
            if let Ok(event) = res {
                let is_relevant = event.paths.iter().any(|p| {
                    is_relevant_vault_event_path(p, &canonical_root, &root_for_watch)
                });
                if is_relevant {
                    debug!(kind = ?event.kind, "vault file change detected");
                    callback();
                }
            }
        })
        .map_err(|err| VaultError::Watch(err.to_string()))?;

        watcher
            .watch(&watch_target, RecursiveMode::Recursive)
            .map_err(|err| VaultError::Watch(err.to_string()))?;
        Ok(watcher)
    }
}

fn is_relevant_vault_event_path(
    event_path: &Path,
    canonical_root: &Path,
    configured_root: &Path,
) -> bool {
    let rel = event_path
        .strip_prefix(canonical_root)
        .or_else(|_| event_path.strip_prefix(configured_root));
    let Ok(rel) = rel else {
        return false;
    };
    let mut comps = rel.components();
    let Some(first) = comps.next().and_then(|c| c.as_os_str().to_str()) else {
        return false;
    };
    match (first, comps.next(), comps.next()) {
        (META_FILENAME, None, None) => true,
        (
            DIR_HOSTS | DIR_GROUPS | DIR_SNIPPETS | DIR_FORWARDS | DIR_DEVICES | DIR_KEYS,
            Some(file_comp),
            None,
        ) => Path::new(file_comp.as_os_str())
            .extension()
            .and_then(|e| e.to_str())
            == Some("fjord"),
        _ => false,
    }
}

fn upsert_sorted<T, FId, FName>(items: &mut Vec<T>, item: T, id_fn: FId, name_fn: FName)
where
    FId: Fn(&T) -> Uuid,
    FName: Fn(&T) -> &str,
{
    let target_id = id_fn(&item);
    let mut needs_sort = true;
    if let Some(existing) = items.iter_mut().find(|entry| id_fn(entry) == target_id) {
        needs_sort = !name_fn(existing).eq_ignore_ascii_case(name_fn(&item));
        *existing = item;
    } else {
        items.push(item);
    }
    if needs_sort {
        items.sort_by_cached_key(|a| name_fn(a).to_lowercase());
    }
}

/// Bind `vault_id`, `salt`, and KDF parameters into the canary AEAD associated data so
/// tampering any unencrypted header field in `vault.meta.json` fails authentication.
fn canary_aad(version: u32, vault_id: Uuid, salt: &str, kdf: KdfParams) -> Vec<u8> {
    format!(
        "fjord:v{version}:meta:{vault_id}:{salt}:{}:{}:{}",
        kdf.memory_kib, kdf.iterations, kdf.parallelism
    )
    .into_bytes()
}

fn read_meta(root: &Path) -> Result<VaultMeta, VaultError> {
    let path = root.join(META_FILENAME);
    let data = read_bounded_regular_file(&path, MAX_META_BYTES)?;
    let meta: VaultMeta =
        serde_json::from_slice(&data).map_err(|err| VaultError::Corrupted(err.to_string()))?;
    if meta.version != ENVELOPE_VERSION {
        return Err(VaultError::UnsupportedVersion(meta.version));
    }
    meta.kdf.validate()?;
    let _ = meta.decode_salt()?;
    Ok(meta)
}

fn verify_canary(key: &VaultKey, meta: &VaultMeta) -> Result<(), VaultError> {
    let aad = canary_aad(meta.version, meta.vault_id, meta.salt.trim(), meta.kdf);
    let plaintext = decrypt_envelope(key, &aad, &meta.canary)?;
    if plaintext.as_slice() != CANARY_PLAINTEXT {
        return Err(VaultError::InvalidPassphraseOrTampered);
    }
    Ok(())
}

fn ensure_real_dir(dir: &Path) -> Result<(), VaultError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(VaultError::Corrupted(format!(
                    "refusing symlinked or non-directory vault path: {}",
                    dir.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            create_private_dir_all(dir)?;
        }
        Err(err) => return Err(VaultError::Io(err)),
    }
    set_dir_permissions(dir);
    Ok(())
}

fn ensure_vault_dirs(root: &Path) -> Result<(), VaultError> {
    ensure_real_dir(root)?;
    for sub in [
        DIR_HOSTS,
        DIR_GROUPS,
        DIR_SNIPPETS,
        DIR_FORWARDS,
        DIR_DEVICES,
        DIR_KEYS,
    ] {
        ensure_real_dir(&root.join(sub))?;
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
    // Compact JSON for opaque encrypted object envelopes reduces sync file size and I/O overhead.
    let bytes =
        serde_json::to_vec(&envelope).map_err(|err| VaultError::Serialization(err.to_string()))?;
    atomic_write_private(path, &bytes)
}

fn load_single<T: DeserializeOwned>(
    path: &Path,
    aad: &[u8],
    key: &VaultKey,
) -> Result<Option<T>, VaultError> {
    let lmeta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(VaultError::Io(err)),
    };
    if !lmeta.file_type().is_file() {
        return Err(VaultError::Corrupted(
            "refusing to read symlink or non-regular vault file".into(),
        ));
    }
    let raw = read_bounded_regular_file(path, MAX_OBJECT_BYTES)?;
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
    id_fn: impl Fn(&T) -> Uuid,
) -> Result<Vec<T>, VaultError> {
    const MAX_DIR_ENTRIES: usize = 10_000;
    const MAX_COLLECTION_OBJECTS: usize = 4_096;
    const MAX_COLLECTION_BYTES: u64 = 32 * 1024 * 1024;

    let mut items = Vec::new();
    match fs::symlink_metadata(dir) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_dir() => {}
        Ok(_) => {
            return Err(VaultError::Corrupted(format!(
                "refusing symlinked vault collection directory: {}",
                dir.display()
            )));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(items),
        Err(err) => return Err(VaultError::Io(err)),
    }

    let mut scanned = 0usize;
    let mut total_bytes = 0u64;
    for entry in fs::read_dir(dir)? {
        scanned += 1;
        if scanned > MAX_DIR_ENTRIES || items.len() >= MAX_COLLECTION_OBJECTS {
            warn!(?dir, "vault collection directory exceeded scan/object limit; stopping");
            break;
        }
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
        if let Ok(meta) = fs::symlink_metadata(&path) {
            total_bytes = total_bytes.saturating_add(meta.len());
            if total_bytes > MAX_COLLECTION_BYTES {
                warn!(?dir, "vault collection exceeded aggregate 32 MiB byte budget; stopping");
                break;
            }
        }
        let aad = object_aad(collection, id);
        match load_single::<T>(&path, &aad, key) {
            Ok(Some(item)) => {
                if id_fn(&item) != id {
                    warn!(?path, expected = %id, actual = %id_fn(&item), "rejecting vault object with mismatched internal UUID");
                    continue;
                }
                items.push(item);
            }
            Ok(None) => {}
            Err(err) => {
                warn!(?path, "skipping unreadable or tampered vault object: {err}");
            }
        }
    }
    Ok(items)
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

    #[test]
    fn detects_tampered_vault_id_in_meta_via_canary_aad() {
        let dir = tempdir().unwrap();
        let mut store = VaultStore::open(dir.path());
        store
            .initialize_with_params("strong-passphrase-123", KdfParams::fast_for_tests(), false)
            .unwrap();

        let meta_path = dir.path().join(META_FILENAME);
        let mut meta: VaultMeta =
            serde_json::from_slice(&fs::read(&meta_path).unwrap()).unwrap();
        meta.vault_id = Uuid::new_v4();
        fs::write(&meta_path, serde_json::to_vec_pretty(&meta).unwrap()).unwrap();

        let mut reopened = VaultStore::open(dir.path());
        assert!(matches!(
            reopened.unlock_with_passphrase("strong-passphrase-123", false),
            Err(VaultError::InvalidPassphraseOrTampered)
        ));
    }

    #[test]
    fn rejects_weak_and_blank_passphrases() {
        let dir = tempdir().unwrap();
        let mut store = VaultStore::open(dir.path());
        assert!(matches!(
            store.initialize_with_params("short77", KdfParams::fast_for_tests(), false),
            Err(VaultError::WeakPassphrase)
        ));
        assert!(matches!(
            store.initialize_with_params("        ", KdfParams::fast_for_tests(), false),
            Err(VaultError::WeakPassphrase)
        ));
    }

    #[test]
    fn scrubs_sensitive_fields_in_deleted_tombstones() {
        let dir = tempdir().unwrap();
        let mut store = VaultStore::open(dir.path());
        store
            .initialize_with_params("tombstone-passphrase", KdfParams::fast_for_tests(), false)
            .unwrap();

        let mut host = HostProfile::new(
            "Secret Prod DB",
            "db.secret.internal",
            5432,
            Some("dbadmin".into()),
            None,
        );
        host.notes = "very sensitive note".to_string();
        let id = host.id;
        store.save_host(host).unwrap();
        store.delete_host(id).unwrap();

        let path = dir.path().join(DIR_HOSTS).join(format!("{id}.fjord"));
        let key = store.key.as_ref().unwrap();
        let tombstone: HostProfile =
            load_single(&path, &object_aad(DIR_HOSTS, id), key)
                .unwrap()
                .unwrap();
        assert!(tombstone.deleted);
        assert!(tombstone.name.is_empty());
        assert!(tombstone.hostname.is_empty());
        assert!(tombstone.username.is_none());
        assert!(tombstone.notes.is_empty());
        assert_eq!(tombstone.port, 0);
    }

    #[test]
    fn rejects_oversized_and_symlinked_files() {
        let dir = tempdir().unwrap();
        let big = dir.path().join("huge.bin");
        fs::write(&big, vec![b'A'; 128]).unwrap();
        assert!(read_bounded_regular_file(&big, 64).is_err());
        assert!(read_bounded_regular_file(&big, 128).is_ok());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link = dir.path().join("link.bin");
            symlink(&big, &link).unwrap();
            assert!(read_bounded_regular_file(&link, 1024).is_err());
        }
    }

    #[test]
    fn roundtrips_device_backups_and_scrubs_tombstones() {
        let dir = tempdir().unwrap();
        let mut store = VaultStore::open(dir.path());
        store
            .initialize_with_params("device-backup-sync-pass", KdfParams::fast_for_tests(), false)
            .unwrap();

        // Save two separate device session backups.
        let dev_a = Uuid::new_v4();
        let dev_b = Uuid::new_v4();
        store
            .save_device_profile(DeviceProfile {
                id: dev_a,
                name: "Work MacBook".to_string(),
                os: "macos".to_string(),
                window_state_json: Some("{\"windows\":[]}".to_string()),
                updated_at: 0,
                deleted: false,
            })
            .unwrap();
        store
            .save_device_profile(DeviceProfile {
                id: dev_b,
                name: "Desktop PC".to_string(),
                os: "windows".to_string(),
                window_state_json: Some("{\"windows\":[]}".to_string()),
                updated_at: 0,
                deleted: false,
            })
            .unwrap();

        let mut store2 = VaultStore::open(dir.path());
        store2
            .unlock_with_passphrase("device-backup-sync-pass", false)
            .unwrap();
        assert_eq!(store2.snapshot().devices.len(), 2);

        // Deleting a device scrubs its tombstone and removes it from future reloads.
        store2.delete_device_profile(dev_b).unwrap();
        assert_eq!(store2.snapshot().devices.len(), 1);
        assert_eq!(store2.snapshot().devices[0].id, dev_a);
        let key = store2.key.as_ref().unwrap();
        let tomb: DeviceProfile = load_single(
            &dir.path().join(DIR_DEVICES).join(format!("{dev_b}.fjord")),
            &object_aad(DIR_DEVICES, dev_b),
            key,
        )
        .unwrap()
        .unwrap();
        assert!(tomb.deleted);
        assert!(tomb.name.is_empty());
        assert!(tomb.window_state_json.is_none());
    }

    #[test]
    fn roundtrips_encrypted_host_password_redacts_debug_and_scrubs_tombstone() {
        let dir = tempdir().unwrap();
        let mut store = VaultStore::open(dir.path());
        store
            .initialize_with_params("vault-master-passphrase", KdfParams::fast_for_tests(), false)
            .unwrap();

        let mut host = HostProfile::new(
            "MacMini",
            "172.16.12.34",
            22,
            Some("alice".to_string()),
            None,
        );
        host.password = Some("super-secret-ssh-pw".to_string());
        let host_id = host.id;

        let dbg = format!("{host:?}");
        assert!(!dbg.contains("super-secret-ssh-pw"));
        assert!(dbg.contains("has_password: true"));

        store.save_host(host).unwrap();

        // Reload from encrypted vault on disk and verify password round-trips intact.
        let mut store2 = VaultStore::open(dir.path());
        store2
            .unlock_with_passphrase("vault-master-passphrase", false)
            .unwrap();
        let loaded = store2
            .snapshot()
            .hosts
            .iter()
            .find(|h| h.id == host_id)
            .expect("host loaded");
        assert_eq!(loaded.password.as_deref(), Some("super-secret-ssh-pw"));

        // Deleting the host must scrub the password from the persisted tombstone.
        store2.delete_host(host_id).unwrap();
        let key = store2.key.as_ref().unwrap();
        let tomb: HostProfile = load_single(
            &dir.path().join(DIR_HOSTS).join(format!("{host_id}.fjord")),
            &object_aad(DIR_HOSTS, host_id),
            key,
        )
        .unwrap()
        .unwrap();
        assert!(tomb.deleted);
        assert!(tomb.password.is_none());
    }

    #[test]
    fn watcher_matches_canonical_symlinked_sync_paths_and_ignores_temp_files() {
        let configured = Path::new("/Users/alex/Dropbox/Dotfiles/Fjord");
        let canonical = Path::new("/Users/alex/Library/CloudStorage/Dropbox/Dotfiles/Fjord");

        assert!(is_relevant_vault_event_path(
            &canonical.join("hosts/11111111-2222-3333-4444-555555555555.fjord"),
            canonical,
            configured,
        ));
        assert!(is_relevant_vault_event_path(
            &configured.join("vault.meta.json"),
            canonical,
            configured,
        ));
        assert!(!is_relevant_vault_event_path(
            &canonical.join("hosts/.tmp-write.tmp"),
            canonical,
            configured,
        ));
        assert!(!is_relevant_vault_event_path(
            &canonical.join("settings.json"),
            canonical,
            configured,
        ));
        assert!(!is_relevant_vault_event_path(
            &canonical.join("hosts/nested/11111111-2222-3333-4444-555555555555.fjord"),
            canonical,
            configured,
        ));
    }

    #[test]
    fn deleting_bastion_host_clears_dangling_jump_host_references() {
        let dir = tempdir().unwrap();
        let mut store = VaultStore::open(dir.path());
        store
            .initialize_with_params("vault-master-passphrase", KdfParams::fast_for_tests(), false)
            .unwrap();

        let bastion = HostProfile::new("Bastion", "bastion.example.com", 22, None, None);
        let bastion_id = bastion.id;
        store.save_host(bastion).unwrap();

        let mut internal = HostProfile::new("Internal DB", "10.0.0.5", 22, None, None);
        internal.jump_host_id = Some(bastion_id);
        let internal_id = internal.id;
        store.save_host(internal).unwrap();

        store.delete_host(bastion_id).unwrap();
        let mem = store
            .snapshot()
            .hosts
            .iter()
            .find(|h| h.id == internal_id)
            .expect("internal host kept");
        assert_eq!(mem.jump_host_id, None);

        store.reload().unwrap();
        let reloaded = store
            .snapshot()
            .hosts
            .iter()
            .find(|h| h.id == internal_id)
            .expect("internal host reloaded");
        assert_eq!(reloaded.jump_host_id, None);
    }

    #[test]
    fn reload_locks_vault_when_meta_header_is_tampered_or_replaced() {
        let dir = tempdir().unwrap();
        let mut store = VaultStore::open(dir.path());
        store
            .initialize_with_params("vault-master-passphrase", KdfParams::fast_for_tests(), false)
            .unwrap();
        assert!(store.is_unlocked());

        // Replace `vault.meta.json` with a different vault's valid header.
        let other_dir = tempdir().unwrap();
        let mut other = VaultStore::open(other_dir.path());
        other
            .initialize_with_params("other-vault-passphrase", KdfParams::fast_for_tests(), false)
            .unwrap();
        fs::copy(
            other_dir.path().join(META_FILENAME),
            dir.path().join(META_FILENAME),
        )
        .unwrap();

        assert!(store.reload().is_err());
        assert!(!store.is_unlocked());
        assert!(store.snapshot().hosts.is_empty());
    }

    #[test]
    fn roundtrips_host_proxy_and_env_vars_and_scrubs_tombstone() {
        let dir = tempdir().unwrap();
        let mut store = VaultStore::open(dir.path());
        store
            .initialize_with_params("vault-master-passphrase", KdfParams::fast_for_tests(), false)
            .unwrap();

        let mut host = HostProfile::new(
            "Corp Bastion",
            "10.50.0.10",
            2222,
            Some("ops".to_string()),
            None,
        );
        host.proxy = Some("http://alice:proxy-secret@proxy.corp.internal:3128".to_string());
        host.env_vars = vec![
            ("EDITOR".to_string(), "nvim".to_string()),
            ("APP_ENV".to_string(), "staging".to_string()),
        ];
        let debug_str = format!("{host:?}");
        assert!(!debug_str.contains("proxy-secret"));
        assert!(debug_str.contains("has_proxy: true"));

        let id = host.id;
        store.save_host(host).unwrap();

        store.reload().unwrap();
        let loaded = store
            .snapshot()
            .hosts
            .iter()
            .find(|h| h.id == id)
            .expect("host reloaded");
        assert_eq!(
            loaded.proxy.as_deref(),
            Some("http://alice:proxy-secret@proxy.corp.internal:3128")
        );
        assert_eq!(
            loaded.env_vars,
            vec![
                ("EDITOR".to_string(), "nvim".to_string()),
                ("APP_ENV".to_string(), "staging".to_string()),
            ]
        );

        // Delete host and verify tombstone scrubbed proxy and env_vars cleanly.
        store.delete_host(id).unwrap();
        let path = dir.path().join(DIR_HOSTS).join(format!("{id}.fjord"));
        let key = store.key.as_ref().unwrap();
        let tomb: HostProfile =
            load_single(&path, &object_aad(DIR_HOSTS, id), key)
                .unwrap()
                .unwrap();
        assert!(tomb.deleted);
        assert!(tomb.proxy.is_none());
        assert!(tomb.env_vars.is_empty());
    }

    #[test]
    fn roundtrips_host_forwards_startup_command_scheme_and_scrubs_tombstone() {
        let parsed = crate::parse_host_port_forwards(
            "L 5432:127.0.0.1:5432, R 8080:127.0.0.1:3000, D 1080, L [::1]:6379:[::1]:6379",
        )
        .unwrap();
        assert_eq!(parsed.len(), 4);
        assert_eq!(
            crate::format_host_port_forwards(&parsed),
            "L 5432:127.0.0.1:5432, R 8080:127.0.0.1:3000, D 1080, L [::1]:6379:[::1]:6379"
        );
        // Non-loopback bind host must be rejected.
        assert!(crate::parse_host_port_forwards("L 0.0.0.0:5432:127.0.0.1:5432").is_err());
        assert!(crate::parse_host_port_forwards("D 0.0.0.0:1080").is_err());

        let dir = tempdir().unwrap();
        let mut store = VaultStore::open(dir.path());
        store
            .initialize_with_params("profile-fields-test-pass", KdfParams::fast_for_tests(), false)
            .unwrap();

        let mut host = HostProfile::new("Prod API", "prod.example.com", 22, Some("ops".into()), None);
        host.port_forwards = parsed.clone();
        host.startup_command = Some("tmux attach -d || tmux new".to_string());
        host.tunnel_only = true;
        host.color_scheme = Some("Dracula".to_string());
        host.auto_log_session = true;
        let debug_str = format!("{host:?}");
        assert!(!debug_str.contains("tmux attach"));
        assert!(debug_str.contains("has_startup_command: true"));

        let id = host.id;
        store.save_host(host).unwrap();
        store.reload().unwrap();

        let loaded = store.snapshot().hosts.iter().find(|h| h.id == id).unwrap();
        assert_eq!(loaded.port_forwards, parsed);
        assert_eq!(
            loaded.startup_command.as_deref(),
            Some("tmux attach -d || tmux new")
        );
        assert!(loaded.tunnel_only);
        assert_eq!(loaded.color_scheme.as_deref(), Some("Dracula"));
        assert!(loaded.auto_log_session);

        store.delete_host(id).unwrap();
        let path = dir.path().join(DIR_HOSTS).join(format!("{id}.fjord"));
        let key = store.key.as_ref().unwrap();
        let tomb: HostProfile = load_single(&path, &object_aad(DIR_HOSTS, id), key)
            .unwrap()
            .unwrap();
        assert!(tomb.deleted);
        assert!(tomb.port_forwards.is_empty());
        assert!(tomb.startup_command.is_none());
        assert!(!tomb.tunnel_only);
        assert!(tomb.color_scheme.is_none());
        assert!(!tomb.auto_log_session);
    }

    #[test]
    fn roundtrips_encrypted_ssh_keys_scrubs_tombstone_and_clears_dangling_host_ref() {
        let dir = tempdir().unwrap();
        let mut store = VaultStore::open(dir.path());
        store
            .initialize_with_params("ssh-keys-test-pass", KdfParams::fast_for_tests(), false)
            .unwrap();

        let record = SshKeyRecord::new(
            "Prod Key",
            "Ed25519",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyMaterial prod@fjord",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET_MATERIAL\n-----END OPENSSH PRIVATE KEY-----\n",
            "SHA256:TestFingerprint1234567890",
            "prod@fjord",
        );
        let dbg = format!("{record:?}");
        assert!(!dbg.contains("SECRET_MATERIAL"));
        assert!(dbg.contains("[REDACTED]"));

        let key_id = record.id;
        store.save_ssh_key(record).unwrap();

        let mut host = HostProfile::new("Web 01", "web01.example.com", 22, Some("ops".into()), None);
        host.vault_key_id = Some(key_id);
        let host_id = host.id;
        store.save_host(host).unwrap();

        store.reload().unwrap();
        assert_eq!(store.snapshot().ssh_keys.len(), 1);
        assert_eq!(store.snapshot().ssh_keys[0].id, key_id);
        assert_eq!(
            store
                .snapshot()
                .hosts
                .iter()
                .find(|h| h.id == host_id)
                .unwrap()
                .vault_key_id,
            Some(key_id)
        );

        // Deleting the key must scrub its tombstone AND clear dangling host.vault_key_id.
        store.delete_ssh_key(key_id).unwrap();
        assert!(store.snapshot().ssh_keys.is_empty());
        assert_eq!(
            store
                .snapshot()
                .hosts
                .iter()
                .find(|h| h.id == host_id)
                .unwrap()
                .vault_key_id,
            None
        );

        let path = dir.path().join(DIR_KEYS).join(format!("{key_id}.fjord"));
        let vkey = store.key.as_ref().unwrap();
        let tomb: SshKeyRecord = load_single(&path, &object_aad(DIR_KEYS, key_id), vkey)
            .unwrap()
            .unwrap();
        assert!(tomb.deleted);
        assert!(tomb.private_key_pem.is_empty());
        assert!(tomb.public_key.is_empty());
        assert!(tomb.name.is_empty());
    }
}
