use std::{
    fs,
    path::Path,
    sync::{Arc, Mutex},
};

use peergent_core::{new_device_id, validate_device_name};
use peergent_crypto::{
    Identity, RecoveryCode, b64url_encode, decrypt_backup, decrypt_keystore,
    encrypt_backup_with_passphrase, encrypt_backup_with_recovery_code, encrypt_keystore,
    keystore_version, ml_dsa_fingerprint,
};
use peergent_store::{DeviceStatus, Store, StoredDevice, StoredIdentity};
use serde_json::json;

use crate::{
    daemon::{
        APPROVAL_CLAIM_LEASE_MS, Daemon, DaemonInner, DaemonOptions, KEYSTORE_FILE, STORE_FILE,
    },
    error::DaemonError,
    identity_lock::{try_lock_identity, wait_lock_identity},
    util::{ensure_private_dir, fsync_parent, now_ms, write_private_file_atomic},
};

pub(crate) const NEXT_KEYSTORE_FILE: &str = "identity.json.next";

/// Result of a successful local identity rotation (or targeted device
/// revocation, which rotates the shared identity).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityRotationOutcome {
    pub agent_id: String,
    pub old_generation: u32,
    pub new_generation: u32,
    pub old_ml_dsa_fingerprint: String,
    pub new_ml_dsa_fingerprint: String,
    pub old_pq_key_origin: String,
    pub new_pq_key_origin: String,
    pub root_pq_origin: String,
    pub revoked_relationships: usize,
    pub revoked_devices: Vec<StoredDevice>,
    pub target_device_id: Option<String>,
}

pub(crate) fn stored_identity_row(
    identity: &Identity,
    display_name: &str,
    created_at_ms: u64,
) -> StoredIdentity {
    StoredIdentity {
        agent_id: identity.agent_id().to_string(),
        display_name: display_name.to_string(),
        ed25519_pub: b64url_encode(identity.ed25519_public()),
        x25519_pub: b64url_encode(identity.x25519_public()),
        ml_dsa_pub: b64url_encode(identity.ml_dsa_public()),
        ml_kem_pub: b64url_encode(identity.ml_kem_public()),
        created_at_ms,
        key_generation: identity.generation(),
    }
}

fn identity_matches_row(
    identity: &Identity,
    row: &StoredIdentity,
    allow_legacy_empty_pq: bool,
) -> bool {
    if identity.agent_id() != row.agent_id
        || identity.generation() != row.key_generation
        || b64url_encode(identity.ed25519_public()) != row.ed25519_pub
        || b64url_encode(identity.x25519_public()) != row.x25519_pub
    {
        return false;
    }
    if allow_legacy_empty_pq && row.ml_dsa_pub.is_empty() && row.ml_kem_pub.is_empty() {
        return true;
    }
    b64url_encode(identity.ml_dsa_public()) == row.ml_dsa_pub
        && b64url_encode(identity.ml_kem_public()) == row.ml_kem_pub
}

fn read_keystore_file(
    path: &Path,
    passphrase: &str,
) -> Result<Option<(Identity, u8)>, DaemonError> {
    let json = match fs::read_to_string(path) {
        Ok(json) => json,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(DaemonError::Io(err)),
    };
    let identity = decrypt_keystore(&json, passphrase)?;
    let version = keystore_version(&json)?;
    Ok(Some((identity, version)))
}

fn remove_store_files(data_dir: &Path) -> Result<(), DaemonError> {
    let base = data_dir.join(STORE_FILE);
    for suffix in ["", "-wal", "-shm"] {
        let path = if suffix.is_empty() {
            base.clone()
        } else {
            base.with_file_name(format!("{STORE_FILE}{suffix}"))
        };
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(DaemonError::Io(err)),
        }
    }
    Ok(())
}

/// Validate that `data_dir` is a fresh or safely-recoverable identity-less
/// target, cleaning only orphan `.next`/identity-less empty stores. Must be
/// called while holding the identity lock.
pub(crate) fn prepare_fresh_target_locked(data_dir: &Path) -> Result<(), DaemonError> {
    let keystore_path = data_dir.join(KEYSTORE_FILE);
    if keystore_path.exists() {
        return Err(DaemonError::AlreadyInitialized(
            keystore_path.display().to_string(),
        ));
    }
    let store_path = data_dir.join(STORE_FILE);
    if store_path.exists() {
        let store = Store::open(&store_path)?;
        if store.get_identity()?.is_some() || store.has_any_state()? {
            return Err(DaemonError::AlreadyInitialized(
                "store contains identity or user state".to_string(),
            ));
        }
        drop(store);
        remove_store_files(data_dir)?;
    }
    let next_path = data_dir.join(NEXT_KEYSTORE_FILE);
    match fs::remove_file(&next_path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(DaemonError::Io(err)),
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn persist_fresh_locked(
    data_dir: &Path,
    keystore_json: &str,
    identity_row: &StoredIdentity,
    current_device: &StoredDevice,
    parent_device: Option<&StoredDevice>,
    actor: &str,
    audit_event: &str,
    audit_detail_json: &str,
    now_ms: u64,
) -> Result<Store, DaemonError> {
    let next_path = data_dir.join(NEXT_KEYSTORE_FILE);
    let keystore_path = data_dir.join(KEYSTORE_FILE);
    write_private_file_atomic(&next_path, keystore_json.as_bytes())?;
    let store_path = data_dir.join(STORE_FILE);
    let mut store = match Store::open(&store_path) {
        Ok(store) => store,
        Err(err) => {
            let _ = fs::remove_file(&next_path);
            let _ = remove_store_files(data_dir);
            return Err(err.into());
        }
    };
    if let Err(err) = store.initialize_identity_with_devices(
        identity_row,
        current_device,
        parent_device,
        actor,
        audit_event,
        audit_detail_json,
        now_ms,
    ) {
        drop(store);
        let _ = fs::remove_file(&next_path);
        let _ = remove_store_files(data_dir);
        return Err(err.into());
    }
    drop(store);
    if let Err(err) = fs::rename(&next_path, &keystore_path) {
        // The DB row is committed; leave .next for open reconciliation.
        return Err(DaemonError::Io(err));
    }
    fsync_parent(&keystore_path)?;
    Store::open(&store_path).map_err(DaemonError::from)
}

fn build_daemon(
    data_dir: &Path,
    identity: Identity,
    identity_row: StoredIdentity,
    store: Store,
    keystore_version: u8,
    options: DaemonOptions,
) -> Daemon {
    Daemon {
        inner: Arc::new(DaemonInner {
            data_dir: data_dir.to_path_buf(),
            identity,
            identity_row,
            keystore_version,
            store: Mutex::new(store),
            reviewer: options.reviewer,
            reviewer_max_tokens: options
                .reviewer_max_tokens
                .unwrap_or(peergent_llm::DEFAULT_REVIEWER_MAX_TOKENS)
                .max(1),
            transport: options.transport,
            iroh: tokio::sync::Mutex::new(None),
            broker: options.broker,
            connector: options.connector,
            connector_presence: options.connector_presence,
            auto_draft_inflight: Mutex::new(std::collections::HashSet::new()),
            acp: options.acp,
            extra_inbound_detector: options.extra_inbound_detector,
            postbox: options.postbox,
            postbox_drain_lock: tokio::sync::Mutex::new(()),
        }),
    }
}

/// Implementation for `Daemon::init_with_options` /
/// `Daemon::init_with_device_name`.
pub(crate) fn init_impl(
    data_dir: &Path,
    display_name: &str,
    device_name: &str,
    passphrase: &str,
    options: DaemonOptions,
) -> Result<Daemon, DaemonError> {
    if display_name.trim().is_empty() {
        return Err(DaemonError::InvalidRequest(
            "display name must not be empty".to_string(),
        ));
    }
    let display_name = display_name.trim().to_string();
    let device_name = validate_device_name(device_name).map_err(DaemonError::InvalidRequest)?;
    ensure_private_dir(data_dir)?;
    let _lock = try_lock_identity(data_dir)?;
    prepare_fresh_target_locked(data_dir)?;

    let identity = Identity::generate();
    let now = now_ms();
    let row = stored_identity_row(&identity, &display_name, now);
    let current_device = StoredDevice {
        device_id: new_device_id(),
        display_name: device_name,
        status: DeviceStatus::Active,
        is_current: true,
        enrolled_at_ms: now,
        revoked_at_ms: None,
    };
    let keystore = encrypt_keystore(&identity, passphrase)?;
    let detail = json!({
        "agent_id": row.agent_id,
        "display_name": row.display_name,
        "key_generation": row.key_generation,
        "pq_key_origin": identity.pq_key_origin().as_str(),
        "root_pq_origin": identity.root_pq_origin().as_str(),
        "device_id": current_device.device_id,
        "device_name": current_device.display_name,
    })
    .to_string();
    let store = persist_fresh_locked(
        data_dir,
        &keystore,
        &row,
        &current_device,
        None,
        identity.agent_id(),
        "identity_created",
        &detail,
        now,
    )?;
    drop(_lock);
    Ok(build_daemon(data_dir, identity, row, store, 3, options))
}

/// Implementation for `Daemon::open_with_options` with cross-process lock and
/// `.next` reconciliation.
pub(crate) fn open_impl(
    data_dir: &Path,
    passphrase: &str,
    options: DaemonOptions,
) -> Result<Daemon, DaemonError> {
    let keystore_path = data_dir.join(KEYSTORE_FILE);
    if !data_dir.exists() {
        return Err(DaemonError::NotInitialized(
            keystore_path.display().to_string(),
        ));
    }
    let _lock = wait_lock_identity(data_dir)?;
    let store_path = data_dir.join(STORE_FILE);
    let mut store = Store::open(&store_path)?;
    let row = store.get_identity()?;
    let next_path = data_dir.join(NEXT_KEYSTORE_FILE);
    let next_exists = next_path.exists();

    let Some(mut row) = row else {
        if next_exists {
            if store.has_any_state()? {
                return Err(DaemonError::IdentityMismatch);
            }
            match fs::remove_file(&next_path) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(DaemonError::Io(err)),
            }
            return Err(DaemonError::NotInitialized(
                "store has no identity row".to_string(),
            ));
        }
        return Err(DaemonError::NotInitialized(
            "store has no identity row".to_string(),
        ));
    };

    let current_result = read_keystore_file(&keystore_path, passphrase);
    let mut selected: Option<(Identity, u8)> = None;

    if next_exists {
        if let Ok(Some((current_identity, current_version))) = current_result
            && identity_matches_row(&current_identity, &row, true)
        {
            match fs::remove_file(&next_path) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(DaemonError::Io(err)),
            }
            selected = Some((current_identity, current_version));
        }
        if selected.is_none() {
            match read_keystore_file(&next_path, passphrase)? {
                Some((next_identity, next_version))
                    if identity_matches_row(&next_identity, &row, false) =>
                {
                    fs::rename(&next_path, &keystore_path)?;
                    fsync_parent(&keystore_path)?;
                    selected = Some((next_identity, next_version));
                }
                Some(_) | None => return Err(DaemonError::IdentityMismatch),
            }
        }
    } else {
        match current_result? {
            Some((current_identity, current_version))
                if identity_matches_row(&current_identity, &row, true) =>
            {
                selected = Some((current_identity, current_version));
            }
            Some(_) => return Err(DaemonError::IdentityMismatch),
            None => {
                return Err(DaemonError::NotInitialized(
                    keystore_path.display().to_string(),
                ));
            }
        }
    }

    let (identity, version) = selected.ok_or(DaemonError::IdentityMismatch)?;
    if row.ml_dsa_pub.is_empty() && row.ml_kem_pub.is_empty() {
        let expected_dsa = b64url_encode(identity.ml_dsa_public());
        let expected_kem = b64url_encode(identity.ml_kem_public());
        let now = now_ms();
        let migrated =
            store.migrate_identity_pq(identity.agent_id(), &expected_dsa, &expected_kem, now)?;
        if !migrated {
            return Err(DaemonError::IdentityMismatch);
        }
        row.ml_dsa_pub = expected_dsa;
        row.ml_kem_pub = expected_kem;
    }
    let now = now_ms();
    let recovered = store.recover_stale_approvals(now, APPROVAL_CLAIM_LEASE_MS)?;
    if recovered > 0 {
        store.append_audit(
            identity.agent_id(),
            "approvals_recovered",
            &json!({"count": recovered}).to_string(),
            now,
        )?;
    }
    store.ensure_current_device(now)?;
    drop(_lock);
    Ok(build_daemon(
        data_dir, identity, row, store, version, options,
    ))
}

impl Daemon {
    /// Initialize a new identity in `data_dir` with an explicit local device name.
    pub fn init_with_device_name(
        data_dir: &Path,
        display_name: &str,
        device_name: &str,
        passphrase: &str,
    ) -> Result<Self, DaemonError> {
        init_impl(
            data_dir,
            display_name,
            device_name,
            passphrase,
            DaemonOptions::default(),
        )
    }

    /// Initialize with explicit daemon options and local device name.
    pub fn init_with_options_and_device_name(
        data_dir: &Path,
        display_name: &str,
        device_name: &str,
        passphrase: &str,
        options: DaemonOptions,
    ) -> Result<Self, DaemonError> {
        init_impl(data_dir, display_name, device_name, passphrase, options)
    }

    /// Current operational key generation.
    pub fn key_generation(&self) -> u32 {
        self.inner.identity.generation()
    }

    /// Keystore file version last loaded/adopted (1, 2, or 3).
    pub fn keystore_version(&self) -> u8 {
        self.inner.keystore_version
    }

    /// Origin of current operational PQ seeds (`fresh` or `legacy_v1_derived`).
    pub fn pq_key_origin(&self) -> &'static str {
        self.inner.identity.pq_key_origin().as_str()
    }

    /// Origin of the root-anchor ML-DSA seed (`fresh` or `legacy_v1_derived`).
    pub fn root_pq_origin(&self) -> &'static str {
        self.inner.identity.root_pq_origin().as_str()
    }

    /// Fetch the current active local device record.
    pub fn current_device(&self) -> Result<StoredDevice, DaemonError> {
        self.lock_store()?
            .get_current_device()?
            .ok_or_else(|| DaemonError::NotInitialized("no current device record".to_string()))
    }

    /// List local device records.
    pub fn list_devices(&self) -> Result<Vec<StoredDevice>, DaemonError> {
        Ok(self.lock_store()?.list_devices()?)
    }

    /// Count active local device records.
    pub fn active_device_count(&self) -> Result<usize, DaemonError> {
        Ok(self.lock_store()?.active_device_count()?)
    }

    /// Create an encrypted passphrase-protected backup of the full identity.
    pub fn create_backup_with_passphrase(
        &self,
        backup_passphrase: &str,
        now: u64,
    ) -> Result<String, DaemonError> {
        let json = encrypt_backup_with_passphrase(
            &self.inner.identity,
            self.display_name(),
            backup_passphrase,
        )?;
        self.audit(
            "backup_created",
            json!({
                "agent_id": self.agent_id(),
                "key_generation": self.key_generation(),
                "pq_key_origin": self.pq_key_origin(),
                "root_pq_origin": self.root_pq_origin(),
                "mode": "passphrase",
            }),
            now,
        )?;
        Ok(json)
    }

    /// Create an encrypted recovery-code-protected backup; the returned code is
    /// shown to the user once and never stored in the backup or audit log.
    pub fn create_backup_with_recovery_code(
        &self,
        now: u64,
    ) -> Result<(String, RecoveryCode), DaemonError> {
        let (json, code) =
            encrypt_backup_with_recovery_code(&self.inner.identity, self.display_name())?;
        self.audit(
            "backup_created",
            json!({
                "agent_id": self.agent_id(),
                "key_generation": self.key_generation(),
                "pq_key_origin": self.pq_key_origin(),
                "root_pq_origin": self.root_pq_origin(),
                "mode": "recovery_code",
            }),
            now,
        )?;
        Ok((json, code))
    }

    /// Restore an encrypted backup into a fresh data directory with an
    /// independent local keystore passphrase and a fresh local device id.
    pub fn restore_from_backup(
        data_dir: &Path,
        local_passphrase: &str,
        backup_json: &str,
        backup_secret: &str,
        device_name: &str,
        options: DaemonOptions,
    ) -> Result<Self, DaemonError> {
        let restored = decrypt_backup(backup_json, backup_secret)?;
        let device_name = validate_device_name(device_name).map_err(DaemonError::InvalidRequest)?;
        ensure_private_dir(data_dir)?;
        let _lock = try_lock_identity(data_dir)?;
        prepare_fresh_target_locked(data_dir)?;

        let identity = restored.identity;
        let now = now_ms();
        let row = stored_identity_row(&identity, &restored.display_name, now);
        let current_device = StoredDevice {
            device_id: new_device_id(),
            display_name: device_name.clone(),
            status: DeviceStatus::Active,
            is_current: true,
            enrolled_at_ms: now,
            revoked_at_ms: None,
        };
        let keystore = encrypt_keystore(&identity, local_passphrase)?;
        let detail = json!({
            "agent_id": row.agent_id,
            "key_generation": row.key_generation,
            "pq_key_origin": identity.pq_key_origin().as_str(),
            "root_pq_origin": identity.root_pq_origin().as_str(),
            "mode": restored.unlock_mode.as_str(),
            "device_id": current_device.device_id,
            "device_name": current_device.display_name,
        })
        .to_string();
        let store = persist_fresh_locked(
            data_dir,
            &keystore,
            &row,
            &current_device,
            None,
            identity.agent_id(),
            "identity_recovered",
            &detail,
            now,
        )?;
        drop(_lock);
        Ok(build_daemon(data_dir, identity, row, store, 3, options))
    }

    /// Rotate operational keys to the next generation, revoking all live local
    /// relationships and active non-current device records atomically.
    pub fn rotate_identity(
        mut self,
        passphrase: &str,
        now: u64,
    ) -> Result<(Self, IdentityRotationOutcome), DaemonError> {
        self.rotate_identity_locked(passphrase, None, now)
    }

    /// Revoke one active non-current local device record by rotating the shared
    /// identity (all active non-current devices are revoked by rotation).
    pub fn revoke_device(
        mut self,
        passphrase: &str,
        device_id: &str,
        now: u64,
    ) -> Result<(Self, IdentityRotationOutcome), DaemonError> {
        self.rotate_identity_locked(passphrase, Some(device_id), now)
    }

    fn rotate_identity_locked(
        &mut self,
        passphrase: &str,
        target_device_id: Option<&str>,
        now: u64,
    ) -> Result<(Self, IdentityRotationOutcome), DaemonError> {
        if Arc::get_mut(&mut self.inner).is_none() {
            return Err(DaemonError::InvalidRequest(
                "drop all daemon clones before rotating identity".to_string(),
            ));
        }
        let data_dir = self.inner.data_dir.clone();
        let lock = try_lock_identity(&data_dir)?;
        let keystore_path = data_dir.join(KEYSTORE_FILE);
        let keystore_json = fs::read_to_string(&keystore_path).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                DaemonError::NotInitialized(keystore_path.display().to_string())
            } else {
                DaemonError::Io(err)
            }
        })?;
        let file_identity = decrypt_keystore(&keystore_json, passphrase)?;
        if !identity_matches_row(&file_identity, &self.inner.identity_row, false)
            || file_identity.agent_id() != self.inner.identity.agent_id()
            || file_identity.generation() != self.inner.identity.generation()
            || file_identity.ed25519_public() != self.inner.identity.ed25519_public()
            || file_identity.x25519_public() != self.inner.identity.x25519_public()
            || file_identity.ml_dsa_public() != self.inner.identity.ml_dsa_public()
            || file_identity.ml_kem_public() != self.inner.identity.ml_kem_public()
        {
            return Err(DaemonError::IdentityMismatch);
        }
        let current_device = {
            let store = self.lock_store()?;
            store.get_current_device()?.ok_or_else(|| {
                DaemonError::NotInitialized("no current device record".to_string())
            })?
        };
        if let Some(target_id) = target_device_id {
            let store = self.lock_store()?;
            match store.get_device(target_id)? {
                None => return Err(DaemonError::DeviceNotFound(target_id.to_string())),
                Some(device) if device.is_current || device.status != DeviceStatus::Active => {
                    return Err(DaemonError::DeviceNotRevocable(target_id.to_string()));
                }
                Some(_) => {}
            }
        }

        let old_generation = self.inner.identity.generation();
        let old_ml_dsa_fingerprint =
            ml_dsa_fingerprint(&b64url_encode(self.inner.identity.ml_dsa_public()));
        let old_pq_key_origin = self.inner.identity.pq_key_origin().as_str().to_string();
        let new_identity = self.inner.identity.rotate()?;
        let new_generation = new_identity.generation();
        let new_ml_dsa_fingerprint =
            ml_dsa_fingerprint(&b64url_encode(new_identity.ml_dsa_public()));
        let new_pq_key_origin = new_identity.pq_key_origin().as_str().to_string();
        let root_pq_origin = new_identity.root_pq_origin().as_str().to_string();
        let new_row = StoredIdentity {
            agent_id: new_identity.agent_id().to_string(),
            display_name: self.inner.identity_row.display_name.clone(),
            ed25519_pub: b64url_encode(new_identity.ed25519_public()),
            x25519_pub: b64url_encode(new_identity.x25519_public()),
            ml_dsa_pub: b64url_encode(new_identity.ml_dsa_public()),
            ml_kem_pub: b64url_encode(new_identity.ml_kem_public()),
            created_at_ms: self.inner.identity_row.created_at_ms,
            key_generation: new_generation,
        };
        let new_keystore = encrypt_keystore(&new_identity, passphrase)?;
        let next_path = data_dir.join(NEXT_KEYSTORE_FILE);
        write_private_file_atomic(&next_path, new_keystore.as_bytes())?;

        let store_result = {
            let mut store = self.lock_store()?;
            store.rotate_identity_and_revoke(
                &new_row,
                &current_device.device_id,
                target_device_id,
                &old_ml_dsa_fingerprint,
                &new_ml_dsa_fingerprint,
                &old_pq_key_origin,
                &new_pq_key_origin,
                &root_pq_origin,
                now,
            )
        };
        let store_outcome = match store_result {
            Ok(outcome) => outcome,
            Err(err) => {
                let _ = fs::remove_file(&next_path);
                return Err(err.into());
            }
        };
        if let Err(err) = fs::rename(&next_path, &keystore_path) {
            // The store transaction is committed; leave .next for next open.
            return Err(DaemonError::Io(err));
        }
        fsync_parent(&keystore_path)?;

        self.audit_cancelled_jobs(&store_outcome.cancelled_jobs, "identity_rotated", now)?;
        let inner = Arc::get_mut(&mut self.inner).ok_or_else(|| {
            DaemonError::InvalidRequest(
                "drop all daemon clones before rotating identity".to_string(),
            )
        })?;
        inner.identity = new_identity;
        inner.identity_row = new_row;
        inner.keystore_version = 3;
        drop(lock);
        let outcome = IdentityRotationOutcome {
            agent_id: inner.identity.agent_id().to_string(),
            old_generation,
            new_generation,
            old_ml_dsa_fingerprint,
            new_ml_dsa_fingerprint,
            old_pq_key_origin,
            new_pq_key_origin,
            root_pq_origin,
            revoked_relationships: store_outcome.revoked_relationships,
            revoked_devices: store_outcome.revoked_devices,
            target_device_id: store_outcome.target_device_id,
        };
        Ok((self.clone(), outcome))
    }
}

/// Re-exported helper for writing a new backup file atomically without
/// overwriting an existing path.
pub use crate::util::write_backup_file_new;
