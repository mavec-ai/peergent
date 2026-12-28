//! Daemon identity lock, reconciliation, backup/restore, rotation, and device lifecycle tests.

use std::{
    fs,
    path::Path,
    time::{Duration, Instant},
};

use argon2::{Algorithm, Argon2, Params, Version as Argon2Version};
use chacha20poly1305::{
    KeyInit as _, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use peergent::{Daemon, DaemonError, DaemonOptions, write_backup_file_new};
use peergent_crypto::{
    Identity, PqKeyOrigin, b64url_encode, decrypt_keystore, encrypt_keystore, keystore_version,
};
use peergent_store::{DeviceStatus, Store, StoredDevice, StoredIdentity};
use zeroize::Zeroizing;

const PASS: &str = "lifecycle-daemon-passphrase";
const BACKUP_PASS: &str = "backup-passphrase-123";

fn store_path(dir: &Path) -> std::path::PathBuf {
    dir.join("peergent.sqlite")
}

fn device_id(ch: char) -> String {
    std::iter::repeat_n(ch, 32).collect()
}

fn legacy_v1_keystore(ed_seed: &[u8; 32], x_secret: &[u8; 32], passphrase: &str) -> String {
    let salt = [0x31u8; 16];
    let nonce = [0x32u8; 24];
    let m_cost = 8192u32;
    let t_cost = 1u32;
    let p_cost = 1u32;
    let params = Params::new(m_cost, t_cost, p_cost, Some(32)).unwrap();
    let argon2 = Argon2::new(Algorithm::Argon2id, Argon2Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), &salt, &mut key[..])
        .unwrap();
    let cipher = XChaCha20Poly1305::new_from_slice(&*key).unwrap();
    let payload = serde_json::json!({
        "ed25519_secret_hex": hex::encode(ed_seed),
        "x25519_secret_hex": hex::encode(x_secret),
    });
    let plaintext = Zeroizing::new(serde_json::to_vec(&payload).unwrap());
    let aad = format!("peergent-keystore-v1|argon2id|{m_cost}|{t_cost}|{p_cost}");
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext.as_slice(),
                aad: aad.as_bytes(),
            },
        )
        .unwrap();
    serde_json::to_string(&serde_json::json!({
        "version": 1,
        "kdf": "argon2id",
        "m_cost_kib": m_cost,
        "t_cost": t_cost,
        "p_cost": p_cost,
        "salt": b64url_encode(salt),
        "nonce": b64url_encode(nonce),
        "ciphertext": b64url_encode(ciphertext),
    }))
    .unwrap()
}

fn event_details(daemon: &Daemon, event: &str) -> Vec<serde_json::Value> {
    daemon
        .audit_events()
        .unwrap()
        .into_iter()
        .filter(|entry| entry.event == event)
        .map(|entry| serde_json::from_str(&entry.detail_json).unwrap())
        .collect()
}

#[test]
fn init_records_custom_device_and_status_getters() {
    let dir = tempfile::tempdir().unwrap();
    let daemon =
        Daemon::init_with_device_name(dir.path(), "Alice", "  Work Laptop  ", PASS).unwrap();
    assert_eq!(daemon.key_generation(), 0);
    assert_eq!(daemon.keystore_version(), 3);
    assert_eq!(daemon.pq_key_origin(), "fresh");
    assert_eq!(daemon.root_pq_origin(), "fresh");
    let devices = daemon.list_devices().unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].display_name, "Work Laptop");
    assert!(devices[0].is_current);
    assert_eq!(daemon.current_device().unwrap(), devices[0]);
    assert_eq!(daemon.active_device_count().unwrap(), 1);
    assert_eq!(daemon.public_identity().key_generation, 0);
    assert_eq!(
        keystore_version(&fs::read_to_string(dir.path().join("identity.json")).unwrap()).unwrap(),
        3
    );
    let created = event_details(&daemon, "identity_created");
    assert_eq!(created.len(), 1);
    assert_eq!(created[0]["pq_key_origin"], "fresh");
    assert_eq!(created[0]["root_pq_origin"], "fresh");
    assert_eq!(created[0]["device_id"], devices[0].device_id);
    assert_eq!(created[0]["device_name"], "Work Laptop");

    // Invalid device names are rejected before creating files.
    for bad in ["", "   ", "line\nbreak", &"x".repeat(65)] {
        let d = tempfile::tempdir().unwrap();
        assert!(matches!(
            Daemon::init_with_device_name(d.path(), "Alice", bad, PASS),
            Err(DaemonError::InvalidRequest(_))
        ));
        assert!(!d.path().join("identity.json").exists());
        assert!(!store_path(d.path()).exists());
    }
}

#[test]
fn backup_and_restore_roundtrip_both_modes_and_preserve_provenance() {
    let dir = tempfile::tempdir().unwrap();
    let daemon =
        Daemon::init_with_device_name(dir.path(), "Alice", "Original Laptop", PASS).unwrap();
    let original = daemon.public_identity();
    let pass_json = daemon
        .create_backup_with_passphrase(BACKUP_PASS, 1_000)
        .unwrap();
    let (recovery_json, recovery_code) = daemon.create_backup_with_recovery_code(2_000).unwrap();
    assert!(!pass_json.contains(PASS));
    assert!(!recovery_json.contains(&recovery_code.to_words()));
    let backup_audits = event_details(&daemon, "backup_created");
    assert_eq!(backup_audits.len(), 2);
    assert_eq!(backup_audits[0]["mode"], "passphrase");
    assert_eq!(backup_audits[0]["pq_key_origin"], "fresh");
    assert_eq!(backup_audits[0]["root_pq_origin"], "fresh");
    assert_eq!(backup_audits[1]["mode"], "recovery_code");
    assert!(!pass_json.contains("Original Laptop"));
    assert!(!recovery_json.contains("Alice"));

    for (json, secret, mode) in [
        (pass_json.as_str(), BACKUP_PASS, "passphrase"),
        (
            recovery_json.as_str(),
            recovery_code.to_words().as_str(),
            "recovery_code",
        ),
    ] {
        let restore_dir = tempfile::tempdir().unwrap();
        let restored = Daemon::restore_from_backup(
            restore_dir.path(),
            "new-local-passphrase",
            json,
            secret,
            "Restored Laptop",
            DaemonOptions::default(),
        )
        .unwrap();
        assert_eq!(restored.public_identity(), original);
        assert_eq!(restored.display_name(), "Alice");
        assert_eq!(restored.key_generation(), 0);
        assert_eq!(restored.keystore_version(), 3);
        let current = restored.current_device().unwrap();
        assert_eq!(current.display_name, "Restored Laptop");
        assert!(current.is_current);
        assert_ne!(
            current.device_id,
            daemon.current_device().unwrap().device_id
        );
        let recovered = event_details(&restored, "identity_recovered");
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0]["mode"], mode);
        assert_eq!(recovered[0]["agent_id"], original.agent_id);
        assert_eq!(recovered[0]["pq_key_origin"], "fresh");
        assert_eq!(recovered[0]["root_pq_origin"], "fresh");
        assert_eq!(recovered[0]["device_name"], "Restored Laptop");
        assert_eq!(
            keystore_version(
                &fs::read_to_string(restore_dir.path().join("identity.json")).unwrap()
            )
            .unwrap(),
            3
        );
        // Reopen with the new local passphrase (not the backup secret).
        drop(restored);
        let reopened = Daemon::open(restore_dir.path(), "new-local-passphrase").unwrap();
        assert_eq!(reopened.public_identity(), original);
        assert_eq!(
            reopened.current_device().unwrap().display_name,
            "Restored Laptop"
        );
    }

    // Invalid backup secret or tampering fails before creating any files.
    for (json, secret) in [
        (pass_json.as_str(), "wrong-backup-passphrase"),
        (recovery_json.as_str(), "wrong recovery code"),
    ] {
        let restore_dir = tempfile::tempdir().unwrap();
        let result = Daemon::restore_from_backup(
            restore_dir.path(),
            "new-local-passphrase",
            json,
            secret,
            "Restored Laptop",
            DaemonOptions::default(),
        );
        assert!(result.is_err());
        assert!(!restore_dir.path().join("identity.json").exists());
        assert!(!restore_dir.path().join("identity.json.next").exists());
        assert!(!store_path(restore_dir.path()).exists());
    }
}

#[test]
fn restore_refuses_initialized_dirs_and_cleans_only_safe_partial_state() {
    let source_dir = tempfile::tempdir().unwrap();
    let source = Daemon::init_with_device_name(source_dir.path(), "Alice", "Source", PASS).unwrap();
    let backup = source
        .create_backup_with_passphrase(BACKUP_PASS, 1_000)
        .unwrap();

    // Initialized dir refused and untouched.
    let target_dir = tempfile::tempdir().unwrap();
    let target = Daemon::init_with_device_name(target_dir.path(), "Bob", "Target", PASS).unwrap();
    let bob_identity = target.public_identity();
    drop(target);
    assert!(matches!(
        Daemon::restore_from_backup(
            target_dir.path(),
            "new-local-passphrase",
            &backup,
            BACKUP_PASS,
            "Restored",
            DaemonOptions::default(),
        ),
        Err(DaemonError::AlreadyInitialized(_))
    ));
    let reopened = Daemon::open(target_dir.path(), PASS).unwrap();
    assert_eq!(reopened.public_identity(), bob_identity);
    drop(reopened);

    // Safe partial state: orphan .next + empty identity-less store gets cleaned and restored.
    let partial_dir = tempfile::tempdir().unwrap();
    fs::write(partial_dir.path().join("identity.json.next"), b"orphan").unwrap();
    {
        let _empty = Store::open(&store_path(partial_dir.path())).unwrap();
    }
    let restored = Daemon::restore_from_backup(
        partial_dir.path(),
        "new-local-passphrase",
        &backup,
        BACKUP_PASS,
        "Restored",
        DaemonOptions::default(),
    )
    .unwrap();
    assert_eq!(restored.display_name(), "Alice");
    assert!(!partial_dir.path().join("identity.json.next").exists());

    // Identity-less store with user rows must fail closed and never be deleted.
    let unsafe_dir = tempfile::tempdir().unwrap();
    fs::write(unsafe_dir.path().join("identity.json.next"), b"orphan").unwrap();
    {
        let mut store = Store::open(&store_path(unsafe_dir.path())).unwrap();
        store
            .append_audit("prg_x", "some_event", r#"{"x":1}"#, 10)
            .unwrap();
    }
    assert!(
        Daemon::restore_from_backup(
            unsafe_dir.path(),
            "new-local-passphrase",
            &backup,
            BACKUP_PASS,
            "Restored",
            DaemonOptions::default(),
        )
        .is_err()
    );
    assert!(unsafe_dir.path().join("identity.json.next").exists());
    assert!(!unsafe_dir.path().join("identity.json").exists());
    let store = Store::open(&store_path(unsafe_dir.path())).unwrap();
    assert!(store.has_any_state().unwrap());
    assert_eq!(store.list_audit().unwrap().len(), 1);
}

#[test]
fn backup_file_writer_is_private_atomic_and_refuses_overwrite() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("alice-backup.json");
    write_backup_file_new(&path, r#"{"hello":"world"}"#).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), r#"{"hello":"world"}"#);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    assert!(write_backup_file_new(&path, r#"{"other":true}"#).is_err());
    assert_eq!(fs::read_to_string(&path).unwrap(), r#"{"hello":"world"}"#);
    // No temp files left behind.
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    assert!(write_backup_file_new(&dir.path().join("missing/backup.json"), "{}").is_err());
}

#[test]
fn rotation_updates_identity_revokes_local_state_and_reopens() {
    let dir = tempfile::tempdir().unwrap();
    let daemon =
        Daemon::init_with_device_name(dir.path(), "Alice", "Current Laptop", PASS).unwrap();
    let original = daemon.public_identity();
    let current_device = daemon.current_device().unwrap();
    // Add a non-current active device record directly (schema/service record).
    let other_device = StoredDevice {
        device_id: device_id('b'),
        display_name: "Old Phone".to_string(),
        status: DeviceStatus::Active,
        is_current: false,
        enrolled_at_ms: 500,
        revoked_at_ms: None,
    };
    {
        // Use a separate handle on the same sqlite file after dropping the daemon is not possible
        // while holding it; insert through another Store connection (WAL allows concurrent use).
        let mut store = Store::open(&store_path(dir.path())).unwrap();
        store.insert_device(&other_device).unwrap();
    }
    // Wrong passphrase fails before any writes.
    let daemon = match daemon.rotate_identity("wrong-passphrase", 1_000) {
        Err(DaemonError::Crypto(_)) => Daemon::open(dir.path(), PASS).unwrap(),
        Err(other) => panic!("expected crypto error, got {other:?}"),
        Ok(_) => panic!("expected crypto error, got success"),
    };
    assert_eq!(daemon.key_generation(), 0);
    assert!(!dir.path().join("identity.json.next").exists());

    let clone = daemon.clone();
    let result = daemon.clone().rotate_identity(PASS, 1_000);
    assert!(matches!(result, Err(DaemonError::InvalidRequest(_))));
    drop(clone);

    let (rotated, outcome) = daemon.rotate_identity(PASS, 1_000).unwrap();
    assert_eq!(outcome.agent_id, original.agent_id);
    assert_eq!(outcome.old_generation, 0);
    assert_eq!(outcome.new_generation, 1);
    assert_eq!(outcome.old_pq_key_origin, "fresh");
    assert_eq!(outcome.new_pq_key_origin, "fresh");
    assert_eq!(outcome.root_pq_origin, "fresh");
    assert_eq!(outcome.revoked_relationships, 0);
    assert_eq!(outcome.revoked_devices.len(), 1);
    assert_eq!(outcome.revoked_devices[0].device_id, other_device.device_id);
    assert_eq!(outcome.revoked_devices[0].status, DeviceStatus::Revoked);
    assert!(outcome.revoked_devices[0].revoked_at_ms == Some(1_000));
    assert!(outcome.target_device_id.is_none());
    assert_eq!(rotated.key_generation(), 1);
    assert_eq!(rotated.keystore_version(), 3);
    assert_eq!(rotated.public_identity().key_generation, 1);
    assert_eq!(rotated.public_identity().agent_id, original.agent_id);
    assert_eq!(
        rotated.public_identity().root_public_keys().unwrap(),
        original.root_public_keys().unwrap()
    );
    assert_ne!(rotated.public_identity().ed25519_pub, original.ed25519_pub);
    assert!(!dir.path().join("identity.json.next").exists());
    let devices = rotated.list_devices().unwrap();
    let current = rotated.current_device().unwrap();
    assert_eq!(current.device_id, current_device.device_id);
    assert_eq!(current.status, DeviceStatus::Active);
    assert_eq!(current.revoked_at_ms, None);
    assert_eq!(
        devices
            .iter()
            .filter(|d| d.status == DeviceStatus::Active)
            .count(),
        1
    );
    assert_eq!(rotated.active_device_count().unwrap(), 1);
    let rotated_audits = event_details(&rotated, "identity_rotated");
    assert_eq!(rotated_audits.len(), 1);
    assert_eq!(rotated_audits[0]["old_generation"], 0);
    assert_eq!(rotated_audits[0]["new_generation"], 1);
    assert_eq!(rotated_audits[0]["root_pq_origin"], "fresh");
    assert_eq!(event_details(&rotated, "device_revoked").len(), 1);
    assert_eq!(
        rotated.audit_verify().unwrap(),
        rotated.audit_events().unwrap().len() as u64
    );
    assert_eq!(
        keystore_version(&fs::read_to_string(dir.path().join("identity.json")).unwrap()).unwrap(),
        3
    );

    drop(rotated);
    let reopened = Daemon::open(dir.path(), PASS).unwrap();
    assert_eq!(reopened.key_generation(), 1);
    assert_eq!(
        reopened.current_device().unwrap().device_id,
        current_device.device_id
    );

    // Second rotation reaches generation 2 and previous cert chains from gen1.
    let (gen2, outcome2) = reopened.rotate_identity(PASS, 2_000).unwrap();
    assert_eq!(outcome2.old_generation, 1);
    assert_eq!(outcome2.new_generation, 2);
    assert_eq!(gen2.public_identity().key_generation, 2);
    assert_eq!(gen2.public_identity().agent_id, original.agent_id);
    assert_eq!(
        gen2.public_identity().root_public_keys().unwrap(),
        original.root_public_keys().unwrap()
    );
    let pi2 = gen2.public_identity();
    assert!(pi2.validate().is_ok());
}

#[test]
fn revoke_device_validates_target_and_identifies_targeted_audit() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::init_with_device_name(dir.path(), "Alice", "Current", PASS).unwrap();
    let current = daemon.current_device().unwrap();
    let target = StoredDevice {
        device_id: device_id('c'),
        display_name: "Target".to_string(),
        status: DeviceStatus::Active,
        is_current: false,
        enrolled_at_ms: 500,
        revoked_at_ms: None,
    };
    let other = StoredDevice {
        device_id: device_id('d'),
        display_name: "Other".to_string(),
        status: DeviceStatus::Active,
        is_current: false,
        enrolled_at_ms: 600,
        revoked_at_ms: None,
    };
    {
        let mut store = Store::open(&store_path(dir.path())).unwrap();
        store.insert_device(&target).unwrap();
        store.insert_device(&other).unwrap();
    }
    drop(daemon);
    assert!(matches!(
        Daemon::open(dir.path(), PASS)
            .unwrap()
            .revoke_device(PASS, &device_id('e'), 100),
        Err(DaemonError::DeviceNotFound(id)) if id == device_id('e')
    ));
    assert!(matches!(
        Daemon::open(dir.path(), PASS)
            .unwrap()
            .revoke_device(PASS, &current.device_id, 100),
        Err(DaemonError::DeviceNotRevocable(_))
    ));
    let (rotated, outcome) = Daemon::open(dir.path(), PASS)
        .unwrap()
        .revoke_device(PASS, &target.device_id, 1_000)
        .unwrap();
    assert_eq!(
        outcome.target_device_id.as_deref(),
        Some(target.device_id.as_str())
    );
    assert_eq!(outcome.revoked_devices.len(), 2);
    assert_eq!(outcome.new_generation, 1);
    let device_events = event_details(&rotated, "device_revoked");
    assert_eq!(device_events.len(), 2);
    let targeted = device_events
        .iter()
        .find(|event| event["device_id"] == target.device_id)
        .unwrap();
    assert_eq!(targeted["reason"], "device_revoked");
    assert_eq!(targeted["target"], true);
    let untargeted = device_events
        .iter()
        .find(|event| event["device_id"] == other.device_id)
        .unwrap();
    assert_eq!(untargeted["reason"], "identity_rotated");
    assert_eq!(untargeted["target"], false);
    drop(rotated);

    // Revoked target is rejected after rotation.
    let reopened = Daemon::open(dir.path(), PASS).unwrap();
    assert!(matches!(
        reopened.revoke_device(PASS, &target.device_id, 2_000),
        Err(DaemonError::DeviceNotRevocable(_))
    ));
}

#[test]
fn legacy_v1_keystore_provenance_survives_open_backup_restore_and_rotation() {
    let dir = tempfile::tempdir().unwrap();
    let ed = [0x41u8; 32];
    let x = [0x42u8; 32];
    let legacy_identity = Identity::from_legacy_secret_bytes(&ed, &x).unwrap();
    let mut store = Store::open(&store_path(dir.path())).unwrap();
    store
        .set_identity(&StoredIdentity {
            agent_id: legacy_identity.agent_id().to_string(),
            display_name: "Legacy Alice".to_string(),
            ed25519_pub: b64url_encode(legacy_identity.ed25519_public()),
            x25519_pub: b64url_encode(legacy_identity.x25519_public()),
            ml_dsa_pub: b64url_encode(legacy_identity.ml_dsa_public()),
            ml_kem_pub: b64url_encode(legacy_identity.ml_kem_public()),
            created_at_ms: 10,
            key_generation: 0,
        })
        .unwrap();
    drop(store);
    let v1_json = legacy_v1_keystore(&ed, &x, PASS);
    fs::write(dir.path().join("identity.json"), &v1_json).unwrap();

    let daemon = Daemon::open(dir.path(), PASS).unwrap();
    assert_eq!(daemon.keystore_version(), 1);
    assert_eq!(
        daemon.pq_key_origin(),
        PqKeyOrigin::LegacyV1Derived.as_str()
    );
    assert_eq!(
        daemon.root_pq_origin(),
        PqKeyOrigin::LegacyV1Derived.as_str()
    );
    assert_eq!(
        keystore_version(&fs::read_to_string(dir.path().join("identity.json")).unwrap()).unwrap(),
        1
    );
    assert_eq!(
        fs::read_to_string(dir.path().join("identity.json")).unwrap(),
        v1_json
    );
    let original_root = daemon.public_identity().root_public_keys().unwrap();

    // Backup/restore preserves the legacy warning even though the new keystore is v3.
    let backup = daemon
        .create_backup_with_passphrase(BACKUP_PASS, 1_000)
        .unwrap();
    let restore_dir = tempfile::tempdir().unwrap();
    let restored = Daemon::restore_from_backup(
        restore_dir.path(),
        "new-passphrase",
        &backup,
        BACKUP_PASS,
        "Recovered device",
        DaemonOptions::default(),
    )
    .unwrap();
    assert_eq!(restored.keystore_version(), 3);
    assert_eq!(restored.pq_key_origin(), "legacy_v1_derived");
    assert_eq!(restored.root_pq_origin(), "legacy_v1_derived");
    let recovered = event_details(&restored, "identity_recovered");
    assert_eq!(recovered[0]["pq_key_origin"], "legacy_v1_derived");
    assert_eq!(recovered[0]["root_pq_origin"], "legacy_v1_derived");

    // Rotating the legacy-origin identity makes operational keys fresh and keeps root provenance.
    drop(daemon);
    let reopened = Daemon::open(dir.path(), PASS).unwrap();
    let (rotated, outcome) = reopened.rotate_identity(PASS, 2_000).unwrap();
    assert_eq!(outcome.old_pq_key_origin, "legacy_v1_derived");
    assert_eq!(outcome.new_pq_key_origin, "fresh");
    assert_eq!(outcome.root_pq_origin, "legacy_v1_derived");
    assert_eq!(rotated.keystore_version(), 3);
    assert_eq!(rotated.pq_key_origin(), "fresh");
    assert_eq!(rotated.root_pq_origin(), "legacy_v1_derived");
    assert_eq!(
        rotated.public_identity().root_public_keys().unwrap(),
        original_root
    );
    assert_ne!(
        rotated.public_identity().ed25519_pub,
        legacy_identity.public_identity("x", vec![]).ed25519_pub
    );
    drop(rotated);
    let reopened_rotated = Daemon::open(dir.path(), PASS).unwrap();
    assert_eq!(reopened_rotated.key_generation(), 1);
    assert_eq!(reopened_rotated.pq_key_origin(), "fresh");
    assert_eq!(reopened_rotated.root_pq_origin(), "legacy_v1_derived");
    // The old v1 file remains independently readable with legacy origins.
    let old_again = decrypt_keystore(&v1_json, PASS).unwrap();
    assert_eq!(old_again.pq_key_origin(), PqKeyOrigin::LegacyV1Derived);
    assert_eq!(old_again.root_pq_origin(), PqKeyOrigin::LegacyV1Derived);
}

#[test]
fn identity_lock_blocks_rotation_and_times_out_open() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::init_with_device_name(dir.path(), "Alice", "Laptop", PASS).unwrap();
    let lock_path = dir.path().join("identity.lock");
    {
        use std::fs::OpenOptions;
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .unwrap();
        file.try_lock().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600));
        }
        let result = daemon.rotate_identity(PASS, 1_000);
        assert!(matches!(result, Err(DaemonError::IdentityBusy)));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
    // Lock released; the same daemon handle was consumed by the failed rotation attempt, so reopen.
    let reopened = Daemon::open(dir.path(), PASS).unwrap();
    assert_eq!(reopened.key_generation(), 0);
    drop(reopened);

    let file = {
        use std::fs::OpenOptions;
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .unwrap();
        file.try_lock().unwrap();
        file
    };
    let started = Instant::now();
    let result = Daemon::open(dir.path(), PASS);
    let elapsed = started.elapsed();
    assert!(matches!(result, Err(DaemonError::IdentityBusy)));
    assert!(
        elapsed >= Duration::from_secs(4),
        "open must wait before IdentityBusy, waited {elapsed:?}"
    );
    drop(file);
    assert!(Daemon::open(dir.path(), PASS).is_ok());
}

#[test]
fn open_reconciliation_adopts_matching_next_discards_stale_and_fails_closed() {
    let pass = PASS;
    // Adopt .next after a simulated crash after DB commit/before rename.
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::init_with_device_name(dir.path(), "Alice", "Laptop", pass).unwrap();
    let identity0 = decrypt_keystore(
        &fs::read_to_string(dir.path().join("identity.json")).unwrap(),
        pass,
    )
    .unwrap();
    let identity1 = identity0.rotate().unwrap();
    drop(daemon);
    let new_row = StoredIdentity {
        agent_id: identity1.agent_id().to_string(),
        display_name: "Alice".to_string(),
        ed25519_pub: b64url_encode(identity1.ed25519_public()),
        x25519_pub: b64url_encode(identity1.x25519_public()),
        ml_dsa_pub: b64url_encode(identity1.ml_dsa_public()),
        ml_kem_pub: b64url_encode(identity1.ml_kem_public()),
        created_at_ms: 10,
        key_generation: 1,
    };
    {
        let mut store = Store::open(&store_path(dir.path())).unwrap();
        let current = store.get_current_device().unwrap().unwrap();
        store
            .rotate_identity_and_revoke(
                &new_row,
                &current.device_id,
                None,
                "old",
                "new",
                "fresh",
                "fresh",
                "fresh",
                1_000,
            )
            .unwrap();
    }
    fs::write(
        dir.path().join("identity.json.next"),
        encrypt_keystore(&identity1, pass).unwrap(),
    )
    .unwrap();
    let adopted = Daemon::open(dir.path(), pass).unwrap();
    assert_eq!(adopted.key_generation(), 1);
    assert_eq!(
        adopted.public_identity(),
        identity1.public_identity("Alice", vec![])
    );
    assert!(!dir.path().join("identity.json.next").exists());
    let adopted_file = fs::read_to_string(dir.path().join("identity.json")).unwrap();
    assert_eq!(
        decrypt_keystore(&adopted_file, pass)
            .unwrap()
            .public_identity("Alice", vec![]),
        identity1.public_identity("Alice", vec![])
    );
    assert_eq!(keystore_version(&adopted_file).unwrap(), 3);
    drop(adopted);

    // Stale .next with current matching row is discarded (crash before DB commit).
    let stale_dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::init_with_device_name(stale_dir.path(), "Alice", "Laptop", pass).unwrap();
    let current_identity = decrypt_keystore(
        &fs::read_to_string(stale_dir.path().join("identity.json")).unwrap(),
        pass,
    )
    .unwrap();
    let newer = current_identity.rotate().unwrap();
    drop(daemon);
    fs::write(
        stale_dir.path().join("identity.json.next"),
        encrypt_keystore(&newer, pass).unwrap(),
    )
    .unwrap();
    let stale_open = Daemon::open(stale_dir.path(), pass).unwrap();
    assert_eq!(stale_open.key_generation(), 0);
    assert_eq!(
        stale_open.public_identity(),
        current_identity.public_identity("Alice", vec![])
    );
    assert!(!stale_dir.path().join("identity.json.next").exists());
    drop(stale_open);

    // Current missing, .next mismatching row: fail closed and leave files untouched.
    let mismatch_dir = tempfile::tempdir().unwrap();
    let daemon =
        Daemon::init_with_device_name(mismatch_dir.path(), "Alice", "Laptop", pass).unwrap();
    let base_identity = decrypt_keystore(
        &fs::read_to_string(mismatch_dir.path().join("identity.json")).unwrap(),
        pass,
    )
    .unwrap();
    drop(daemon);
    let mismatched = base_identity.rotate().unwrap();
    fs::remove_file(mismatch_dir.path().join("identity.json")).unwrap();
    fs::write(
        mismatch_dir.path().join("identity.json.next"),
        encrypt_keystore(&mismatched, pass).unwrap(),
    )
    .unwrap();
    let next_before = fs::read_to_string(mismatch_dir.path().join("identity.json.next")).unwrap();
    assert!(matches!(
        Daemon::open(mismatch_dir.path(), pass),
        Err(DaemonError::IdentityMismatch) | Err(DaemonError::Crypto(_))
    ));
    assert_eq!(
        fs::read_to_string(mismatch_dir.path().join("identity.json.next")).unwrap(),
        next_before
    );
    assert!(!mismatch_dir.path().join("identity.json").exists());
}

#[test]
fn init_and_open_handle_orphans_empty_stores_user_rows_and_missing_keystore() {
    let pass = PASS;
    // Orphan .next with no store row is removed by open and returns NotInitialized; init then succeeds.
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("identity.json.next"), b"orphan").unwrap();
    assert!(matches!(
        Daemon::open(dir.path(), pass),
        Err(DaemonError::NotInitialized(_))
    ));
    assert!(!dir.path().join("identity.json.next").exists());
    let daemon = Daemon::init_with_device_name(dir.path(), "Alice", "Laptop", pass).unwrap();
    assert_eq!(daemon.key_generation(), 0);
    drop(daemon);

    // init refuses when the store identity row exists even if the keystore is missing.
    let row_dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::init_with_device_name(row_dir.path(), "Alice", "Laptop", pass).unwrap();
    let original_identity_file = fs::read_to_string(row_dir.path().join("identity.json")).unwrap();
    drop(daemon);
    fs::remove_file(row_dir.path().join("identity.json")).unwrap();
    assert!(matches!(
        Daemon::init_with_device_name(row_dir.path(), "Replacement", "Other", pass),
        Err(DaemonError::AlreadyInitialized(_))
    ));
    assert!(!row_dir.path().join("identity.json").exists());
    assert!(!row_dir.path().join("identity.json.next").exists());
    let store = Store::open(&store_path(row_dir.path())).unwrap();
    assert_eq!(store.get_identity().unwrap().unwrap().display_name, "Alice");
    drop(store);
    assert!(Daemon::open(row_dir.path(), pass).is_err());
    let _ = original_identity_file;

    // Identity-less store with user rows: open fails closed and leaves orphan .next/state.
    let unsafe_dir = tempfile::tempdir().unwrap();
    fs::write(unsafe_dir.path().join("identity.json.next"), b"orphan").unwrap();
    {
        let mut store = Store::open(&store_path(unsafe_dir.path())).unwrap();
        store.append_audit("prg_x", "evt", r#"{"a":1}"#, 1).unwrap();
    }
    assert!(Daemon::open(unsafe_dir.path(), pass).is_err());
    assert!(unsafe_dir.path().join("identity.json.next").exists());
    assert!(matches!(
        Daemon::init_with_device_name(unsafe_dir.path(), "Alice", "Laptop", pass),
        Err(DaemonError::AlreadyInitialized(_))
    ));
    let store = Store::open(&store_path(unsafe_dir.path())).unwrap();
    assert_eq!(store.list_audit().unwrap().len(), 1);
}

#[test]
fn init_cleans_orphan_next_and_rotation_tx_failure_removes_own_next() {
    let orphan_dir = tempfile::tempdir().unwrap();
    fs::write(orphan_dir.path().join("identity.json.next"), b"orphan").unwrap();
    let initialized =
        Daemon::init_with_device_name(orphan_dir.path(), "Alice", "Laptop", PASS).unwrap();
    assert_eq!(initialized.key_generation(), 0);
    assert!(!orphan_dir.path().join("identity.json.next").exists());
    drop(initialized);

    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::init_with_device_name(dir.path(), "Alice", "Laptop", PASS).unwrap();
    let keystore_before = fs::read(dir.path().join("identity.json")).unwrap();
    let original = daemon.public_identity();
    // Tamper the persisted store identity row from a second connection so the
    // rotation transaction fails after .next was written.
    {
        let mut store = Store::open(&store_path(dir.path())).unwrap();
        let mut row = store.get_identity().unwrap().unwrap();
        row.agent_id = "prg_tampered".to_string();
        store.set_identity(&row).unwrap();
    }
    let result = daemon.rotate_identity(PASS, 1_000);
    assert!(matches!(result, Err(DaemonError::Store(_))));
    assert!(!dir.path().join("identity.json.next").exists());
    assert_eq!(
        fs::read(dir.path().join("identity.json")).unwrap(),
        keystore_before
    );
    assert_eq!(
        decrypt_keystore(&String::from_utf8(keystore_before).unwrap(), PASS)
            .unwrap()
            .public_identity("Alice", vec![]),
        original
    );
}

#[test]
fn daemon_error_variants_are_available() {
    // Compile-time guard that the new error variants are available and Debug-safe.
    let errors = [
        DaemonError::IdentityBusy,
        DaemonError::DeviceEnrollmentUnavailable,
        DaemonError::DeviceEnrollmentExpired,
        DaemonError::DeviceEnrollmentRejected("x".to_string()),
        DaemonError::DeviceNotFound("id".to_string()),
        DaemonError::DeviceNotRevocable("id".to_string()),
    ];
    for error in errors {
        assert!(!format!("{error:?}").is_empty());
    }
}
