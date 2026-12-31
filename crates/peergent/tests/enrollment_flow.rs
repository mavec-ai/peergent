//! Authenticated device enrollment end-to-end tests.

use std::time::Duration;

use peergent::{
    Daemon, DaemonError, DeviceEnrollPrompt, DeviceEnrollmentOutcome, DeviceJoinHost,
    DeviceJoinOptions, DeviceJoinOutcome, DeviceJoinPrompt,
};
use peergent_crypto::{DEVICE_ENROLL_SCHEME_PREFIX, keystore_version};
use peergent_store::DeviceStatus;

const PASS: &str = "existing-daemon-passphrase";
const NEW_PASS: &str = "new-device-local-passphrase";

fn join_options(
    data_dir: &std::path::Path,
    name: &str,
    expected_agent_id: &str,
) -> DeviceJoinOptions {
    DeviceJoinOptions {
        data_dir: data_dir.to_path_buf(),
        passphrase: NEW_PASS.to_string(),
        device_name: name.to_string(),
        device_id: None,
        listen_addr: "127.0.0.1:0".to_string(),
        advertise: None,
        ttl_ms: 600_000,
        now_ms: peergent::util::now_ms(),
        expected_agent_id: expected_agent_id.to_string(),
    }
}

struct HappyEnrollment {
    join: DeviceJoinOutcome,
    enroll: DeviceEnrollmentOutcome,
    join_prompt: DeviceJoinPrompt,
    enroll_prompt: DeviceEnrollPrompt,
}

async fn enroll_happy(options: DeviceJoinOptions, existing: &Daemon) -> HappyEnrollment {
    let host = DeviceJoinHost::start(options).await.unwrap();
    let code = format!("{DEVICE_ENROLL_SCHEME_PREFIX}{}", host.enrollment_code());
    let mut join_prompt = None;
    let mut enroll_prompt = None;
    let (join_result, enroll_result) = tokio::join!(
        host.wait_for_existing_device(|prompt| {
            join_prompt = Some(prompt.clone());
            true
        }),
        existing.enroll_device(&code, |prompt| {
            enroll_prompt = Some(prompt.clone());
            true
        })
    );
    HappyEnrollment {
        join: join_result.unwrap(),
        enroll: enroll_result.unwrap(),
        join_prompt: join_prompt.unwrap(),
        enroll_prompt: enroll_prompt.unwrap(),
    }
}

fn role_details(daemon: &Daemon, role: &str) -> Vec<serde_json::Value> {
    daemon
        .audit_events()
        .unwrap()
        .into_iter()
        .filter(|entry| entry.event == "device_enrolled")
        .map(|entry| serde_json::from_str::<serde_json::Value>(&entry.detail_json).unwrap())
        .filter(|detail| detail["role"] == role)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gen0_enrollment_provisions_same_identity_and_device_records() {
    let existing_dir = tempfile::tempdir().unwrap();
    let new_dir = tempfile::tempdir().unwrap();
    let existing =
        Daemon::init_with_device_name(existing_dir.path(), "Alice", "Existing Laptop", PASS)
            .unwrap();
    let existing_pub = existing.public_identity();
    let existing_device = existing.current_device().unwrap();
    let options = join_options(new_dir.path(), "New Laptop", existing.agent_id());
    let result = enroll_happy(options, &existing).await;

    assert_eq!(result.join.agent_id, existing.agent_id());
    assert_eq!(result.join.display_name, "Alice");
    assert_eq!(result.join.key_generation, 0);
    assert_eq!(result.join.device_name, "New Laptop");
    assert_eq!(result.join.device_id.len(), 32);
    assert_eq!(result.join.parent_device_id, existing_device.device_id);
    assert_eq!(result.join.parent_device_name, "Existing Laptop");
    assert_eq!(result.join.pq_key_origin, "fresh");
    assert_eq!(result.join.root_pq_origin, "fresh");
    assert_eq!(result.enroll.agent_id, existing.agent_id());
    assert_eq!(result.enroll.key_generation, 0);
    assert_eq!(result.enroll.new_device_id, result.join.device_id);
    assert_eq!(result.enroll.new_device_name, "New Laptop");
    assert_eq!(result.enroll.pq_key_origin, "fresh");
    assert_eq!(result.enroll.root_pq_origin, "fresh");
    assert_eq!(result.join.sas, result.enroll.sas);

    // New-device prompts show the existing identity and device.
    assert_eq!(result.join_prompt.sas, result.join.sas);
    assert_eq!(result.join_prompt.agent_id, existing.agent_id());
    assert_eq!(result.join_prompt.display_name, "Alice");
    assert_eq!(result.join_prompt.key_generation, 0);
    assert_eq!(
        result.join_prompt.ml_dsa_fingerprint,
        peergent_crypto::ml_dsa_fingerprint(&existing_pub.ml_dsa_pub)
    );
    assert_eq!(
        result.join_prompt.existing_device_id,
        existing_device.device_id
    );
    assert_eq!(result.join_prompt.existing_device_name, "Existing Laptop");
    // Existing-device prompt shows the new device from the code.
    assert_eq!(result.enroll_prompt.sas, result.enroll.sas);
    assert_eq!(result.enroll_prompt.agent_id, existing.agent_id());
    assert_eq!(result.enroll_prompt.key_generation, 0);
    assert_eq!(
        result.enroll_prompt.ml_dsa_fingerprint,
        peergent_crypto::ml_dsa_fingerprint(&existing_pub.ml_dsa_pub)
    );
    assert_eq!(result.enroll_prompt.new_device_id, result.join.device_id);
    assert_eq!(result.enroll_prompt.new_device_name, "New Laptop");

    // New device data dir: same identity, fresh current device, parent record, empty history.
    let new_daemon = Daemon::open(new_dir.path(), NEW_PASS).unwrap();
    assert_eq!(new_daemon.agent_id(), existing.agent_id());
    assert_eq!(new_daemon.display_name(), "Alice");
    assert_eq!(new_daemon.public_identity(), existing_pub);
    assert_eq!(new_daemon.key_generation(), 0);
    assert_eq!(new_daemon.keystore_version(), 3);
    assert_eq!(new_daemon.pq_key_origin(), "fresh");
    assert_eq!(new_daemon.root_pq_origin(), "fresh");
    assert!(
        keystore_version(&std::fs::read_to_string(new_dir.path().join("identity.json")).unwrap())
            .unwrap()
            == 3
    );
    assert!(new_daemon.list_peers().unwrap().is_empty());
    let new_devices = new_daemon.list_devices().unwrap();
    assert_eq!(new_devices.len(), 2);
    let new_current = new_daemon.current_device().unwrap();
    assert_eq!(new_current.device_id, result.join.device_id);
    assert_eq!(new_current.display_name, "New Laptop");
    assert!(new_current.is_current);
    assert_eq!(new_current.status, DeviceStatus::Active);
    let parent = new_devices
        .iter()
        .find(|d| d.device_id == existing_device.device_id)
        .unwrap();
    assert_eq!(parent.display_name, "Existing Laptop");
    assert!(!parent.is_current);
    assert_eq!(parent.status, DeviceStatus::Active);
    assert_eq!(new_daemon.active_device_count().unwrap(), 2);
    let invitee_audit = role_details(&new_daemon, "invitee");
    assert_eq!(invitee_audit.len(), 1);
    assert_eq!(invitee_audit[0]["device_id"], result.join.device_id);
    assert_eq!(invitee_audit[0]["display_name"], "New Laptop");
    assert_eq!(
        invitee_audit[0]["parent_device_id"],
        existing_device.device_id
    );
    assert_eq!(invitee_audit[0]["agent_id"], existing.agent_id());
    assert_eq!(invitee_audit[0]["key_generation"], 0);
    assert_eq!(invitee_audit[0]["pq_key_origin"], "fresh");
    assert_eq!(invitee_audit[0]["root_pq_origin"], "fresh");

    // Existing device keeps its current record and adds the new active device.
    let existing_devices = existing.list_devices().unwrap();
    assert_eq!(existing_devices.len(), 2);
    let recorded = existing
        .list_devices()
        .unwrap()
        .into_iter()
        .find(|d| d.device_id == result.join.device_id)
        .unwrap();
    assert_eq!(recorded.display_name, "New Laptop");
    assert!(!recorded.is_current);
    assert_eq!(recorded.status, DeviceStatus::Active);
    assert_eq!(existing.current_device().unwrap(), existing_device);
    assert_eq!(existing.active_device_count().unwrap(), 2);
    let host_audit = role_details(&existing, "host");
    assert_eq!(host_audit.len(), 1);
    assert_eq!(host_audit[0]["device_id"], result.join.device_id);
    assert_eq!(host_audit[0]["display_name"], "New Laptop");
    assert_eq!(host_audit[0]["agent_id"], existing.agent_id());
    assert_eq!(host_audit[0]["key_generation"], 0);
    assert_eq!(host_audit[0]["pq_key_origin"], "fresh");
    assert_eq!(host_audit[0]["root_pq_origin"], "fresh");
    assert_eq!(existing.public_identity(), existing_pub);

    // Revoking the newly enrolled device from the existing device rotates the shared identity.
    drop(new_daemon);
    drop(existing);
    let existing = Daemon::open(existing_dir.path(), PASS).unwrap();
    let (rotated, outcome) = existing
        .revoke_device(PASS, &result.join.device_id, peergent::util::now_ms())
        .unwrap();
    assert_eq!(
        outcome.target_device_id.as_deref(),
        Some(result.join.device_id.as_str())
    );
    assert_eq!(outcome.revoked_devices.len(), 1);
    assert_eq!(outcome.revoked_devices[0].device_id, result.join.device_id);
    let revoked = rotated
        .list_devices()
        .unwrap()
        .into_iter()
        .find(|d| d.device_id == result.join.device_id)
        .unwrap();
    assert_eq!(revoked.status, DeviceStatus::Revoked);
    assert_eq!(rotated.active_device_count().unwrap(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotated_gen2_identity_enrollment_preserves_certificates_and_origins() {
    let existing_dir = tempfile::tempdir().unwrap();
    let new_dir = tempfile::tempdir().unwrap();
    let daemon =
        Daemon::init_with_device_name(existing_dir.path(), "Alice", "Existing", PASS).unwrap();
    let (daemon, _) = daemon.rotate_identity(PASS, 1_000).unwrap();
    let (existing, outcome) = daemon.rotate_identity(PASS, 2_000).unwrap();
    assert_eq!(outcome.new_generation, 2);
    let existing_pub = existing.public_identity();
    assert_eq!(existing_pub.key_generation, 2);
    assert!(existing_pub.previous_cert.is_some());
    let result = enroll_happy(
        join_options(new_dir.path(), "Linked Device", existing.agent_id()),
        &existing,
    )
    .await;
    assert_eq!(result.join.key_generation, 2);
    assert_eq!(result.enroll.key_generation, 2);
    assert_eq!(result.join_prompt.key_generation, 2);
    assert_eq!(result.enroll_prompt.key_generation, 2);

    let new_daemon = Daemon::open(new_dir.path(), NEW_PASS).unwrap();
    assert_eq!(new_daemon.key_generation(), 2);
    assert_eq!(new_daemon.public_identity(), existing_pub);
    assert_eq!(
        new_daemon.public_identity().root_public_keys().unwrap(),
        existing_pub.root_public_keys().unwrap()
    );
    assert_eq!(
        new_daemon.public_identity().previous_cert,
        existing_pub.previous_cert
    );
    let invitee_audit = role_details(&new_daemon, "invitee");
    assert_eq!(invitee_audit[0]["key_generation"], 2);
    assert_eq!(invitee_audit[0]["pq_key_origin"], "fresh");
    assert_eq!(invitee_audit[0]["root_pq_origin"], "fresh");

    // Enrolling/restoring the rotated identity can be backed up and restored again.
    let backup = new_daemon
        .create_backup_with_passphrase("enrollment-backup-pass", 3_000)
        .unwrap();
    let restore_dir = tempfile::tempdir().unwrap();
    let restored = Daemon::restore_from_backup(
        restore_dir.path(),
        "restored-local-pass",
        &backup,
        "enrollment-backup-pass",
        "Restored From Enrolled",
        peergent::DaemonOptions::default(),
    )
    .unwrap();
    assert_eq!(restored.public_identity(), existing_pub);
    assert_eq!(restored.key_generation(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sas_rejections_persist_nothing_on_either_side() {
    // Host (new device) rejects the existing device at its SAS prompt.
    let existing_dir = tempfile::tempdir().unwrap();
    let new_dir = tempfile::tempdir().unwrap();
    let existing =
        Daemon::init_with_device_name(existing_dir.path(), "Alice", "Existing", PASS).unwrap();
    let host = DeviceJoinHost::start(join_options(
        new_dir.path(),
        "New Laptop",
        existing.agent_id(),
    ))
    .await
    .unwrap();
    let code = format!("{}{}", DEVICE_ENROLL_SCHEME_PREFIX, host.enrollment_code());
    let mut join_prompt_seen = false;
    let (host_result, existing_result) = tokio::join!(
        host.wait_for_existing_device(|_| {
            join_prompt_seen = true;
            false
        }),
        existing.enroll_device(&code, |_| true)
    );
    assert!(join_prompt_seen);
    assert!(matches!(host_result, Err(DaemonError::SasRejected)));
    assert!(existing_result.is_err());
    assert!(!new_dir.path().join("identity.json").exists());
    assert!(!new_dir.path().join("identity.json.next").exists());
    assert_eq!(existing.list_devices().unwrap().len(), 1);
    assert!(role_details(&existing, "host").is_empty());
    drop(existing);

    // Existing device rejects the new device at its SAS prompt.
    let existing_dir = tempfile::tempdir().unwrap();
    let new_dir = tempfile::tempdir().unwrap();
    let existing =
        Daemon::init_with_device_name(existing_dir.path(), "Alice", "Existing", PASS).unwrap();
    let host = DeviceJoinHost::start(join_options(
        new_dir.path(),
        "New Laptop",
        existing.agent_id(),
    ))
    .await
    .unwrap();
    let code = format!("{}{}", DEVICE_ENROLL_SCHEME_PREFIX, host.enrollment_code());
    let (host_result, existing_result) = tokio::join!(
        host.wait_for_existing_device(|_| true),
        existing.enroll_device(&code, |_| false)
    );
    assert!(matches!(existing_result, Err(DaemonError::SasRejected)));
    assert!(host_result.is_err());
    assert!(!new_dir.path().join("identity.json").exists());
    assert!(!new_dir.path().join("identity.json.next").exists());
    assert_eq!(existing.list_devices().unwrap().len(), 1);
    assert!(role_details(&existing, "host").is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enrollment_start_rejects_initialized_targets_and_invalid_inputs() {
    let existing_dir = tempfile::tempdir().unwrap();
    let existing =
        Daemon::init_with_device_name(existing_dir.path(), "Alice", "Existing", PASS).unwrap();
    let target_dir = tempfile::tempdir().unwrap();
    let target =
        Daemon::init_with_device_name(target_dir.path(), "Target", "Target Device", PASS).unwrap();
    let target_pub = target.public_identity();
    drop(target);
    assert!(matches!(
        DeviceJoinHost::start(join_options(
            target_dir.path(),
            "New Laptop",
            existing.agent_id()
        ))
        .await,
        Err(DaemonError::AlreadyInitialized(_))
    ));
    let reopened = Daemon::open(target_dir.path(), PASS).unwrap();
    assert_eq!(reopened.public_identity(), target_pub);
    drop(reopened);

    // Invalid device names and ids fail before creating target state.
    let invalid_dir = tempfile::tempdir().unwrap();
    for bad in ["", "   ", "line\nbreak", &"x".repeat(65)] {
        assert!(matches!(
            DeviceJoinHost::start(join_options(invalid_dir.path(), bad, existing.agent_id())).await,
            Err(DaemonError::InvalidRequest(_))
        ));
    }
    let mut bad_id = join_options(invalid_dir.path(), "Laptop", existing.agent_id());
    bad_id.device_id = Some("NOT-HEX".to_string());
    assert!(matches!(
        DeviceJoinHost::start(bad_id).await,
        Err(DaemonError::InvalidRequest(_))
    ));
    assert!(!invalid_dir.path().join("identity.json").exists());

    // Self device id in the code is rejected by the existing device before dialing.
    let self_dir = tempfile::tempdir().unwrap();
    let mut options = join_options(self_dir.path(), "New Laptop", existing.agent_id());
    options.device_id = Some(existing.current_device().unwrap().device_id);
    let host = DeviceJoinHost::start(options).await.unwrap();
    let code = format!("{}{}", DEVICE_ENROLL_SCHEME_PREFIX, host.enrollment_code());
    let result = existing.enroll_device(&code, |_| true).await;
    assert!(matches!(result, Err(DaemonError::InvalidRequest(_))));
    assert_eq!(existing.list_devices().unwrap().len(), 1);
    drop(host);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_enrollment_code_is_rejected_before_dial_and_host_expires() {
    let existing_dir = tempfile::tempdir().unwrap();
    let new_dir = tempfile::tempdir().unwrap();
    let existing =
        Daemon::init_with_device_name(existing_dir.path(), "Alice", "Existing", PASS).unwrap();
    let mut options = join_options(new_dir.path(), "New Laptop", existing.agent_id());
    options.ttl_ms = 80;
    options.now_ms = peergent::util::now_ms();
    let host = DeviceJoinHost::start(options).await.unwrap();
    let code = format!("{}{}", DEVICE_ENROLL_SCHEME_PREFIX, host.enrollment_code());
    tokio::time::sleep(Duration::from_millis(150)).await;
    let existing_result = existing
        .enroll_device(&code, |_| panic!("SAS must not run"))
        .await;
    assert!(matches!(
        existing_result,
        Err(DaemonError::DeviceEnrollmentExpired)
    ));
    let host_result = host
        .wait_for_existing_device(|_| panic!("SAS must not run"))
        .await;
    assert!(matches!(
        host_result,
        Err(DaemonError::DeviceEnrollmentExpired)
    ));
    assert!(!new_dir.path().join("identity.json").exists());
    assert_eq!(existing.list_devices().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_v1_origin_identity_enrollment_preserves_provenance() {
    use peergent_crypto::{Identity, b64url_encode, encrypt_keystore};
    use peergent_store::{Store, StoredIdentity};

    let existing_dir = tempfile::tempdir().unwrap();
    let new_dir = tempfile::tempdir().unwrap();
    let legacy = Identity::from_legacy_secret_bytes(&[0x31; 32], &[0x32; 32]).unwrap();
    let mut store = Store::open(&existing_dir.path().join("peergent.sqlite")).unwrap();
    store
        .set_identity(&StoredIdentity {
            agent_id: legacy.agent_id().to_string(),
            display_name: "Legacy Alice".to_string(),
            ed25519_pub: b64url_encode(legacy.ed25519_public()),
            x25519_pub: b64url_encode(legacy.x25519_public()),
            ml_dsa_pub: b64url_encode(legacy.ml_dsa_public()),
            ml_kem_pub: b64url_encode(legacy.ml_kem_public()),
            created_at_ms: 10,
            key_generation: 0,
        })
        .unwrap();
    drop(store);
    std::fs::write(
        existing_dir.path().join("identity.json"),
        encrypt_keystore(&legacy, PASS).unwrap(),
    )
    .unwrap();

    let existing = Daemon::open(existing_dir.path(), PASS).unwrap();
    assert_eq!(existing.keystore_version(), 3);
    assert_eq!(existing.pq_key_origin(), "legacy_v1_derived");
    assert_eq!(existing.root_pq_origin(), "legacy_v1_derived");
    let existing_pub = existing.public_identity();

    let result = enroll_happy(
        join_options(new_dir.path(), "New Laptop", existing.agent_id()),
        &existing,
    )
    .await;
    assert_eq!(result.join.pq_key_origin, "legacy_v1_derived");
    assert_eq!(result.join.root_pq_origin, "legacy_v1_derived");
    assert_eq!(result.enroll.pq_key_origin, "legacy_v1_derived");
    assert_eq!(result.enroll.root_pq_origin, "legacy_v1_derived");

    let new_daemon = Daemon::open(new_dir.path(), NEW_PASS).unwrap();
    assert_eq!(new_daemon.keystore_version(), 3);
    assert_eq!(new_daemon.pq_key_origin(), "legacy_v1_derived");
    assert_eq!(new_daemon.root_pq_origin(), "legacy_v1_derived");
    assert_eq!(new_daemon.public_identity(), existing_pub);
    let invitee_audit = role_details(&new_daemon, "invitee");
    assert_eq!(invitee_audit[0]["pq_key_origin"], "legacy_v1_derived");
    assert_eq!(invitee_audit[0]["root_pq_origin"], "legacy_v1_derived");
    let host_audit = role_details(&existing, "host");
    assert_eq!(host_audit[0]["pq_key_origin"], "legacy_v1_derived");
    assert_eq!(host_audit[0]["root_pq_origin"], "legacy_v1_derived");
}
