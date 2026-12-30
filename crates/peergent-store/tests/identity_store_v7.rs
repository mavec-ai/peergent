//! Schema v7 identity generations, root pins, devices, and atomic lifecycle transactions.

use peergent_core::{EndpointDescriptor, Relationship, RelationshipState, TrustPreset};
use peergent_store::{
    DeviceStatus, Store, StoreError, StoredDevice, StoredIdentity, StoredRelationship,
};
use rusqlite::Connection;

fn identity(agent: &str, generation: u32) -> StoredIdentity {
    StoredIdentity {
        agent_id: agent.to_string(),
        display_name: "Alice".to_string(),
        ed25519_pub: "ed-current".to_string(),
        x25519_pub: "x-current".to_string(),
        ml_dsa_pub: "dsa-current".to_string(),
        ml_kem_pub: "kem-current".to_string(),
        created_at_ms: 10,
        key_generation: generation,
    }
}

fn relationship(
    id: &str,
    peer: &str,
    peer_generation: u32,
    pins: (&str, &str, &str, &str),
    roots: (&str, &str, &str),
) -> StoredRelationship {
    StoredRelationship {
        relationship: Relationship::new(id, peer, "Peer", TrustPreset::Collaborator, 100),
        peer_ed25519_pub: pins.0.to_string(),
        peer_x25519_pub: pins.1.to_string(),
        peer_ml_dsa_pub: pins.2.to_string(),
        peer_ml_kem_pub: pins.3.to_string(),
        peer_endpoints: vec![EndpointDescriptor::tcp("127.0.0.1:7000")],
        peer_key_generation: peer_generation,
        peer_root_ed25519_pub: roots.0.to_string(),
        peer_root_x25519_pub: roots.1.to_string(),
        peer_root_ml_dsa_pub: roots.2.to_string(),
    }
}

fn device(id: &str, name: &str, current: bool) -> StoredDevice {
    StoredDevice {
        device_id: id.to_string(),
        display_name: name.to_string(),
        status: DeviceStatus::Active,
        is_current: current,
        enrolled_at_ms: 100,
        revoked_at_ms: None,
    }
}

fn valid_device_id(ch: char) -> String {
    std::iter::repeat_n(ch, 32).collect()
}

fn active_relationship(id: &str, peer: &str) -> StoredRelationship {
    let mut stored = relationship(id, peer, 0, ("ed", "x", "dsa", "kem"), ("ed", "x", "dsa"));
    stored
        .relationship
        .transition(RelationshipState::Accepted, 100)
        .unwrap();
    stored
        .relationship
        .transition(RelationshipState::Connecting, 100)
        .unwrap();
    stored
        .relationship
        .transition(RelationshipState::Active, 100)
        .unwrap();
    stored
}

#[test]
fn fresh_schema_is_v7_with_generation_root_and_device_structures() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fresh.sqlite");
    {
        let mut store = Store::open(&path).unwrap();
        let id = identity("prg_alice", 0);
        store.set_identity(&id).unwrap();
        assert_eq!(store.get_identity().unwrap().unwrap(), id);
        let rel = relationship(
            "rel-1",
            "prg_bob",
            2,
            ("ed", "x", "dsa", "kem"),
            ("red", "rx", "rdsa"),
        );
        store.upsert_relationship(&rel).unwrap();
        assert_eq!(store.get_relationship("rel-1").unwrap().unwrap(), rel);
    }
    let conn = Connection::open(&path).unwrap();
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, 11);
    let identity_cols: Vec<String> = conn
        .prepare("SELECT name FROM pragma_table_info('identity')")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert!(identity_cols.contains(&"key_generation".to_string()));
    let rel_cols: Vec<String> = conn
        .prepare("SELECT name FROM pragma_table_info('relationships')")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    for col in [
        "peer_key_generation",
        "peer_root_ed25519_pub",
        "peer_root_x25519_pub",
        "peer_root_ml_dsa_pub",
    ] {
        assert!(rel_cols.contains(&col.to_string()), "missing {col}");
    }
    let device_cols: Vec<String> = conn
        .prepare("SELECT name FROM pragma_table_info('devices')")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    for col in [
        "device_id",
        "display_name",
        "status",
        "is_current",
        "enrolled_at_ms",
        "revoked_at_ms",
    ] {
        assert!(device_cols.contains(&col.to_string()), "missing {col}");
    }
}

#[test]
fn v6_database_migrates_to_v7_with_root_pin_backfill_and_no_devices() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v6.sqlite");
    {
        let mut store = Store::open(&path).unwrap();
        store.set_identity(&identity("prg_alice", 0)).unwrap();
        let full = relationship(
            "rel-full",
            "prg_full",
            0,
            ("ed-full", "x-full", "dsa-full", "kem-full"),
            ("", "", ""),
        );
        let legacy = relationship(
            "rel-legacy",
            "prg_legacy",
            0,
            ("ed-l", "x-l", "", ""),
            ("", "", ""),
        );
        let partial = relationship(
            "rel-partial",
            "prg_partial",
            0,
            ("ed-p", "x-p", "dsa-p", ""),
            ("", "", ""),
        );
        store.upsert_relationship(&full).unwrap();
        store.upsert_relationship(&legacy).unwrap();
        store.upsert_relationship(&partial).unwrap();
    }
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "DROP INDEX idx_devices_one_current;
             DROP INDEX idx_devices_status;
             DROP TABLE devices;
             ALTER TABLE identity DROP COLUMN key_generation;
             ALTER TABLE relationships DROP COLUMN peer_key_generation;
             ALTER TABLE relationships DROP COLUMN peer_root_ed25519_pub;
             ALTER TABLE relationships DROP COLUMN peer_root_x25519_pub;
             ALTER TABLE relationships DROP COLUMN peer_root_ml_dsa_pub;
             DROP TABLE ongoing_jobs;
             DROP TABLE rule_proposals;
             DROP TABLE user_messages;
             DROP INDEX idx_approvals_pending_draft;
             ALTER TABLE approvals DROP COLUMN draft_hash;
             DROP TABLE submission_attempts;
             DROP TABLE idempotency_keys;
             DROP TABLE policy_meta;
             DROP TABLE connector_action_uses;
         DROP TABLE connector_action_grants;
         DROP TABLE quick_reply_uses;
             DROP TABLE quick_reply_attempts;
             DROP TABLE approval_quick_reply_provenance;
             DROP TABLE inbound_message_flags;
             DROP TABLE relationship_flag_latches;
             DROP TABLE quick_reply_templates;
             PRAGMA user_version = 6;",
        )
        .unwrap();
    }
    {
        let store = Store::open(&path).unwrap();
        let row = store.get_identity().unwrap().unwrap();
        assert_eq!(row.key_generation, 0);
        let full = store.get_relationship("rel-full").unwrap().unwrap();
        assert_eq!(full.peer_key_generation, 0);
        assert_eq!(full.peer_root_ed25519_pub, "ed-full");
        assert_eq!(full.peer_root_x25519_pub, "x-full");
        assert_eq!(full.peer_root_ml_dsa_pub, "dsa-full");

        let legacy = store.get_relationship("rel-legacy").unwrap().unwrap();
        assert!(legacy.peer_root_ed25519_pub.is_empty());
        assert!(legacy.peer_root_x25519_pub.is_empty());
        assert!(legacy.peer_root_ml_dsa_pub.is_empty());

        let partial = store.get_relationship("rel-partial").unwrap().unwrap();
        assert!(partial.peer_root_ed25519_pub.is_empty());
        assert!(partial.peer_root_x25519_pub.is_empty());
        assert!(partial.peer_root_ml_dsa_pub.is_empty());

        assert!(store.list_devices().unwrap().is_empty());
    }
    let conn = Connection::open(&path).unwrap();
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, 11);
}

#[test]
fn device_crud_current_device_validation_and_unique_current() {
    let mut store = Store::open_in_memory().unwrap();
    assert!(store.list_devices().unwrap().is_empty());
    assert_eq!(store.active_device_count().unwrap(), 0);

    let first = store.ensure_current_device(500).unwrap();
    assert_eq!(first.display_name, "Primary device");
    assert_eq!(first.device_id.len(), 32);
    assert!(first.is_current);
    assert_eq!(first.status, DeviceStatus::Active);
    assert_eq!(first.enrolled_at_ms, 500);
    assert_eq!(store.ensure_current_device(900).unwrap(), first);
    assert_eq!(store.get_current_device().unwrap().unwrap(), first);
    assert_eq!(store.active_device_count().unwrap(), 1);

    // Second current is rejected by the partial unique index.
    let mut second_current = device(&valid_device_id('a'), "Other", true);
    second_current.enrolled_at_ms = 600;
    assert!(store.insert_device(&second_current).is_err());
    assert_eq!(store.list_devices().unwrap().len(), 1);

    // Non-current active device inserts; validation rejects bad id/name/status combos.
    let second = device(&valid_device_id('b'), "Laptop", false);
    store.insert_device(&second).unwrap();
    assert_eq!(store.list_devices().unwrap().len(), 2);
    assert_eq!(store.active_device_count().unwrap(), 2);
    assert_eq!(
        store.get_device(&second.device_id).unwrap().unwrap(),
        second
    );

    let mut bad = device("short", "Bad", false);
    assert!(store.insert_device(&bad).is_err());
    bad.device_id = valid_device_id('c');
    bad.display_name = "bad\nname".to_string();
    assert!(store.insert_device(&bad).is_err());
    bad.display_name = "   ".to_string();
    assert!(store.insert_device(&bad).is_err());
    bad.display_name = "x".repeat(65);
    assert!(store.insert_device(&bad).is_err());
    bad.display_name = "ok".to_string();
    bad.status = DeviceStatus::Revoked;
    bad.revoked_at_ms = None;
    assert!(store.insert_device(&bad).is_err());
    bad.revoked_at_ms = Some(10);
    store.insert_device(&bad).unwrap();
    assert_eq!(store.active_device_count().unwrap(), 2);

    // Device rows without a current device are corrupt for ensure_current_device.
    let mut other = Store::open_in_memory().unwrap();
    other
        .insert_device(&device(&valid_device_id('d'), "Orphan", false))
        .unwrap();
    assert!(matches!(
        other.ensure_current_device(10),
        Err(StoreError::Corrupt(_))
    ));
    assert!(other.get_current_device().unwrap().is_none());
}

#[test]
fn initialize_identity_with_devices_is_atomic_and_audited() {
    let mut store = Store::open_in_memory().unwrap();
    assert!(!store.has_any_state().unwrap());
    let identity = identity("prg_alice", 0);
    let current = device(&valid_device_id('a'), "Laptop", true);
    let parent = device(&valid_device_id('b'), "Old Desktop", false);
    let detail =
        serde_json::json!({"agent_id": "prg_alice", "device_id": current.device_id}).to_string();

    // Invalid current/parent flags fail without leaving rows.
    let mut bad_current = current.clone();
    bad_current.is_current = false;
    assert!(
        store
            .initialize_identity_with_devices(
                &identity,
                &bad_current,
                None,
                "prg_alice",
                "identity_created",
                &detail,
                100
            )
            .is_err()
    );
    assert!(!store.has_any_state().unwrap());

    let mut bad_parent = parent.clone();
    bad_parent.is_current = true;
    assert!(
        store
            .initialize_identity_with_devices(
                &identity,
                &current,
                Some(&bad_parent),
                "prg_alice",
                "identity_created",
                &detail,
                100
            )
            .is_err()
    );
    assert!(!store.has_any_state().unwrap());

    // Invalid audit JSON rolls the transaction back.
    assert!(
        store
            .initialize_identity_with_devices(
                &identity,
                &current,
                Some(&parent),
                "prg_alice",
                "device_enrolled",
                "not json",
                100
            )
            .is_err()
    );
    assert!(!store.has_any_state().unwrap());

    store
        .initialize_identity_with_devices(
            &identity,
            &current,
            Some(&parent),
            "prg_alice",
            "device_enrolled",
            &detail,
            100,
        )
        .unwrap();
    assert!(store.has_any_state().unwrap());
    assert_eq!(store.get_identity().unwrap().unwrap(), identity);
    assert_eq!(store.get_current_device().unwrap().unwrap(), current);
    let devices = store.list_devices().unwrap();
    assert_eq!(devices.len(), 2);
    assert!(devices.contains(&parent));
    let audit = store.list_audit().unwrap();
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].event, "device_enrolled");
    assert_eq!(audit[0].actor, "prg_alice");
    assert_eq!(audit[0].detail_json, detail);
    assert_eq!(store.verify_audit_chain().unwrap(), 1);

    // Duplicate initialization fails without altering existing state.
    assert!(matches!(
        store.initialize_identity_with_devices(
            &identity,
            &current,
            None,
            "prg_alice",
            "identity_created",
            &detail,
            200
        ),
        Err(StoreError::AlreadyInitialized(_))
    ));
    assert_eq!(store.list_audit().unwrap().len(), 1);
    assert_eq!(store.list_devices().unwrap().len(), 2);
}

#[test]
fn record_enrolled_device_is_transactional_and_audited() {
    let mut store = Store::open_in_memory().unwrap();
    let current = device(&valid_device_id('a'), "Current", true);
    store
        .initialize_identity_with_devices(
            &identity("prg_alice", 0),
            &current,
            None,
            "prg_alice",
            "identity_created",
            r#"{"agent_id":"prg_alice"}"#,
            100,
        )
        .unwrap();

    let new_device = device(&valid_device_id('b'), "New Laptop", false);
    let detail = serde_json::json!({"role": "host", "device_id": new_device.device_id}).to_string();
    let recorded = store
        .record_enrolled_device(&new_device, "prg_alice", &detail, 200)
        .unwrap();
    assert_eq!(recorded, new_device);
    assert_eq!(store.list_devices().unwrap().len(), 2);

    // Re-recording the same device updates name and revives if revoked.
    let mut renamed = new_device.clone();
    renamed.display_name = "Renamed Laptop".to_string();
    store
        .record_enrolled_device(&renamed, "prg_alice", &detail, 300)
        .unwrap();
    assert_eq!(
        store
            .get_device(&new_device.device_id)
            .unwrap()
            .unwrap()
            .display_name,
        "Renamed Laptop"
    );
    // Rejects the current device id (also rejects an explicit is_current device).
    let mut as_current = new_device.clone();
    as_current.is_current = true;
    assert!(
        store
            .record_enrolled_device(&as_current, "prg_alice", &detail, 400)
            .is_err()
    );
    let mut current_copy = current.clone();
    current_copy.is_current = false;
    assert!(
        store
            .record_enrolled_device(&current_copy, "prg_alice", &detail, 400)
            .is_err()
    );
    let audit_len = store.list_audit().unwrap().len();
    assert_eq!(audit_len, 3);
    assert_eq!(store.verify_audit_chain().unwrap(), 3);

    // Invalid audit detail rolls back the device upsert.
    let another = device(&valid_device_id('c'), "Third", false);
    assert!(
        store
            .record_enrolled_device(&another, "prg_alice", "not json", 500)
            .is_err()
    );
    assert!(store.get_device(&another.device_id).unwrap().is_none());
    assert_eq!(store.list_audit().unwrap().len(), 3);
}

#[test]
fn rotate_identity_and_revoke_commits_identity_links_devices_and_audits_atomically() {
    let mut store = Store::open_in_memory().unwrap();
    let old_identity = identity("prg_alice", 0);
    let current = device(&valid_device_id('a'), "Current", true);
    store
        .initialize_identity_with_devices(
            &old_identity,
            &current,
            None,
            "prg_alice",
            "identity_created",
            r#"{"agent_id":"prg_alice"}"#,
            100,
        )
        .unwrap();
    let target = device(&valid_device_id('b'), "Target", false);
    let other_device = device(&valid_device_id('c'), "Other", false);
    let mut revoked_device = device(&valid_device_id('d'), "Old", false);
    revoked_device.status = DeviceStatus::Revoked;
    revoked_device.revoked_at_ms = Some(50);
    store.insert_device(&target).unwrap();
    store.insert_device(&other_device).unwrap();
    store.insert_device(&revoked_device).unwrap();

    let rel_a = active_relationship("rel-a", "prg_a");
    let rel_b = active_relationship("rel-b", "prg_b");
    let mut rel_revoked = active_relationship("rel-c", "prg_c");
    rel_revoked
        .relationship
        .transition(RelationshipState::Revoked, 80)
        .unwrap();
    store.upsert_relationship(&rel_a).unwrap();
    store.upsert_relationship(&rel_b).unwrap();
    store.upsert_relationship(&rel_revoked).unwrap();

    let new_identity = identity("prg_alice", 1);
    let outcome = store
        .rotate_identity_and_revoke(
            &new_identity,
            &current.device_id,
            Some(&target.device_id),
            "sha256:old",
            "sha256:new",
            "legacy_v1_derived",
            "fresh",
            "fresh",
            1000,
        )
        .unwrap();
    assert_eq!(outcome.revoked_relationships, 2);
    assert_eq!(outcome.revoked_devices.len(), 2);
    assert!(
        outcome
            .revoked_devices
            .iter()
            .any(|d| d.device_id == target.device_id
                && d.status == DeviceStatus::Revoked
                && d.revoked_at_ms == Some(1000))
    );
    assert!(
        outcome
            .revoked_devices
            .iter()
            .any(|d| d.device_id == other_device.device_id
                && d.status == DeviceStatus::Revoked
                && d.revoked_at_ms == Some(1000))
    );
    assert_eq!(
        outcome.target_device_id.as_deref(),
        Some(target.device_id.as_str())
    );

    let got_identity = store.get_identity().unwrap().unwrap();
    assert_eq!(got_identity, new_identity);

    let got_current = store.get_current_device().unwrap().unwrap();
    assert_eq!(got_current.status, DeviceStatus::Active);
    assert!(got_current.revoked_at_ms.is_none());
    for id in [&target.device_id, &other_device.device_id] {
        let d = store.get_device(id).unwrap().unwrap();
        assert_eq!(d.status, DeviceStatus::Revoked);
        assert_eq!(d.revoked_at_ms, Some(1000));
    }
    let old = store
        .get_device(&revoked_device.device_id)
        .unwrap()
        .unwrap();
    assert_eq!(old.revoked_at_ms, Some(50));

    for id in ["rel-a", "rel-b"] {
        let rel = store.get_relationship(id).unwrap().unwrap();
        assert_eq!(rel.relationship.state, RelationshipState::Revoked);
        assert_eq!(rel.relationship.updated_at_ms, 1000);
        assert_eq!(rel.peer_root_ed25519_pub, "ed");
    }
    let untouched = store.get_relationship("rel-c").unwrap().unwrap();
    assert_eq!(untouched.relationship.updated_at_ms, 80);

    let audit = store.list_audit().unwrap();
    let events: Vec<&str> = audit.iter().map(|e| e.event.as_str()).collect();
    assert_eq!(
        events
            .iter()
            .filter(|e| **e == "relationship_revoked")
            .count(),
        2
    );
    assert_eq!(events.iter().filter(|e| **e == "device_revoked").count(), 2);
    assert_eq!(
        events.iter().filter(|e| **e == "identity_rotated").count(),
        1
    );
    assert_eq!(store.verify_audit_chain().unwrap(), audit.len() as u64);

    let details: Vec<serde_json::Value> = audit
        .iter()
        .map(|e| serde_json::from_str(&e.detail_json).unwrap())
        .collect();
    let rel_events: Vec<&serde_json::Value> = audit
        .iter()
        .zip(&details)
        .filter(|(e, _)| e.event == "relationship_revoked")
        .map(|(_, d)| d)
        .collect();
    assert!(rel_events.iter().any(|d| d["peer_agent_id"] == "prg_a"
        && d["count"] == 1
        && d["reason"] == "identity_rotated"));
    assert!(rel_events.iter().any(|d| d["peer_agent_id"] == "prg_b"
        && d["count"] == 1
        && d["reason"] == "identity_rotated"));

    let device_event = audit
        .iter()
        .zip(&details)
        .find(|(e, d)| e.event == "device_revoked" && d["device_id"] == target.device_id)
        .unwrap()
        .1;
    assert_eq!(device_event["reason"], "device_revoked");
    assert_eq!(device_event["target"], true);
    let other_event = audit
        .iter()
        .zip(&details)
        .find(|(e, d)| e.event == "device_revoked" && d["device_id"] == other_device.device_id)
        .unwrap()
        .1;
    assert_eq!(other_event["reason"], "identity_rotated");
    assert_eq!(other_event["target"], false);

    let rotated = audit
        .iter()
        .zip(&details)
        .find(|(e, _)| e.event == "identity_rotated")
        .unwrap()
        .1;
    assert_eq!(rotated["agent_id"], "prg_alice");
    assert_eq!(rotated["old_generation"], 0);
    assert_eq!(rotated["new_generation"], 1);
    assert_eq!(rotated["old_ml_dsa_fingerprint"], "sha256:old");
    assert_eq!(rotated["new_ml_dsa_fingerprint"], "sha256:new");
    assert_eq!(rotated["old_pq_key_origin"], "legacy_v1_derived");
    assert_eq!(rotated["new_pq_key_origin"], "fresh");
    assert_eq!(rotated["root_pq_origin"], "fresh");
    assert_eq!(rotated["revoked_relationships"], 2);
    assert_eq!(rotated["target_device_id"], target.device_id);
    assert_eq!(rotated["revoked_devices"].as_array().unwrap().len(), 2);
}

#[test]
fn rotate_identity_and_revoke_rolls_back_on_any_validation_failure() {
    fn setup() -> Store {
        let mut store = Store::open_in_memory().unwrap();
        let current = device(&valid_device_id('a'), "Current", true);
        store
            .initialize_identity_with_devices(
                &identity("prg_alice", 0),
                &current,
                None,
                "prg_alice",
                "identity_created",
                r#"{"agent_id":"prg_alice"}"#,
                100,
            )
            .unwrap();
        store
            .insert_device(&device(&valid_device_id('b'), "Target", false))
            .unwrap();
        store
            .insert_device(&device(&valid_device_id('c'), "Other", false))
            .unwrap();
        store
            .upsert_relationship(&active_relationship("rel-a", "prg_a"))
            .unwrap();
        store
    }

    let outcome_unchanged = |store: &Store| {
        assert_eq!(store.get_identity().unwrap().unwrap().key_generation, 0);
        assert_eq!(
            store
                .get_relationship("rel-a")
                .unwrap()
                .unwrap()
                .relationship
                .state,
            RelationshipState::Active
        );
        assert_eq!(store.active_device_count().unwrap(), 3);
        assert_eq!(store.list_audit().unwrap().len(), 1);
    };

    let mut store = setup();
    let res = store.rotate_identity_and_revoke(
        &identity("prg_alice", 2),
        &valid_device_id('a'),
        None,
        "old",
        "new",
        "fresh",
        "fresh",
        "fresh",
        1000,
    );
    assert!(res.is_err());
    outcome_unchanged(&store);

    let mut store = setup();
    let res = store.rotate_identity_and_revoke(
        &identity("prg_other", 1),
        &valid_device_id('a'),
        None,
        "old",
        "new",
        "fresh",
        "fresh",
        "fresh",
        1000,
    );
    assert!(res.is_err());
    outcome_unchanged(&store);

    let mut store = setup();
    let res = store.rotate_identity_and_revoke(
        &identity("prg_alice", 1),
        &valid_device_id('z'),
        None,
        "old",
        "new",
        "fresh",
        "fresh",
        "fresh",
        1000,
    );
    assert!(res.is_err());
    outcome_unchanged(&store);

    let mut store = setup();
    let res = store.rotate_identity_and_revoke(
        &identity("prg_alice", 1),
        &valid_device_id('a'),
        Some(&valid_device_id('a')),
        "old",
        "new",
        "fresh",
        "fresh",
        "fresh",
        1000,
    );
    assert!(res.is_err());
    outcome_unchanged(&store);

    let mut store = setup();
    let res = store.rotate_identity_and_revoke(
        &identity("prg_alice", 1),
        &valid_device_id('a'),
        Some(&valid_device_id('z')),
        "old",
        "new",
        "fresh",
        "fresh",
        "fresh",
        1000,
    );
    assert!(res.is_err());
    outcome_unchanged(&store);

    // Target already revoked after a previous rotation.
    let mut store = setup();
    store
        .rotate_identity_and_revoke(
            &identity("prg_alice", 1),
            &valid_device_id('a'),
            Some(&valid_device_id('b')),
            "old",
            "new",
            "fresh",
            "fresh",
            "fresh",
            1000,
        )
        .unwrap();
    let audit_len = store.list_audit().unwrap().len();
    let res = store.rotate_identity_and_revoke(
        &identity("prg_alice", 2),
        &valid_device_id('a'),
        Some(&valid_device_id('b')),
        "old2",
        "new2",
        "fresh",
        "fresh",
        "fresh",
        2000,
    );
    assert!(res.is_err());
    assert_eq!(store.get_identity().unwrap().unwrap().key_generation, 1);
    assert_eq!(store.list_audit().unwrap().len(), audit_len);
}

#[test]
fn rotate_without_target_revokes_all_noncurrent_devices_and_for_other_peer_keeps_history() {
    let mut store = Store::open_in_memory().unwrap();
    let current = device(&valid_device_id('a'), "Current", true);
    store
        .initialize_identity_with_devices(
            &identity("prg_alice", 0),
            &current,
            None,
            "prg_alice",
            "identity_created",
            r#"{"agent_id":"prg_alice"}"#,
            100,
        )
        .unwrap();
    let other = device(&valid_device_id('b'), "Other", false);
    store.insert_device(&other).unwrap();
    let rel = active_relationship("rel-a", "prg_a");
    store.upsert_relationship(&rel).unwrap();
    let draft = peergent_core::Draft::new(
        vec![peergent_core::Part::Text {
            text: "hello".to_string(),
        }],
        peergent_core::Capability::ChatSend,
        vec!["message".to_string()],
    );
    let approval = peergent_core::Approval {
        id: "appr-1".to_string(),
        relationship_id: "rel-a".to_string(),
        peer_agent_id: "prg_a".to_string(),
        draft_hash: peergent_core::draft_hash("rel-a", &draft),
        draft,
        trigger: "human_approval_required".to_string(),
        status: peergent_core::ApprovalStatus::Pending,
        reason: None,
        created_at_ms: 100,
        resolved_at_ms: None,
    };
    store.create_approval(&approval).unwrap();

    let outcome = store
        .rotate_identity_and_revoke(
            &identity("prg_alice", 1),
            &current.device_id,
            None,
            "old",
            "new",
            "fresh",
            "fresh",
            "legacy_v1_derived",
            500,
        )
        .unwrap();
    assert_eq!(outcome.revoked_relationships, 1);
    assert_eq!(
        outcome.revoked_devices,
        vec![{
            let mut d = other.clone();
            d.status = DeviceStatus::Revoked;
            d.revoked_at_ms = Some(500);
            d
        }]
    );
    assert!(outcome.target_device_id.is_none());
    // Approval row is preserved (fail-closed via relationship state).
    assert_eq!(store.list_approvals(None).unwrap().len(), 1);
    let rotated = store
        .list_audit()
        .unwrap()
        .into_iter()
        .find(|e| e.event == "identity_rotated")
        .unwrap();
    let detail: serde_json::Value = serde_json::from_str(&rotated.detail_json).unwrap();
    assert!(detail["target_device_id"].is_null());
    assert_eq!(detail["root_pq_origin"], "legacy_v1_derived");
    let device_event = store
        .list_audit()
        .unwrap()
        .into_iter()
        .find(|e| e.event == "device_revoked")
        .unwrap();
    let device_detail: serde_json::Value = serde_json::from_str(&device_event.detail_json).unwrap();
    assert_eq!(device_detail["reason"], "identity_rotated");
    assert_eq!(device_detail["target"], false);
}

#[test]
fn has_any_state_detects_each_kind_of_state() {
    let fresh = Store::open_in_memory().unwrap();
    assert!(!fresh.has_any_state().unwrap());

    let mut with_audit = Store::open_in_memory().unwrap();
    with_audit
        .append_audit("prg_alice", "test_event", r#"{"x":1}"#, 1)
        .unwrap();
    assert!(with_audit.has_any_state().unwrap());

    let mut with_identity = Store::open_in_memory().unwrap();
    with_identity
        .set_identity(&identity("prg_alice", 0))
        .unwrap();
    assert!(with_identity.has_any_state().unwrap());

    let mut with_rel = Store::open_in_memory().unwrap();
    with_rel
        .upsert_relationship(&active_relationship("rel-a", "prg_a"))
        .unwrap();
    assert!(with_rel.has_any_state().unwrap());
}

#[test]
fn live_relationship_lookup_ignores_newer_revoked_history() {
    let mut store = Store::open_in_memory().unwrap();
    let live = active_relationship("rel-live", "prg_peer");
    store.upsert_relationship(&live).unwrap();
    let mut revoked = active_relationship("rel-revoked", "prg_peer");
    revoked
        .relationship
        .transition(RelationshipState::Revoked, 1_900_000_000_000)
        .unwrap();
    store.upsert_relationship(&revoked).unwrap();
    // Existing newest-row helper intentionally returns the revoked row...
    assert_eq!(
        store
            .get_relationship_by_agent("prg_peer")
            .unwrap()
            .unwrap()
            .relationship
            .id,
        "rel-revoked"
    );
    // ...but live-baseline lookup must still find the live relationship.
    let found = store
        .get_live_relationship_by_agent("prg_peer")
        .unwrap()
        .unwrap();
    assert_eq!(found.relationship.id, "rel-live");
    assert_eq!(found.relationship.state, RelationshipState::Active);
    // No live rows -> None.
    let mut store2 = Store::open_in_memory().unwrap();
    store2.upsert_relationship(&revoked).unwrap();
    assert!(
        store2
            .get_live_relationship_by_agent("prg_peer")
            .unwrap()
            .is_none()
    );
}
