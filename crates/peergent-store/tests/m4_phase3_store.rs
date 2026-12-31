use peergent_core::{
    CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ, ConnectorActionGrant, ConnectorGrantRevokeReason,
    ConnectorGrantStatus, ConnectorValidationError, Relationship, RelationshipState, TrustPreset,
    new_account_handle, preview_connector_grant,
};
use peergent_store::{
    ConnectorUseOutcome, ConsumeConnectorUseOutcome, CreateConnectorGrantOutcome, Store,
    StoredRelationship,
};

const NOW: u64 = 1_900_000_000_000;
const HOUR: u64 = 3_600_000;

fn stored_relationship(id: &str, peer: &str, state: RelationshipState) -> StoredRelationship {
    let mut relationship = Relationship::new(id, peer, "Peer", TrustPreset::Collaborator, 100);
    relationship.state = state;
    StoredRelationship {
        relationship,
        peer_ed25519_pub: "peer-ed-pub".to_string(),
        peer_x25519_pub: "peer-x".to_string(),
        peer_ml_dsa_pub: "peer-dsa".to_string(),
        peer_ml_kem_pub: "peer-kem".to_string(),
        peer_endpoints: vec![],
        peer_key_generation: 0,
        peer_root_ed25519_pub: "peer-ed-pub".to_string(),
        peer_root_x25519_pub: "peer-x".to_string(),
        peer_root_ml_dsa_pub: "peer-dsa".to_string(),
    }
}

fn store_with_rel() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(&dir.path().join("peergent.sqlite")).unwrap();
    store
        .upsert_relationship(&stored_relationship(
            "rel-1",
            "prg_peer",
            RelationshipState::Active,
        ))
        .unwrap();
    (dir, store)
}

fn make_grant(
    account: &str,
    max_uses: u32,
    max_window_ms: u64,
    expires_at_ms: u64,
    now: u64,
) -> ConnectorActionGrant {
    preview_connector_grant(
        "rel-1",
        "prg_peer",
        account,
        CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ,
        max_window_ms,
        max_uses,
        expires_at_ms,
        now,
    )
    .unwrap()
    .into_grant()
}

fn schema_version(dir: &tempfile::TempDir) -> i64 {
    let conn = rusqlite::Connection::open(dir.path().join("peergent.sqlite")).unwrap();
    conn.query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap()
}

#[test]
fn fresh_schema_v11_and_v10_migration_are_empty_and_downgrade_guarded() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("peergent.sqlite");
    let mut store = Store::open(&path).unwrap();
    assert_eq!(store.policy_epoch().unwrap(), 5);
    assert_eq!(schema_version(&dir), 12);
    store
        .upsert_relationship(&stored_relationship(
            "rel-1",
            "prg_peer",
            RelationshipState::Active,
        ))
        .unwrap();
    store.append_audit("alice", "init", "{}", 1).unwrap();
    drop(store);
    let ro = Store::open_read_only(&path).unwrap();
    assert_eq!(ro.policy_epoch().unwrap(), 5);
    drop(ro);

    // Reverse-shape to v10: drop v11 tables and restore v10 policy_meta.
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "DROP TABLE connector_action_uses;
             DROP TABLE connector_action_grants;
             DROP INDEX idx_quick_reply_uses_turn;
             ALTER TABLE quick_reply_uses DROP COLUMN turn_message_id;
             UPDATE policy_meta SET value = '3' WHERE key = 'policy_epoch';
             UPDATE policy_meta SET value = 'quick_replies_only' WHERE key = 'description';
             PRAGMA user_version = 10;",
        )
        .unwrap();
    }
    assert!(Store::open_read_only(&path).is_err());
    let migrated = Store::open(&path).unwrap();
    assert_eq!(schema_version(&dir), 12);
    assert_eq!(migrated.policy_epoch().unwrap(), 5);
    assert!(migrated.list_all_connector_grants().unwrap().is_empty());
    assert_eq!(migrated.verify_audit_chain().unwrap(), 1);
    drop(migrated);

    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.pragma_update(None, "user_version", 13).unwrap();
    drop(conn);
    assert!(matches!(
        Store::open(&path),
        Err(peergent_store::StoreError::Corrupt(_))
    ));
}

#[test]
fn create_supersede_caps_validation_and_prune_with_uses() {
    let (_dir, mut store) = store_with_rel();
    let acct = new_account_handle();
    let g1 = make_grant(&acct, 2, HOUR, NOW + 24 * HOUR, NOW);
    let CreateConnectorGrantOutcome::Created { superseded, .. } =
        store.create_connector_grant(&g1, None, NOW).unwrap()
    else {
        panic!("expected created");
    };
    assert!(superseded.is_none());
    assert_eq!(store.active_connector_grant_count(NOW).unwrap(), 1);
    let g2 = make_grant(&acct, 3, HOUR, NOW + 24 * HOUR, NOW + 10);
    let CreateConnectorGrantOutcome::Created { superseded, .. } = store
        .create_connector_grant(&g2, Some(&g1.grant_id), NOW + 10)
        .unwrap()
    else {
        panic!("expected supersede");
    };
    assert_eq!(superseded.as_deref(), Some(g1.grant_id.as_str()));
    let old = store.get_connector_grant(&g1.grant_id).unwrap().unwrap();
    assert_eq!(old.status(NOW + 10), ConnectorGrantStatus::Revoked);
    assert_eq!(
        old.revoke_reason,
        Some(ConnectorGrantRevokeReason::Superseded)
    );
    assert_eq!(store.active_connector_grant_count(NOW + 10).unwrap(), 1);
    assert_eq!(store.list_all_connector_grants().unwrap().len(), 2);

    // Tampered hash rejected.
    let mut bad = make_grant(&acct, 1, HOUR, NOW + 24 * HOUR, NOW + 20);
    bad.max_uses = 99;
    assert_eq!(
        store.create_connector_grant(&bad, None, NOW + 20).unwrap(),
        CreateConnectorGrantOutcome::Invalid(ConnectorValidationError::GrantIntegrityFailed)
    );
    // Write action ids are rejected at create.
    let mut write = make_grant(&acct, 1, HOUR, NOW + 24 * HOUR, NOW + 21);
    write.action_id = "calendar.event.create".to_string();
    write.grant_hash = peergent_core::connector_grant_hash(
        &write.grant_id,
        &write.relationship_id,
        &write.peer_agent_id,
        &write.account_handle,
        &write.action_id,
        write.max_window_ms,
        write.max_uses,
        write.created_at_ms,
        write.expires_at_ms,
    );
    assert_eq!(
        store
            .create_connector_grant(&write, None, NOW + 21)
            .unwrap(),
        CreateConnectorGrantOutcome::Invalid(ConnectorValidationError::InvalidAction)
    );

    // Use the active grant, then age it beyond retention; prune must delete
    // uses via FK cascade and not block a fresh create.
    let consumed = store
        .consume_connector_action_use(
            &g2.grant_id,
            "rel-1",
            &acct,
            CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ,
            None,
            "act_1",
            "sha256:planned",
            NOW + 30,
        )
        .unwrap();
    let ConsumeConnectorUseOutcome::Consumed(use_row) = consumed else {
        panic!("expected consumed");
    };
    assert!(
        store
            .finish_connector_action_use(&use_row.use_id, ConnectorUseOutcome::Completed, NOW + 31)
            .unwrap()
    );
    assert!(
        !store
            .finish_connector_action_use(&use_row.use_id, ConnectorUseOutcome::Failed, NOW + 32)
            .unwrap()
    );
    let later = NOW + 40 * 24 * HOUR;
    store
        .revoke_connector_grant(&g2.grant_id, NOW + 40)
        .unwrap();
    let g3 = make_grant(&acct, 1, HOUR, later + 24 * HOUR, later);
    assert!(matches!(
        store.create_connector_grant(&g3, None, later).unwrap(),
        CreateConnectorGrantOutcome::Created { .. }
    ));
    assert!(store.get_connector_grant(&g2.grant_id).unwrap().is_none());
    assert!(
        store
            .get_connector_action_use(&use_row.use_id)
            .unwrap()
            .is_none()
    );
}

#[test]
fn consume_is_atomic_no_refund_and_concurrent_last_use_has_one_winner() {
    let (dir, mut store) = store_with_rel();
    let acct = new_account_handle();
    let g = make_grant(&acct, 1, HOUR, NOW + 24 * HOUR, NOW);
    assert!(matches!(
        store.create_connector_grant(&g, None, NOW).unwrap(),
        CreateConnectorGrantOutcome::Created { .. }
    ));
    drop(store);

    let path = dir.path().join("peergent.sqlite");
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
    let mut handles = Vec::new();
    for i in 0..4 {
        let path = path.clone();
        let barrier = barrier.clone();
        let grant_id = g.grant_id.clone();
        let acct = acct.clone();
        handles.push(std::thread::spawn(move || {
            let mut store = Store::open(&path).unwrap();
            barrier.wait();
            store
                .consume_connector_action_use(
                    &grant_id,
                    "rel-1",
                    &acct,
                    CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ,
                    None,
                    &format!("act_{i}"),
                    "sha256:planned",
                    NOW + 1,
                )
                .unwrap()
        }));
    }
    let outcomes: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let winners: Vec<_> = outcomes
        .into_iter()
        .filter_map(|o| match o {
            ConsumeConnectorUseOutcome::Consumed(row) => Some(row),
            ConsumeConnectorUseOutcome::Denied(
                peergent_core::ConnectorDenyKind::GrantExhausted,
            ) => None,
            other => panic!("unexpected consume outcome: {other:?}"),
        })
        .collect();
    assert_eq!(winners.len(), 1);
    let mut store = Store::open(&path).unwrap();
    let final_grant = store.get_connector_grant(&g.grant_id).unwrap().unwrap();
    assert_eq!(final_grant.uses_count, 1);
    assert_eq!(final_grant.status(NOW + 1), ConnectorGrantStatus::Exhausted);
    // Finishing as failed never refunds.
    assert!(
        store
            .finish_connector_action_use(&winners[0].use_id, ConnectorUseOutcome::Failed, NOW + 2)
            .unwrap()
    );
    assert_eq!(
        store
            .get_connector_grant(&g.grant_id)
            .unwrap()
            .unwrap()
            .uses_count,
        1
    );
}

#[test]
fn revoke_idempotent_account_revoke_and_policy_denials() {
    let (_dir, mut store) = store_with_rel();
    let acct = new_account_handle();
    let g = make_grant(&acct, 2, HOUR, NOW + 24 * HOUR, NOW);
    store.create_connector_grant(&g, None, NOW).unwrap();
    let (revoked, newly) = store
        .revoke_connector_grant(&g.grant_id, NOW + 5)
        .unwrap()
        .unwrap();
    assert!(newly);
    assert_eq!(
        revoked.revoke_reason,
        Some(ConnectorGrantRevokeReason::HumanRevoked)
    );
    let (again, newly) = store
        .revoke_connector_grant(&g.grant_id, NOW + 6)
        .unwrap()
        .unwrap();
    assert!(!newly);
    assert_eq!(again.revoked_at_ms, Some(NOW + 5));
    assert_eq!(
        store
            .consume_connector_action_use(
                &g.grant_id,
                "rel-1",
                &acct,
                CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ,
                None,
                "act_x",
                "sha256:x",
                NOW + 7
            )
            .unwrap(),
        ConsumeConnectorUseOutcome::Denied(peergent_core::ConnectorDenyKind::GrantRevoked)
    );
    assert!(
        store
            .revoke_connector_grant("cgr_00000000000000000000000000000000", NOW)
            .unwrap()
            .is_none()
    );

    let g2 = make_grant(&acct, 1, HOUR, NOW + 24 * HOUR, NOW + 10);
    store.create_connector_grant(&g2, None, NOW + 10).unwrap();
    let ids = store
        .revoke_connector_grants_for_account(&acct, NOW + 11)
        .unwrap();
    assert_eq!(ids, vec![g2.grant_id.clone()]);
    let row = store.get_connector_grant(&g2.grant_id).unwrap().unwrap();
    assert_eq!(
        row.revoke_reason,
        Some(ConnectorGrantRevokeReason::AccountRevoked)
    );
    assert!(
        store
            .revoke_connector_grants_for_account(&acct, NOW + 12)
            .unwrap()
            .is_empty()
    );

    // Expired and wrong-account denials.
    let g3 = make_grant(&acct, 1, HOUR, NOW + 20 * HOUR, NOW + 13);
    store.create_connector_grant(&g3, None, NOW + 13).unwrap();
    assert_eq!(
        store
            .consume_connector_action_use(
                &g3.grant_id,
                "rel-1",
                &new_account_handle(),
                CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ,
                None,
                "act_y",
                "sha256:y",
                NOW + 14
            )
            .unwrap(),
        ConsumeConnectorUseOutcome::Denied(peergent_core::ConnectorDenyKind::GrantRequired)
    );
    assert_eq!(
        store
            .consume_connector_action_use(
                &g3.grant_id,
                "rel-1",
                &acct,
                CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ,
                None,
                "act_y",
                "sha256:y",
                NOW + 21 * HOUR
            )
            .unwrap(),
        ConsumeConnectorUseOutcome::Denied(peergent_core::ConnectorDenyKind::GrantExpired)
    );
}

#[test]
fn stale_expected_active_grant_and_write_action_consume_are_denied_atomically() {
    let (_dir, mut store) = store_with_rel();
    let acct = new_account_handle();
    let g1 = make_grant(&acct, 2, HOUR, NOW + 24 * HOUR, NOW);
    assert!(matches!(
        store.create_connector_grant(&g1, None, NOW).unwrap(),
        CreateConnectorGrantOutcome::Created {
            superseded: None,
            ..
        }
    ));
    let g2 = make_grant(&acct, 2, HOUR, NOW + 24 * HOUR, NOW + 5);
    // Wrong expected active id -> stale without mutating/superseding g1.
    assert_eq!(
        store.create_connector_grant(&g2, None, NOW + 5).unwrap(),
        CreateConnectorGrantOutcome::StaleActiveGrant
    );
    let still = store.get_connector_grant(&g1.grant_id).unwrap().unwrap();
    assert!(still.revoked_at_ms.is_none());
    assert_eq!(
        store
            .create_connector_grant(&g2, Some(&g1.grant_id), NOW + 5)
            .unwrap(),
        CreateConnectorGrantOutcome::Created {
            grant: g2.clone(),
            superseded: Some(g1.grant_id.clone()),
        }
    );
    // A smuggled write action id can never consume a grant.
    assert_eq!(
        store
            .consume_connector_action_use(
                &g2.grant_id,
                "rel-1",
                &acct,
                peergent_core::CONNECTOR_ACTION_CALENDAR_EVENT_CREATE,
                None,
                "act_x",
                "sha256:x",
                NOW + 6
            )
            .unwrap(),
        ConsumeConnectorUseOutcome::Denied(peergent_core::ConnectorDenyKind::ActionNotAllowed)
    );
    assert_eq!(
        store
            .get_connector_grant(&g2.grant_id)
            .unwrap()
            .unwrap()
            .uses_count,
        0
    );
}

fn make_grant_for(
    rel_id: &str,
    peer: &str,
    account: &str,
    max_uses: u32,
    max_window_ms: u64,
    expires_at_ms: u64,
    now: u64,
) -> ConnectorActionGrant {
    preview_connector_grant(
        rel_id,
        peer,
        account,
        CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ,
        max_window_ms,
        max_uses,
        expires_at_ms,
        now,
    )
    .unwrap()
    .into_grant()
}

fn add_rel(store: &mut Store, id: &str, peer: &str, state: RelationshipState) {
    store
        .upsert_relationship(&stored_relationship(id, peer, state))
        .unwrap();
}

fn audit_events(store: &Store, event: &str) -> Vec<peergent_store::AuditEntry> {
    store
        .list_audit()
        .unwrap()
        .into_iter()
        .filter(|entry| entry.event == event)
        .collect()
}

fn install_trigger(dir: &tempfile::TempDir, sql: &str) {
    let conn = rusqlite::Connection::open(dir.path().join("peergent.sqlite")).unwrap();
    conn.execute_batch(sql).unwrap();
}

fn drop_trigger(dir: &tempfile::TempDir) {
    let conn = rusqlite::Connection::open(dir.path().join("peergent.sqlite")).unwrap();
    conn.execute_batch("DROP TRIGGER IF EXISTS fail_audit;")
        .unwrap();
}

#[test]
fn audited_revoke_all_atomic_exact_rows_and_audit_failure_rollback() {
    let (dir, mut store) = store_with_rel();
    for (id, peer) in [
        ("rel-2", "prg_peer2"),
        ("rel-3", "prg_peer3"),
        ("rel-4", "prg_peer4"),
    ] {
        add_rel(&mut store, id, peer, RelationshipState::Active);
    }
    let acct1 = new_account_handle();
    let acct2 = new_account_handle();
    let acct3 = new_account_handle();
    let acct4 = new_account_handle();
    let g1 = make_grant_for("rel-1", "prg_peer", &acct1, 3, HOUR, NOW + 24 * HOUR, NOW);
    let g2 = make_grant_for("rel-2", "prg_peer2", &acct2, 1, HOUR, NOW + 24 * HOUR, NOW);
    let g3 = make_grant_for("rel-3", "prg_peer3", &acct3, 2, HOUR, NOW + HOUR, NOW);
    let g4 = make_grant_for("rel-4", "prg_peer4", &acct4, 2, HOUR, NOW + 24 * HOUR, NOW);
    for grant in [&g1, &g2, &g3, &g4] {
        assert!(matches!(
            store.create_connector_grant(grant, None, NOW).unwrap(),
            CreateConnectorGrantOutcome::Created { .. }
        ));
    }
    // Exhaust g2 (1 use), expire g3 at revoke time, and pause rel-4 after create.
    let _ = store
        .consume_connector_action_use(
            &g2.grant_id,
            "rel-2",
            &acct2,
            CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ,
            None,
            "act_exhaust",
            "sha256:planned",
            NOW + 5,
        )
        .unwrap();
    add_rel(&mut store, "rel-4", "prg_peer4", RelationshipState::Paused);

    // Audit failure rolls back every row update (no partial revoke).
    install_trigger(
        &dir,
        "CREATE TRIGGER fail_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT, 'audit fail'); END;",
    );
    let revoke_at = NOW + 2 * HOUR;
    assert!(
        store
            .revoke_all_connector_grants_audited("alice", revoke_at, revoke_at + 1)
            .is_err()
    );
    for grant in [&g1, &g2, &g3, &g4] {
        let row = store.get_connector_grant(&grant.grant_id).unwrap().unwrap();
        assert_eq!(row.revoked_at_ms, None);
    }
    assert!(audit_events(&store, "connector_grant_revoked").is_empty());
    drop_trigger(&dir);

    let revoked = store
        .revoke_all_connector_grants_audited("alice", revoke_at, revoke_at + 2)
        .unwrap();
    assert_eq!(revoked.len(), 4);
    for grant in [&g1, &g2, &g3, &g4] {
        let row = store.get_connector_grant(&grant.grant_id).unwrap().unwrap();
        assert_eq!(row.revoked_at_ms, Some(revoke_at));
        assert_eq!(
            row.revoke_reason,
            Some(ConnectorGrantRevokeReason::HumanRevoked)
        );
    }
    let audits = audit_events(&store, "connector_grant_revoked");
    assert_eq!(audits.len(), 4);
    for entry in &audits {
        assert_eq!(entry.actor, "alice");
        assert_eq!(entry.ts_ms, revoke_at + 2);
        let detail: serde_json::Value = serde_json::from_str(&entry.detail_json).unwrap();
        assert_eq!(detail["newly_revoked"], serde_json::json!(true));
        assert_eq!(detail["reason"], serde_json::json!("human_revoked"));
        assert!(detail["grant_id"].is_string());
        assert!(detail["rel_id"].is_string());
        assert_eq!(
            detail["action_id"],
            serde_json::json!(CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ)
        );
    }
    let ids: std::collections::HashSet<_> = revoked.iter().map(|g| g.grant_id.clone()).collect();
    let audited_ids: std::collections::HashSet<_> = audits
        .iter()
        .map(|e| {
            serde_json::from_str::<serde_json::Value>(&e.detail_json).unwrap()["grant_id"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(ids, audited_ids);
    // Retry sees no active rows and emits no new audits.
    assert!(
        store
            .revoke_all_connector_grants_audited("alice", revoke_at + 3, revoke_at + 4)
            .unwrap()
            .is_empty()
    );
    assert_eq!(audit_events(&store, "connector_grant_revoked").len(), 4);
}

#[test]
fn audited_account_revoke_exact_and_atomic() {
    let (dir, mut store) = store_with_rel();
    add_rel(&mut store, "rel-2", "prg_peer2", RelationshipState::Active);
    let acct = new_account_handle();
    let other = new_account_handle();
    let g1 = make_grant_for("rel-1", "prg_peer", &acct, 2, HOUR, NOW + 24 * HOUR, NOW);
    let g3 = make_grant_for(
        "rel-2",
        "prg_peer2",
        &other,
        2,
        HOUR,
        NOW + 24 * HOUR,
        NOW + 1,
    );
    store.create_connector_grant(&g1, None, NOW).unwrap();
    // rel-2 only allows one active action grant; create g2 on rel-2 with a fresh
    // expired-at-now? Use an extra relationship to keep both rows active.
    add_rel(&mut store, "rel-3", "prg_peer3", RelationshipState::Active);
    let g2 = make_grant_for("rel-3", "prg_peer3", &acct, 2, HOUR, NOW + 24 * HOUR, NOW);
    store.create_connector_grant(&g2, None, NOW).unwrap();
    store.create_connector_grant(&g3, None, NOW + 1).unwrap();
    install_trigger(
        &dir,
        "CREATE TRIGGER fail_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT, 'audit fail'); END;",
    );
    assert!(
        store
            .revoke_connector_grants_for_account_audited("alice", &acct, NOW + 10, NOW + 11)
            .is_err()
    );
    assert_eq!(
        store
            .get_connector_grant(&g1.grant_id)
            .unwrap()
            .unwrap()
            .revoked_at_ms,
        None
    );
    assert_eq!(
        store
            .get_connector_grant(&g2.grant_id)
            .unwrap()
            .unwrap()
            .revoked_at_ms,
        None
    );
    drop_trigger(&dir);

    let revoked = store
        .revoke_connector_grants_for_account_audited("alice", &acct, NOW + 20, NOW + 21)
        .unwrap();
    assert_eq!(revoked.len(), 2);
    for grant in [&g1, &g2] {
        let row = store.get_connector_grant(&grant.grant_id).unwrap().unwrap();
        assert_eq!(row.revoked_at_ms, Some(NOW + 20));
        assert_eq!(
            row.revoke_reason,
            Some(ConnectorGrantRevokeReason::AccountRevoked)
        );
    }
    assert_eq!(
        store
            .get_connector_grant(&g3.grant_id)
            .unwrap()
            .unwrap()
            .revoked_at_ms,
        None
    );
    let audits = audit_events(&store, "connector_grant_revoked");
    assert_eq!(audits.len(), 2);
    for entry in &audits {
        let detail: serde_json::Value = serde_json::from_str(&entry.detail_json).unwrap();
        assert_eq!(detail["reason"], serde_json::json!("account_revoked"));
        assert_eq!(detail["newly_revoked"], serde_json::json!(true));
    }
    // Empty retry emits no new audit.
    assert!(
        store
            .revoke_connector_grants_for_account_audited("alice", &acct, NOW + 22, NOW + 23)
            .unwrap()
            .is_empty()
    );
    assert_eq!(audit_events(&store, "connector_grant_revoked").len(), 2);
}

#[test]
fn audited_single_grant_revoke_idempotent_audit_and_rollback() {
    let (dir, mut store) = store_with_rel();
    let acct = new_account_handle();
    let g = make_grant_for("rel-1", "prg_peer", &acct, 2, HOUR, NOW + 24 * HOUR, NOW);
    store.create_connector_grant(&g, None, NOW).unwrap();
    let (first, newly) = store
        .revoke_connector_grant_audited("alice", &g.grant_id, NOW + 5, NOW + 6)
        .unwrap()
        .unwrap();
    assert!(newly);
    assert_eq!(first.revoked_at_ms, Some(NOW + 5));
    let (again, newly) = store
        .revoke_connector_grant_audited("alice", &g.grant_id, NOW + 7, NOW + 8)
        .unwrap()
        .unwrap();
    assert!(!newly);
    assert_eq!(again.revoked_at_ms, Some(NOW + 5));
    let audits = audit_events(&store, "connector_grant_revoked");
    assert_eq!(audits.len(), 2);
    let d1: serde_json::Value = serde_json::from_str(&audits[0].detail_json).unwrap();
    assert_eq!(d1["newly_revoked"], serde_json::json!(true));
    assert_eq!(d1["reason"], serde_json::json!("human_revoked"));
    let d2: serde_json::Value = serde_json::from_str(&audits[1].detail_json).unwrap();
    assert_eq!(d2["newly_revoked"], serde_json::json!(false));
    assert!(d2["reason"].is_null());
    assert!(
        store
            .revoke_connector_grant_audited(
                "alice",
                "cgr_00000000000000000000000000000000",
                NOW + 9,
                NOW + 10
            )
            .unwrap()
            .is_none()
    );
    assert_eq!(audit_events(&store, "connector_grant_revoked").len(), 2);

    // Trigger failure rolls back the update (still active) and emits no audit.
    let acct2 = new_account_handle();
    add_rel(&mut store, "rel-2", "prg_peer2", RelationshipState::Active);
    let g2 = make_grant_for("rel-2", "prg_peer2", &acct2, 2, HOUR, NOW + 24 * HOUR, NOW);
    store.create_connector_grant(&g2, None, NOW).unwrap();
    install_trigger(
        &dir,
        "CREATE TRIGGER fail_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT, 'audit fail'); END;",
    );
    assert!(
        store
            .revoke_connector_grant_audited("alice", &g2.grant_id, NOW + 11, NOW + 12)
            .is_err()
    );
    assert_eq!(
        store
            .get_connector_grant(&g2.grant_id)
            .unwrap()
            .unwrap()
            .revoked_at_ms,
        None
    );
    assert_eq!(audit_events(&store, "connector_grant_revoked").len(), 2);
    drop_trigger(&dir);
}

#[test]
fn audited_create_supersede_and_finalize_are_atomic() {
    let (dir, mut store) = store_with_rel();
    let acct = new_account_handle();
    let g1 = make_grant_for("rel-1", "prg_peer", &acct, 2, HOUR, NOW + 24 * HOUR, NOW);
    assert!(matches!(
        store.create_connector_grant(&g1, None, NOW).unwrap(),
        CreateConnectorGrantOutcome::Created { .. }
    ));
    let g2 = make_grant_for(
        "rel-1",
        "prg_peer",
        &acct,
        3,
        HOUR,
        NOW + 24 * HOUR,
        NOW + 10,
    );
    let CreateConnectorGrantOutcome::Created { superseded, .. } = store
        .create_connector_grant_audited("alice", &g2, Some(&g1.grant_id), NOW + 10, NOW + 11)
        .unwrap()
    else {
        panic!("expected created");
    };
    assert_eq!(superseded.as_deref(), Some(g1.grant_id.as_str()));
    let old = store.get_connector_grant(&g1.grant_id).unwrap().unwrap();
    assert_eq!(
        old.revoke_reason,
        Some(ConnectorGrantRevokeReason::Superseded)
    );
    let superseded_audits = audit_events(&store, "connector_grant_superseded");
    assert_eq!(superseded_audits.len(), 1);
    let d: serde_json::Value = serde_json::from_str(&superseded_audits[0].detail_json).unwrap();
    assert_eq!(d["grant_id"], serde_json::json!(g1.grant_id));
    assert_eq!(d["replaced_by"], serde_json::json!(g2.grant_id));
    assert_eq!(d["rel_id"], serde_json::json!("rel-1"));
    assert_eq!(
        d["action_id"],
        serde_json::json!(CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ)
    );
    assert!(audit_events(&store, "connector_grant_created").is_empty());

    // Finalize uses the queried committed DB row, not a tampered candidate.
    let mut tampered = g2.clone();
    tampered.max_uses = 99;
    assert!(
        store
            .finalize_connector_grant_created_audited("alice", &tampered, NOW + 12, NOW + 13)
            .unwrap()
    );
    let created = audit_events(&store, "connector_grant_created");
    assert_eq!(created.len(), 1);
    let created_detail: serde_json::Value = serde_json::from_str(&created[0].detail_json).unwrap();
    assert_eq!(created_detail["grant_id"], serde_json::json!(g2.grant_id));
    assert_eq!(created_detail["max_uses"], serde_json::json!(3));
    assert_eq!(created_detail["max_window_ms"], serde_json::json!(HOUR));
    assert_eq!(
        created_detail["expires_at_ms"],
        serde_json::json!(NOW + 24 * HOUR)
    );
    assert_eq!(created_detail["account_handle"], serde_json::json!(acct));
    assert_eq!(
        created_detail["peer_agent_id"],
        serde_json::json!("prg_peer")
    );
    assert_eq!(created_detail["rel_id"], serde_json::json!("rel-1"));
    assert!(created_detail["grant_hash"].is_string());

    // Finalize on revoked/missing row returns false and emits no audit.
    let acct2 = new_account_handle();
    add_rel(&mut store, "rel-2", "prg_peer2", RelationshipState::Active);
    let g3 = make_grant_for("rel-2", "prg_peer2", &acct2, 2, HOUR, NOW + 24 * HOUR, NOW);
    store.create_connector_grant(&g3, None, NOW).unwrap();
    let _ = store
        .revoke_connector_grant_audited("alice", &g3.grant_id, NOW + 20, NOW + 21)
        .unwrap()
        .unwrap();
    assert!(
        !store
            .finalize_connector_grant_created_audited("alice", &g3, NOW + 22, NOW + 23)
            .unwrap()
    );
    assert_eq!(audit_events(&store, "connector_grant_created").len(), 1);
    let missing = make_grant_for(
        "rel-2",
        "prg_peer2",
        &new_account_handle(),
        2,
        HOUR,
        NOW + 24 * HOUR,
        NOW,
    );
    assert!(
        !store
            .finalize_connector_grant_created_audited("alice", &missing, NOW + 24, NOW + 25)
            .unwrap()
    );
    assert_eq!(audit_events(&store, "connector_grant_created").len(), 1);

    // Trigger on created-event fails finalize and leaves row state unchanged.
    install_trigger(
        &dir,
        "CREATE TRIGGER fail_audit BEFORE INSERT ON audit_log WHEN NEW.event = 'connector_grant_created' BEGIN SELECT RAISE(ABORT, 'audit fail'); END;",
    );
    let acct4 = new_account_handle();
    add_rel(&mut store, "rel-4", "prg_peer4", RelationshipState::Active);
    let g4 = make_grant_for("rel-4", "prg_peer4", &acct4, 2, HOUR, NOW + 24 * HOUR, NOW);
    store.create_connector_grant(&g4, None, NOW).unwrap();
    assert!(
        store
            .finalize_connector_grant_created_audited("alice", &g4, NOW + 30, NOW + 31)
            .is_err()
    );
    assert_eq!(
        store
            .get_connector_grant(&g4.grant_id)
            .unwrap()
            .unwrap()
            .revoked_at_ms,
        None
    );
    assert_eq!(audit_events(&store, "connector_grant_created").len(), 1);
    drop_trigger(&dir);

    // Generic audit trigger with a prior active grant rolls back create+supersede.
    let acct5 = new_account_handle();
    add_rel(&mut store, "rel-5", "prg_peer5", RelationshipState::Active);
    let g5 = make_grant_for("rel-5", "prg_peer5", &acct5, 2, HOUR, NOW + 24 * HOUR, NOW);
    store.create_connector_grant(&g5, None, NOW).unwrap();
    let g6 = make_grant_for(
        "rel-5",
        "prg_peer5",
        &acct5,
        2,
        HOUR,
        NOW + 24 * HOUR,
        NOW + 40,
    );
    install_trigger(
        &dir,
        "CREATE TRIGGER fail_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT, 'audit fail'); END;",
    );
    assert!(
        store
            .create_connector_grant_audited("alice", &g6, Some(&g5.grant_id), NOW + 40, NOW + 41)
            .is_err()
    );
    assert_eq!(
        store
            .get_connector_grant(&g5.grant_id)
            .unwrap()
            .unwrap()
            .revoked_at_ms,
        None
    );
    assert!(store.get_connector_grant(&g6.grant_id).unwrap().is_none());
    assert_eq!(audit_events(&store, "connector_grant_superseded").len(), 1);
    drop_trigger(&dir);
}
