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
