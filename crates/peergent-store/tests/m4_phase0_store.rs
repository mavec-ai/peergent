use peergent_core::{
    Approval, ApprovalStatus, Capability, Draft, EndpointDescriptor, Part, Relationship,
    RelationshipState, TrustPreset, draft_hash,
};
use peergent_store::{
    HoldApprovalOutcome, IDEMPOTENCY_RESERVATION_MS, IDEMPOTENCY_TTL_MS, IdempotencyClaimOutcome,
    MAX_PENDING_APPROVALS_GLOBAL, MAX_PENDING_APPROVALS_PER_PEER, Store, StoreError,
    StoredRelationship, SubmissionAttemptOutcome, UNTRUSTED_SUBMISSION_MAX_PER_WINDOW,
    UNTRUSTED_SUBMISSION_WINDOW_MS,
};

fn text(body: &str) -> Part {
    Part::Text {
        text: body.to_string(),
    }
}

fn stored_relationship(id: &str, peer: &str) -> StoredRelationship {
    let mut relationship = Relationship::new(id, peer, "Peer", TrustPreset::Collaborator, 100);
    relationship.state = RelationshipState::Active;
    StoredRelationship {
        relationship,
        peer_ed25519_pub: "peer-ed-pub".to_string(),
        peer_x25519_pub: "peer-x-pub".to_string(),
        peer_ml_dsa_pub: "peer-dsa-pub".to_string(),
        peer_ml_kem_pub: "peer-kem-pub".to_string(),
        peer_endpoints: vec![EndpointDescriptor::tcp("127.0.0.1:7000")],
        peer_key_generation: 0,
        peer_root_ed25519_pub: "peer-ed-pub".to_string(),
        peer_root_x25519_pub: "peer-x-pub".to_string(),
        peer_root_ml_dsa_pub: "peer-dsa-pub".to_string(),
    }
}

fn sample_approval(id: &str, rel: &str, peer: &str, trigger: &str) -> Approval {
    sample_approval_text(id, rel, peer, trigger, "Thursday works")
}

fn sample_approval_text(id: &str, rel: &str, peer: &str, trigger: &str, body: &str) -> Approval {
    let draft = Draft::new(
        vec![text(body)],
        Capability::ChatSend,
        vec!["message".to_string()],
    );
    Approval {
        id: id.to_string(),
        relationship_id: rel.to_string(),
        peer_agent_id: peer.to_string(),
        draft_hash: draft_hash(rel, &draft),
        draft,
        trigger: trigger.to_string(),
        status: ApprovalStatus::Pending,
        reason: Some("legacy model prose".to_string()),
        created_at_ms: 100,
        resolved_at_ms: None,
    }
}

fn schema_version(path: &std::path::Path) -> i64 {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap()
}

fn raw_conn(path: &std::path::Path) -> rusqlite::Connection {
    rusqlite::Connection::open(path).unwrap()
}

fn legacy_v8_ready_store() -> (tempfile::TempDir, std::path::PathBuf, Approval) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("peergent.sqlite");
    let mut store = Store::open(&path).unwrap();
    store
        .upsert_relationship(&stored_relationship("rel-1", "prg_peer"))
        .unwrap();
    let approval = sample_approval(
        "appr-legacy",
        "rel-1",
        "prg_peer",
        "human_approval_required",
    );
    store.create_approval(&approval).unwrap();
    drop(store);
    // Reverse-shape the fresh schema into a v8-like database: v8 did not have
    // the policy/limits/idempotency tables nor the draft_hash column, and
    // stored legacy trigger/prose values.
    let legacy = Approval {
        trigger: "reviewer_downgraded".to_string(),
        reason: Some("legacy model prose".to_string()),
        ..approval.clone()
    };
    let conn = raw_conn(&path);
    conn.execute_batch(
        "DROP TABLE submission_attempts;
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
         DROP INDEX idx_approvals_pending_draft;
         ALTER TABLE approvals DROP COLUMN draft_hash;
         PRAGMA user_version = 8;",
    )
    .unwrap();
    conn.execute(
        "UPDATE approvals SET payload_json = ?1 WHERE id = 'appr-legacy'",
        rusqlite::params![serde_json::to_string(&legacy).unwrap()],
    )
    .unwrap();
    drop(conn);
    (dir, path, approval)
}

#[test]
fn fresh_schema_is_v11_with_policy_epoch_and_read_only_accepts() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("peergent.sqlite");
    let store = Store::open(&path).unwrap();
    assert_eq!(store.policy_epoch().unwrap(), 5);
    drop(store);
    assert_eq!(schema_version(&path), 12);
    let ro = Store::open_read_only(&path).unwrap();
    assert_eq!(ro.policy_epoch().unwrap(), 5);
}

#[test]
fn v8_to_v9_migration_preserves_data_and_rewrites_legacy_pending_approval() {
    let (_dir, path, original) = legacy_v8_ready_store();
    // Add a duplicate legacy pending approval (same draft hash) and legacy
    // queued Postbox rows to the v8-shaped database.
    {
        let conn = raw_conn(&path);
        let duplicate = Approval {
            id: "appr-legacy-dup".to_string(),
            created_at_ms: 200,
            ..original.clone()
        };
        conn.execute(
            "INSERT INTO approvals (id, relationship_id, status, created_at_ms, payload_json)
             VALUES (?1, ?2, 'pending', ?3, ?4)",
            rusqlite::params![
                duplicate.id,
                duplicate.relationship_id,
                duplicate.created_at_ms as i64,
                serde_json::to_string(&duplicate).unwrap()
            ],
        )
        .unwrap();
        for (message_id, state) in [("msg-pending", "pending"), ("msg-deposited", "deposited")] {
            conn.execute(
                "INSERT INTO postbox_outbox
                    (message_id, relationship_id, generation, routing_id, deposit_id,
                     expires_at_ms, record_json, state, attempts, next_attempt_at_ms,
                     created_at_ms, updated_at_ms)
                 VALUES (?1, 'rel-1', 1, ?2, ?3, 999999999, '{}', ?4, 0, 0, 100, 100)",
                rusqlite::params![
                    message_id,
                    format!("routing-{message_id}"),
                    format!("dep-{message_id}"),
                    state
                ],
            )
            .unwrap();
        }
    }
    let store = Store::open(&path).unwrap();
    assert_eq!(schema_version(&path), 12);
    assert_eq!(store.policy_epoch().unwrap(), 5);
    assert_eq!(
        store
            .get_relationship("rel-1")
            .unwrap()
            .unwrap()
            .relationship
            .state,
        RelationshipState::Active
    );
    let migrated = store.get_approval("appr-legacy").unwrap().unwrap();
    assert_eq!(migrated.status, ApprovalStatus::Pending);
    assert_eq!(migrated.trigger, "human_approval_required");
    assert_eq!(migrated.reason, None);
    assert_eq!(migrated.draft_hash, original.draft_hash);
    migrated.verify_integrity().unwrap();
    assert_eq!(migrated.draft, original.draft);
    assert_eq!(store.count_pending_approvals_global().unwrap(), 1);
    let duplicate = store.get_approval("appr-legacy-dup").unwrap().unwrap();
    assert_eq!(duplicate.status, ApprovalStatus::Dropped);
    assert_eq!(duplicate.reason, None);

    // Legacy queued Postbox rows are never deposited by v9: pending rows are
    // dropped and deposited rows are scheduled for withdrawal.
    let pending = store.get_postbox_outbox("msg-pending").unwrap();
    assert!(pending.is_none());
    let deposited = store.get_postbox_outbox("msg-deposited").unwrap().unwrap();
    assert_eq!(
        deposited.state,
        peergent_store::PostboxOutboxState::WithdrawPending
    );

    // Migration is idempotent on reopen.
    drop(store);
    let reopened = Store::open(&path).unwrap();
    assert_eq!(schema_version(&path), 12);
    assert_eq!(
        reopened
            .get_approval("appr-legacy")
            .unwrap()
            .unwrap()
            .trigger,
        "human_approval_required"
    );
}

#[test]
fn v8_read_only_is_rejected_and_future_schema_fails_closed() {
    let (_dir, path, _approval) = legacy_v8_ready_store();
    let err = Store::open_read_only(&path).err().unwrap();
    assert!(
        matches!(err, StoreError::Corrupt(ref m) if m.contains("unsupported schema version 8"))
    );

    let conn = raw_conn(&path);
    conn.pragma_update(None, "user_version", 13).unwrap();
    drop(conn);
    let err = Store::open(&path).err().unwrap();
    assert!(
        matches!(err, StoreError::Corrupt(ref m) if m.contains("unsupported schema version 13"))
    );
}

#[test]
fn pending_counts_find_by_hash_and_global_bound_constants() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .upsert_relationship(&stored_relationship("rel-1", "prg_peer"))
        .unwrap();
    store
        .upsert_relationship(&stored_relationship("rel-2", "prg_peer2"))
        .unwrap();
    let a = sample_approval("appr-1", "rel-1", "prg_peer", "human_approval_required");
    let b = sample_approval("appr-2", "rel-2", "prg_peer2", "human_approval_required");
    store.create_approval(&a).unwrap();
    store.create_approval(&b).unwrap();
    assert_eq!(
        store
            .count_pending_approvals_for_relationship("rel-1")
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .count_pending_approvals_for_relationship("rel-2")
            .unwrap(),
        1
    );
    assert_eq!(store.count_pending_approvals_global().unwrap(), 2);
    let found = store
        .find_pending_approval_by_hash("rel-1", &a.draft_hash)
        .unwrap()
        .unwrap();
    assert_eq!(found.id, "appr-1");
    assert!(
        store
            .find_pending_approval_by_hash("rel-2", &a.draft_hash)
            .unwrap()
            .is_none()
    );

    // Resolved approvals are not counted/coalesced as pending.
    let claimed = store.claim_approval("appr-1", 1000).unwrap().unwrap();
    assert!(
        store
            .finish_approval(
                "appr-1",
                claimed.claim_id(),
                ApprovalStatus::Denied,
                None,
                2000
            )
            .unwrap()
    );
    assert_eq!(
        store
            .count_pending_approvals_for_relationship("rel-1")
            .unwrap(),
        0
    );
    assert!(
        store
            .find_pending_approval_by_hash("rel-1", &a.draft_hash)
            .unwrap()
            .is_none()
    );
    assert_eq!(MAX_PENDING_APPROVALS_PER_PEER, 20);
    assert_eq!(MAX_PENDING_APPROVALS_GLOBAL, 100);
}

#[test]
fn hold_approval_atomic_coalesces_and_enforces_caps() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .upsert_relationship(&stored_relationship("rel-1", "prg_peer"))
        .unwrap();
    let first = sample_approval_text(
        "appr-1",
        "rel-1",
        "prg_peer",
        "human_approval_required",
        "one",
    );
    match store.hold_approval_atomic(&first).unwrap() {
        HoldApprovalOutcome::Created(a) => assert_eq!(a.id, "appr-1"),
        other => panic!("expected created, got {other:?}"),
    }
    let duplicate = sample_approval_text(
        "appr-dup",
        "rel-1",
        "prg_peer",
        "human_approval_required",
        "one",
    );
    match store.hold_approval_atomic(&duplicate).unwrap() {
        HoldApprovalOutcome::Coalesced(a) => assert_eq!(a.id, "appr-1"),
        other => panic!("expected coalesced, got {other:?}"),
    }
    assert_eq!(store.count_pending_approvals_global().unwrap(), 1);

    for i in 2..=MAX_PENDING_APPROVALS_PER_PEER {
        let approval = sample_approval_text(
            &format!("appr-{i}"),
            "rel-1",
            "prg_peer",
            "human_approval_required",
            &format!("body {i}"),
        );
        assert!(matches!(
            store.hold_approval_atomic(&approval).unwrap(),
            HoldApprovalOutcome::Created(_)
        ));
    }
    let over = sample_approval_text(
        "appr-over",
        "rel-1",
        "prg_peer",
        "human_approval_required",
        "over",
    );
    assert_eq!(
        store.hold_approval_atomic(&over).unwrap(),
        HoldApprovalOutcome::LimitPerPeer
    );
    assert_eq!(
        store
            .count_pending_approvals_for_relationship("rel-1")
            .unwrap(),
        20
    );
}

#[test]
fn submission_attempts_are_relationship_and_window_scoped_and_bounded() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .upsert_relationship(&stored_relationship("rel-1", "prg_peer"))
        .unwrap();
    store
        .upsert_relationship(&stored_relationship("rel-2", "prg_peer2"))
        .unwrap();
    let now = 1_000_000u64;
    for i in 0..UNTRUSTED_SUBMISSION_MAX_PER_WINDOW {
        assert_eq!(
            store
                .record_submission_attempt("rel-1", "host_agent_mcp", now + i as u64)
                .unwrap(),
            SubmissionAttemptOutcome::Allowed {
                count_in_window: i + 1
            }
        );
    }
    assert_eq!(
        store
            .record_submission_attempt("rel-1", "host_agent_mcp", now + 100)
            .unwrap(),
        SubmissionAttemptOutcome::RateLimited
    );
    // Rate-limited attempts are not inserted and do not extend the lockout.
    assert_eq!(
        store
            .submission_attempts_in_window("rel-1", now + 100)
            .unwrap(),
        UNTRUSTED_SUBMISSION_MAX_PER_WINDOW
    );
    assert_eq!(
        store
            .record_submission_attempt("rel-2", "host_agent_mcp", now + 100)
            .unwrap(),
        SubmissionAttemptOutcome::Allowed { count_in_window: 1 }
    );
    assert_eq!(
        store
            .record_submission_attempt(
                "rel-1",
                "host_agent_mcp",
                now + UNTRUSTED_SUBMISSION_WINDOW_MS + 200
            )
            .unwrap(),
        SubmissionAttemptOutcome::Allowed { count_in_window: 1 }
    );
}

#[test]
fn idempotency_claim_reservation_replay_conflict_and_ttl() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .upsert_relationship(&stored_relationship("rel-1", "prg_peer"))
        .unwrap();
    let now = 5_000u64;
    let claim1 = match store
        .claim_idempotency("rel-1", "key-1", "sha256:abc", now)
        .unwrap()
    {
        IdempotencyClaimOutcome::Reserved { claim_id } => claim_id,
        other => panic!("expected reserved, got {other:?}"),
    };
    assert_eq!(
        store
            .claim_idempotency("rel-1", "key-1", "sha256:abc", now + 1)
            .unwrap(),
        IdempotencyClaimOutcome::InProgress
    );
    assert_eq!(
        store
            .claim_idempotency("rel-1", "key-1", "sha256:other", now + 1)
            .unwrap(),
        IdempotencyClaimOutcome::Conflict
    );
    assert!(
        store
            .complete_idempotency("rel-1", "key-1", &claim1, r#"{"status":"held"}"#, now + 2)
            .unwrap()
    );
    match store
        .claim_idempotency("rel-1", "key-1", "sha256:abc", now + 3)
        .unwrap()
    {
        IdempotencyClaimOutcome::Replay(record) => {
            assert_eq!(record.draft_hash, "sha256:abc");
            assert_eq!(record.outcome_json, r#"{"status":"held"}"#);
            assert_eq!(record.expires_at_ms, now + 2 + IDEMPOTENCY_TTL_MS);
        }
        other => panic!("expected replay, got {other:?}"),
    }

    // Reservation expires after the short in-flight window; a stale owner
    // cannot clobber the newer reservation.
    let stale_claim = match store
        .claim_idempotency("rel-1", "key-2", "sha256:def", now)
        .unwrap()
    {
        IdempotencyClaimOutcome::Reserved { claim_id } => claim_id,
        other => panic!("expected reserved, got {other:?}"),
    };
    let fresh_claim = match store
        .claim_idempotency(
            "rel-1",
            "key-2",
            "sha256:def",
            now + IDEMPOTENCY_RESERVATION_MS,
        )
        .unwrap()
    {
        IdempotencyClaimOutcome::Reserved { claim_id } => claim_id,
        other => panic!("expected reserved takeover after expiry, got {other:?}"),
    };
    assert!(
        !store
            .complete_idempotency("rel-1", "key-2", &stale_claim, "{}", now + 10)
            .unwrap()
    );
    assert!(
        !store
            .abort_idempotency("rel-1", "key-2", &stale_claim)
            .unwrap()
    );
    assert_eq!(
        store
            .claim_idempotency(
                "rel-1",
                "key-2",
                "sha256:def",
                now + IDEMPOTENCY_RESERVATION_MS + 1
            )
            .unwrap(),
        IdempotencyClaimOutcome::InProgress
    );
    assert!(
        store
            .abort_idempotency("rel-1", "key-2", &fresh_claim)
            .unwrap()
    );
    // Completed record expires after the full TTL.
    let later = now + 2 + IDEMPOTENCY_TTL_MS;
    assert!(matches!(
        store
            .claim_idempotency("rel-1", "key-1", "sha256:abc", later)
            .unwrap(),
        IdempotencyClaimOutcome::Reserved { .. }
    ));
    // Prune removes expired keys.
    let prune_claim = match store
        .claim_idempotency("rel-1", "key-2", "sha256:def", now)
        .unwrap()
    {
        IdempotencyClaimOutcome::Reserved { claim_id } => claim_id,
        other => panic!("expected reserved, got {other:?}"),
    };
    assert!(
        store
            .complete_idempotency("rel-1", "key-2", &prune_claim, "{}", now)
            .unwrap()
    );
    store
        .prune_idempotency(now + IDEMPOTENCY_TTL_MS + 10)
        .unwrap();
    assert!(
        store
            .get_idempotency("rel-1", "key-2", now)
            .unwrap()
            .is_none()
    );
}

#[test]
fn migration_normalizes_sending_and_keeps_oldest_active_hold() {
    let (_dir, path, original) = legacy_v8_ready_store();
    // Add an older `sending` legacy row for the same draft hash, with legacy
    // trigger/prose and stale claim columns. It must win over the pending row.
    {
        let conn = raw_conn(&path);
        let older = Approval {
            id: "appr-legacy-sending".to_string(),
            created_at_ms: 50,
            trigger: "reviewer_downgraded".to_string(),
            reason: Some("older model prose".to_string()),
            ..original.clone()
        };
        conn.execute(
            "INSERT INTO approvals (id, relationship_id, status, created_at_ms, resolved_at_ms, claimed_at_ms, claim_id, payload_json)
             VALUES (?1, ?2, 'sending', ?3, NULL, 60, 'stale-claim', ?4)",
            rusqlite::params![
                older.id,
                older.relationship_id,
                older.created_at_ms as i64,
                serde_json::to_string(&older).unwrap()
            ],
        )
        .unwrap();
    }
    let mut store = Store::open(&path).unwrap();
    assert_eq!(store.count_pending_approvals_global().unwrap(), 1);
    let kept = store.get_approval("appr-legacy-sending").unwrap().unwrap();
    assert_eq!(kept.status, ApprovalStatus::Pending);
    assert_eq!(kept.trigger, "human_approval_required");
    assert_eq!(kept.reason, None);
    kept.verify_integrity().unwrap();
    let dropped = store.get_approval("appr-legacy").unwrap().unwrap();
    assert_eq!(dropped.status, ApprovalStatus::Dropped);
    assert_eq!(dropped.reason, None);
    assert!(dropped.resolved_at_ms.is_some());
    // The normalized row has no stale claim and can be claimed normally.
    let claim = store
        .claim_approval("appr-legacy-sending", 10_000)
        .unwrap()
        .unwrap();
    assert!(
        store
            .approval_claim_matches("appr-legacy-sending", claim.claim_id())
            .unwrap()
    );
}

#[test]
fn hold_in_flight_is_not_coalesced_and_release_recovers() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .upsert_relationship(&stored_relationship("rel-1", "prg_peer"))
        .unwrap();
    let first = sample_approval_text(
        "appr-1",
        "rel-1",
        "prg_peer",
        "human_approval_required",
        "one",
    );
    assert!(matches!(
        store.hold_approval_atomic(&first).unwrap(),
        HoldApprovalOutcome::Created(_)
    ));
    let claim = store.claim_approval("appr-1", 1_000).unwrap().unwrap();
    let duplicate = sample_approval_text(
        "appr-dup",
        "rel-1",
        "prg_peer",
        "human_approval_required",
        "one",
    );
    assert_eq!(
        store.hold_approval_atomic(&duplicate).unwrap(),
        HoldApprovalOutcome::InFlight
    );
    assert_eq!(
        store
            .count_pending_approvals_for_relationship("rel-1")
            .unwrap(),
        1
    );
    // Releasing the claim returns it to pending without a unique conflict.
    assert!(store.release_approval("appr-1", claim.claim_id()).unwrap());
    assert_eq!(
        store.get_approval("appr-1").unwrap().unwrap().status,
        ApprovalStatus::Pending
    );
    match store.hold_approval_atomic(&duplicate).unwrap() {
        HoldApprovalOutcome::Coalesced(found) => assert_eq!(found.id, "appr-1"),
        other => panic!("expected coalesced after release, got {other:?}"),
    }
}

#[test]
fn epoch_mismatch_and_invalid_approval_writes_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("peergent.sqlite");
    let mut store = Store::open(&path).unwrap();
    store
        .upsert_relationship(&stored_relationship("rel-1", "prg_peer"))
        .unwrap();

    let mut bad_trigger = sample_approval_text(
        "appr-bad-trigger",
        "rel-1",
        "prg_peer",
        "human_approval_required",
        "a",
    );
    bad_trigger.trigger = "not_a_closed_trigger".to_string();
    assert!(matches!(
        store.create_approval(&bad_trigger),
        Err(StoreError::Corrupt(_))
    ));

    let mut bad_hash = sample_approval_text(
        "appr-bad-hash",
        "rel-1",
        "prg_peer",
        "human_approval_required",
        "b",
    );
    bad_hash.draft_hash = "sha256:not-the-draft".to_string();
    assert!(matches!(
        store.create_approval(&bad_hash),
        Err(StoreError::Corrupt(_))
    ));
    drop(store);

    {
        let conn = raw_conn(&path);
        conn.execute(
            "UPDATE policy_meta SET value = '6' WHERE key = 'policy_epoch'",
            [],
        )
        .unwrap();
    }
    assert!(matches!(Store::open(&path), Err(StoreError::Corrupt(_))));
    assert!(matches!(
        Store::open_read_only(&path),
        Err(StoreError::Corrupt(_))
    ));
}

#[test]
fn stale_now_rate_limit_counts_newer_concurrent_rows() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .upsert_relationship(&stored_relationship("rel-1", "prg_peer"))
        .unwrap();
    let base = 2_000_000u64;
    for i in 0..UNTRUSTED_SUBMISSION_MAX_PER_WINDOW {
        assert!(matches!(
            store
                .record_submission_attempt("rel-1", "host_agent_mcp", base + i as u64)
                .unwrap(),
            SubmissionAttemptOutcome::Allowed { .. }
        ));
    }
    // A concurrent caller sampled an earlier `now`; newer rows must still count.
    assert_eq!(
        store
            .record_submission_attempt("rel-1", "host_agent_mcp", base)
            .unwrap(),
        SubmissionAttemptOutcome::RateLimited
    );
    assert_eq!(
        store.submission_attempts_in_window("rel-1", base).unwrap(),
        UNTRUSTED_SUBMISSION_MAX_PER_WINDOW
    );
}

#[test]
fn rollback_restores_fixed_hold_reason_not_human_note() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .upsert_relationship(&stored_relationship("rel-1", "prg_peer"))
        .unwrap();
    let mut approval = sample_approval("appr-1", "rel-1", "prg_peer", "reviewer_ask");
    approval.reason = Some("Reviewer triage requires human approval.".to_string());
    store.create_approval(&approval).unwrap();
    let claim = store.claim_approval("appr-1", 1_000).unwrap().unwrap();
    let item = sample_outbox_item("appr-msg-1", "rel-1", "prg_peer");
    assert!(matches!(
        store
            .commit_queued_postbox_approval_with_reason(
                &item,
                "appr-1",
                claim.claim_id(),
                Some("HUMAN_SECRET_NOTE_DO_NOT_LEAK"),
                2_000,
            )
            .unwrap(),
        peergent_store::PostboxCommitOutcome::Committed { .. }
    ));
    assert!(
        store
            .rollback_queued_postbox_approval("appr-1", "appr-msg-1", true)
            .unwrap()
    );
    let restored = store.get_approval("appr-1").unwrap().unwrap();
    assert_eq!(restored.status, ApprovalStatus::Pending);
    assert_eq!(
        restored.reason.as_deref(),
        Some("Reviewer triage requires human approval.")
    );
}

#[test]
fn claiming_an_idempotency_key_prunes_expired_rows_globally() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .upsert_relationship(&stored_relationship("rel-1", "prg_peer"))
        .unwrap();
    let now = 10_000u64;
    let claim = match store
        .claim_idempotency("rel-1", "old", "sha256:a", now)
        .unwrap()
    {
        IdempotencyClaimOutcome::Reserved { claim_id } => claim_id,
        other => panic!("expected reserved, got {other:?}"),
    };
    assert!(
        store
            .complete_idempotency("rel-1", "old", &claim, "{}", now)
            .unwrap()
    );
    let later = now + IDEMPOTENCY_TTL_MS + 1;
    assert!(matches!(
        store
            .claim_idempotency("rel-1", "new", "sha256:b", later)
            .unwrap(),
        IdempotencyClaimOutcome::Reserved { .. }
    ));
    assert!(
        store
            .get_idempotency("rel-1", "old", now)
            .unwrap()
            .is_none()
    );
}

fn sample_outbox_item(id: &str, rel: &str, peer: &str) -> peergent_store::NewPostboxOutbox {
    let mut envelope = peergent_core::MessageEnvelope::new(
        rel,
        1,
        "conv",
        "prg_self",
        peer,
        1_000,
        peergent_core::MessageKind::Message,
        vec![text("hello postbox")],
    );
    envelope.id = id.to_string();
    peergent_store::NewPostboxOutbox {
        message_id: id.to_string(),
        relationship_id: rel.to_string(),
        generation: 1,
        routing_id: format!("route-{id}"),
        deposit_id: format!("deposit-{id}"),
        expires_at_ms: 999_999,
        record_json: format!("{{\"record\":\"{id}\"}}"),
        envelope,
        next_attempt_at_ms: 1_000,
        created_at_ms: 1_000,
    }
}

#[test]
fn approved_queued_outbox_blocks_competing_hold_during_deposit_window() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .upsert_relationship(&stored_relationship("rel-1", "prg_peer"))
        .unwrap();
    let approval = sample_approval_text(
        "appr-1",
        "rel-1",
        "prg_peer",
        "human_approval_required",
        "queued duplicate",
    );
    assert!(matches!(
        store.hold_approval_atomic(&approval).unwrap(),
        HoldApprovalOutcome::Created(_)
    ));
    let claim = store.claim_approval("appr-1", 1_000).unwrap().unwrap();
    let digest = {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"peergent/approval-message/v1\0");
        h.update(b"appr-1");
        format!("apmsg_{}", hex::encode(&h.finalize()[..16]))
    };
    let item = sample_outbox_item(&digest, "rel-1", "prg_peer");
    let committed = store
        .commit_queued_postbox_approval_with_reason(
            &item,
            "appr-1",
            claim.claim_id(),
            Some("ok"),
            2_000,
        )
        .unwrap();
    assert!(
        matches!(
            committed,
            peergent_store::PostboxCommitOutcome::Committed { .. }
        ),
        "unexpected commit outcome: {committed:?}"
    );
    let competing = sample_approval_text(
        "appr-2",
        "rel-1",
        "prg_peer",
        "human_approval_required",
        "queued duplicate",
    );
    assert_eq!(
        store.hold_approval_atomic(&competing).unwrap(),
        HoldApprovalOutcome::InFlight
    );
}
