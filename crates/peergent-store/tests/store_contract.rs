use std::sync::{Arc, Barrier};

use peergent_core::{
    Approval, ApprovalStatus, Capability, CoreError, Draft, EndpointDescriptor, MessageEnvelope,
    MessageKind, Part, Relationship, RelationshipMode, RelationshipState, Rule, RuleConstraints,
    RuleEffect, TrustPreset, draft_hash,
};
use peergent_store::{
    MAX_POSTBOX_OUTBOX_PER_RELATIONSHIP, MAX_POSTBOX_OUTBOX_TOTAL, MessageDirection,
    ModeUpdateOutcome, NewPostboxOutbox, PostboxCancelReason, PostboxCommitOutcome,
    PostboxCommitRejection, PostboxOutboxCounts, PostboxOutboxState, Store, StoreError,
    StoredEnvelope, StoredIdentity, StoredRelationship,
};

fn text(body: &str) -> Part {
    Part::Text {
        text: body.to_string(),
    }
}

fn stored_relationship(id: &str, peer: &str) -> StoredRelationship {
    StoredRelationship {
        relationship: Relationship::new(id, peer, "Peer", TrustPreset::Collaborator, 100),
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

fn sample_rule(id: &str, rel: &str, effect: RuleEffect) -> Rule {
    Rule {
        id: id.to_string(),
        relationship_id: rel.to_string(),
        effect,
        capabilities: vec![Capability::ChatSend],
        data_classes: vec!["message".to_string()],
        constraints: RuleConstraints::default(),
        text: "rule text".to_string(),
        source_quote_hash: None,
        created_at_ms: 100,
        expires_at_ms: None,
    }
}

fn sample_approval(id: &str, rel: &str, peer: &str) -> Approval {
    let draft = Draft::new(
        vec![text("Thursday works")],
        Capability::ChatSend,
        vec!["message".to_string()],
    );
    Approval {
        id: id.to_string(),
        relationship_id: rel.to_string(),
        peer_agent_id: peer.to_string(),
        draft_hash: draft_hash(rel, &draft),
        draft,
        trigger: "human_approval_required".to_string(),
        status: ApprovalStatus::Pending,
        reason: None,
        created_at_ms: 100,
        resolved_at_ms: None,
    }
}

#[test]
fn identity_roundtrip_and_replace() {
    let mut store = Store::open_in_memory().unwrap();
    assert!(store.get_identity().unwrap().is_none());
    let alice = StoredIdentity {
        agent_id: "prg_alice".to_string(),
        display_name: "Alice".to_string(),
        ed25519_pub: "ed".to_string(),
        x25519_pub: "x".to_string(),
        ml_dsa_pub: "dsa".to_string(),
        ml_kem_pub: "kem".to_string(),
        created_at_ms: 10,
        key_generation: 0,
    };
    store.set_identity(&alice).unwrap();
    assert_eq!(store.get_identity().unwrap().unwrap(), alice);

    let renamed = StoredIdentity {
        display_name: "Alice B".to_string(),
        ..alice.clone()
    };
    store.set_identity(&renamed).unwrap();
    let got = store.get_identity().unwrap().unwrap();
    assert_eq!(got.display_name, "Alice B");
    assert_eq!(got.agent_id, "prg_alice");
}

#[test]
fn relationship_upsert_lookup_and_state_update() {
    let mut store = Store::open_in_memory().unwrap();
    let mut sr = stored_relationship("rel-1", "prg_bob");
    store.upsert_relationship(&sr).unwrap();
    assert_eq!(store.get_relationship("rel-1").unwrap().unwrap(), sr);
    assert_eq!(
        store
            .get_relationship_by_agent("prg_bob")
            .unwrap()
            .unwrap()
            .relationship
            .id,
        "rel-1"
    );
    assert!(store.get_relationship("missing").unwrap().is_none());
    assert!(
        store
            .get_relationship_by_agent("prg_nobody")
            .unwrap()
            .is_none()
    );

    sr.relationship
        .transition(RelationshipState::Accepted, 200)
        .unwrap();
    sr.peer_endpoints = vec![
        EndpointDescriptor::tcp("127.0.0.1:7001"),
        EndpointDescriptor::iroh(
            "A".repeat(43),
            Some("https://relay.example.com".to_string()),
            vec!["192.0.2.10:4433".to_string()],
        ),
    ];
    store.upsert_relationship(&sr).unwrap();
    let got = store.get_relationship("rel-1").unwrap().unwrap();
    assert_eq!(got.relationship.state, RelationshipState::Accepted);
    assert_eq!(got.relationship.revision, 2);
    assert_eq!(got.peer_endpoints, sr.peer_endpoints);
    assert_eq!(got.primary_tcp_addr(), Some("127.0.0.1:7001"));
    assert_eq!(store.list_relationships().unwrap().len(), 1);
}

#[test]
fn invite_consumption_is_single_use_and_expires() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .create_invite_record("rel-1", "secret-hash", 1_000, 5_000)
        .unwrap();
    assert!(!store.consume_invite("rel-1", "wrong-hash", 1_500).unwrap());
    assert!(!store.consume_invite("rel-1", "secret-hash", 5_000).unwrap());
    assert!(!store.consume_invite("rel-1", "secret-hash", 6_000).unwrap());
    assert!(store.consume_invite("rel-1", "secret-hash", 2_000).unwrap());
    assert!(!store.consume_invite("rel-1", "secret-hash", 2_001).unwrap());
    let invite = store.get_invite("rel-1").unwrap().unwrap();
    assert_eq!(invite.consumed_at_ms, Some(2_000));
    assert_eq!(invite.secret_hash, "secret-hash");
    assert!(store.get_invite("missing").unwrap().is_none());
    assert!(store.create_invite_record("rel-1", "other", 1, 2).is_err());
}

#[test]
fn concurrent_invite_consumption_has_exactly_one_winner() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("peergent.sqlite");
    {
        let mut store = Store::open(&path).unwrap();
        store
            .create_invite_record("rel-race", "hash-race", 1_000, 50_000)
            .unwrap();
    }
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let path = path.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let mut store = Store::open(&path).unwrap();
            barrier.wait();
            store
                .consume_invite("rel-race", "hash-race", 2_000)
                .unwrap()
        }));
    }
    let wins: usize = handles
        .into_iter()
        .map(|handle| usize::from(handle.join().unwrap()))
        .sum();
    assert_eq!(wins, 1);
}

#[test]
fn rules_crud_and_relationship_foreign_key() {
    let mut store = Store::open_in_memory().unwrap();
    let sr = stored_relationship("rel-1", "prg_bob");
    store.upsert_relationship(&sr).unwrap();

    let mut rule = sample_rule("rule-1", "rel-1", RuleEffect::Allow);
    store.upsert_rule(&rule).unwrap();
    assert_eq!(store.list_rules("rel-1").unwrap(), vec![rule.clone()]);

    rule.text = "updated".to_string();
    store.upsert_rule(&rule).unwrap();
    let rules = store.list_rules("rel-1").unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].text, "updated");

    assert!(
        store
            .upsert_rule(&sample_rule(
                "rule-orphan",
                "rel-missing",
                RuleEffect::Allow
            ))
            .is_err()
    );
    assert!(store.delete_rule("rule-1").unwrap());
    assert!(!store.delete_rule("rule-1").unwrap());
    assert!(store.list_rules("rel-1").unwrap().is_empty());
}

#[test]
fn messages_dedupe_and_preserve_order() {
    let mut store = Store::open_in_memory().unwrap();
    let sr = stored_relationship("rel-1", "prg_bob");
    store.upsert_relationship(&sr).unwrap();

    let mut env1 = MessageEnvelope::new(
        "rel-1",
        1,
        "conv-1",
        "prg_alice",
        "prg_bob",
        1_000,
        MessageKind::Message,
        vec![text("first")],
    );
    env1.id = "m-1".to_string();
    let mut env2 = MessageEnvelope::new(
        "rel-1",
        1,
        "conv-1",
        "prg_alice",
        "prg_bob",
        2_000,
        MessageKind::Message,
        vec![text("second")],
    );
    env2.id = "m-2".to_string();
    let mut env3 = MessageEnvelope::new(
        "rel-1",
        1,
        "conv-1",
        "prg_bob",
        "prg_alice",
        3_000,
        MessageKind::Message,
        vec![text("third")],
    );
    env3.id = "m-3".to_string();

    assert!(
        store
            .insert_message("rel-1", MessageDirection::Outbound, &env1, 1_000)
            .unwrap()
    );
    assert!(
        !store
            .insert_message("rel-1", MessageDirection::Outbound, &env1, 1_001)
            .unwrap()
    );
    assert!(
        store
            .insert_message("rel-1", MessageDirection::Inbound, &env2, 2_000)
            .unwrap()
    );
    assert!(
        store
            .insert_message("rel-1", MessageDirection::Inbound, &env3, 3_000)
            .unwrap()
    );
    let mut orphan = env3.clone();
    orphan.id = "m-orphan".to_string();
    assert!(
        store
            .insert_message("rel-missing", MessageDirection::Inbound, &orphan, 3_000)
            .is_err()
    );

    let msgs = store.list_messages("rel-1").unwrap();
    assert_eq!(msgs.len(), 3);
    assert_eq!(msgs[0].envelope.id(), "m-1");
    assert_eq!(msgs[0].direction, MessageDirection::Outbound);
    assert_eq!(msgs[1].envelope.id(), "m-2");
    assert_eq!(msgs[2].envelope.id(), "m-3");
    assert_eq!(
        store.get_message("m-2").unwrap().unwrap().envelope,
        StoredEnvelope::V3(env2)
    );
    assert!(store.get_message("missing").unwrap().is_none());
}

#[test]
fn approvals_claim_finish_and_release_once() {
    let mut store = Store::open_in_memory().unwrap();
    let sr = stored_relationship("rel-1", "prg_bob");
    store.upsert_relationship(&sr).unwrap();

    let approval = sample_approval("appr-1", "rel-1", "prg_bob");
    approval.verify_integrity().unwrap();
    store.create_approval(&approval).unwrap();
    assert_eq!(store.get_approval("appr-1").unwrap().unwrap(), approval);
    assert_eq!(
        store
            .list_approvals(Some(ApprovalStatus::Pending))
            .unwrap()
            .len(),
        1
    );
    assert!(
        store
            .list_approvals(Some(ApprovalStatus::Approved))
            .unwrap()
            .is_empty()
    );

    let claim1 = store.claim_approval("appr-1", 2_000).unwrap().unwrap();
    assert!(store.claim_approval("appr-1", 2_001).unwrap().is_none());
    assert!(
        store
            .list_approvals(Some(ApprovalStatus::Pending))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store.get_approval("appr-1").unwrap().unwrap().status,
        ApprovalStatus::Sending
    );
    assert!(
        store
            .approval_claim_matches("appr-1", claim1.claim_id())
            .unwrap()
    );

    // A caller without the fencing token cannot release or finish the claim.
    assert!(!store.release_approval("appr-1", "wrong-claim").unwrap());
    assert!(
        !store
            .finish_approval("appr-1", "wrong-claim", ApprovalStatus::Denied, None, 2_050)
            .unwrap()
    );

    // Releasing with the right token makes it pending again (delivery failed).
    assert!(store.release_approval("appr-1", claim1.claim_id()).unwrap());
    assert!(!store.release_approval("appr-1", claim1.claim_id()).unwrap());
    assert_eq!(
        store.get_approval("appr-1").unwrap().unwrap().status,
        ApprovalStatus::Pending
    );

    let claim2 = store.claim_approval("appr-1", 2_100).unwrap().unwrap();
    assert!(
        store
            .finish_approval(
                "appr-1",
                claim2.claim_id(),
                ApprovalStatus::Approved,
                Some("ok"),
                2_200
            )
            .unwrap()
    );
    assert!(
        !store
            .finish_approval(
                "appr-1",
                claim2.claim_id(),
                ApprovalStatus::Denied,
                None,
                2_300
            )
            .unwrap()
    );
    assert!(store.claim_approval("appr-1", 2_400).unwrap().is_none());
    let finished = store.get_approval("appr-1").unwrap().unwrap();
    assert_eq!(finished.status, ApprovalStatus::Approved);
    assert_eq!(finished.reason.as_deref(), Some("ok"));
    assert_eq!(finished.resolved_at_ms, Some(2_200));
    assert!(
        store
            .list_approvals(Some(ApprovalStatus::Pending))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store
            .list_approvals(Some(ApprovalStatus::Approved))
            .unwrap()
            .len(),
        1
    );

    let second = sample_approval("appr-2", "rel-1", "prg_bob");
    store.create_approval(&second).unwrap();
    assert!(
        !store
            .finish_approval("appr-2", "any", ApprovalStatus::Denied, None, 2_500)
            .unwrap()
    );
    assert!(store.claim_approval("missing", 2_500).unwrap().is_none());

    // In-memory stores (no cross-process file lock) recover only stale claims.
    let claim3 = store.claim_approval("appr-2", 2_600).unwrap().unwrap();
    assert_eq!(store.recover_stale_approvals(2_650, 100).unwrap(), 0);
    assert_eq!(
        store.get_approval("appr-2").unwrap().unwrap().status,
        ApprovalStatus::Sending
    );
    assert!(
        store
            .approval_claim_matches("appr-2", claim3.claim_id())
            .unwrap()
    );
    assert_eq!(store.recover_stale_approvals(2_700, 100).unwrap(), 1);
    assert_eq!(
        store.get_approval("appr-2").unwrap().unwrap().status,
        ApprovalStatus::Pending
    );
    // The recovered claim's fencing token is dead: it can no longer finish or
    // release a newer claim on the same approval.
    let claim4 = store.claim_approval("appr-2", 2_800).unwrap().unwrap();
    assert!(
        !store
            .finish_approval(
                "appr-2",
                claim3.claim_id(),
                ApprovalStatus::Denied,
                None,
                2_850
            )
            .unwrap()
    );
    assert!(!store.release_approval("appr-2", claim3.claim_id()).unwrap());
    assert_eq!(
        store.get_approval("appr-2").unwrap().unwrap().status,
        ApprovalStatus::Sending
    );
    assert!(
        store
            .approval_claim_matches("appr-2", claim4.claim_id())
            .unwrap()
    );

    assert!(
        store
            .create_approval(&sample_approval("appr-orphan", "rel-missing", "prg_bob"))
            .is_err()
    );
}

#[test]
fn concurrent_claim_has_exactly_one_winner() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("claims.sqlite");
    {
        let mut store = Store::open(&path).unwrap();
        store
            .upsert_relationship(&stored_relationship("rel-1", "prg_bob"))
            .unwrap();
        store
            .create_approval(&sample_approval("appr-race", "rel-1", "prg_bob"))
            .unwrap();
    }
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let path = path.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let mut store = Store::open(&path).unwrap();
            barrier.wait();
            store.claim_approval("appr-race", 2_000).unwrap().is_some()
        }));
    }
    let wins: usize = handles
        .into_iter()
        .map(|handle| usize::from(handle.join().unwrap()))
        .sum();
    assert_eq!(wins, 1);
}

#[test]
fn audit_chain_is_tamper_evident() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.sqlite");
    let mut store = Store::open(&path).unwrap();

    let e1 = store.append_audit("alice", "init", "{}", 100).unwrap();
    let e2 = store
        .append_audit("alice", "rule_set", "{\"rule\":\"r1\"}", 200)
        .unwrap();
    let e3 = store
        .append_audit("alice", "draft_held", "{\"approval\":\"a1\"}", 300)
        .unwrap();
    assert_eq!(e1.seq, 1);
    assert_eq!(e2.seq, 2);
    assert_eq!(e3.seq, 3);
    assert_eq!(e1.prev_hash, "0".repeat(64));
    assert_eq!(e2.prev_hash, e1.hash);
    assert_eq!(e3.prev_hash, e2.hash);
    assert_ne!(e1.hash, e2.hash);
    assert_eq!(store.verify_audit_chain().unwrap(), 3);
    assert_eq!(store.list_audit().unwrap().len(), 3);

    // Tamper with a row directly through SQLite.
    let raw = rusqlite::Connection::open(&path).unwrap();
    raw.execute(
        "UPDATE audit_log SET detail_json = '{\"tampered\":true}' WHERE seq = 2",
        [],
    )
    .unwrap();
    drop(raw);
    assert!(store.verify_audit_chain().is_err());
}

#[test]
fn v1_database_migrates_atomically_and_recovers_legacy_rows() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("peergent.sqlite");
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE identity (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                agent_id TEXT NOT NULL, display_name TEXT NOT NULL,
                ed25519_pub TEXT NOT NULL, x25519_pub TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL
             );
             CREATE TABLE relationships (
                id TEXT PRIMARY KEY, peer_agent_id TEXT NOT NULL,
                peer_display_name TEXT NOT NULL, peer_ed25519_pub TEXT NOT NULL,
                peer_x25519_pub TEXT NOT NULL, peer_listen_addr TEXT,
                preset TEXT NOT NULL, state TEXT NOT NULL, space_only INTEGER NOT NULL,
                generation INTEGER NOT NULL, revision INTEGER NOT NULL,
                started_at_ms INTEGER NOT NULL, created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL
             );
             CREATE INDEX idx_relationships_peer ON relationships(peer_agent_id);
             CREATE TABLE invites (
                id TEXT PRIMARY KEY, secret_hash TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL,
                consumed_at_ms INTEGER
             );
             CREATE TABLE messages (
                id TEXT PRIMARY KEY,
                relationship_id TEXT NOT NULL REFERENCES relationships(id),
                direction TEXT NOT NULL, envelope_json TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL
             );
             CREATE TABLE rules (
                id TEXT PRIMARY KEY,
                relationship_id TEXT NOT NULL REFERENCES relationships(id),
                rule_json TEXT NOT NULL, created_at_ms INTEGER NOT NULL
             );
             CREATE TABLE approvals (
                id TEXT PRIMARY KEY,
                relationship_id TEXT NOT NULL REFERENCES relationships(id),
                status TEXT NOT NULL, created_at_ms INTEGER NOT NULL,
                resolved_at_ms INTEGER, payload_json TEXT NOT NULL
             );
             CREATE TABLE audit_log (
                seq INTEGER PRIMARY KEY AUTOINCREMENT, ts_ms INTEGER NOT NULL,
                actor TEXT NOT NULL, event TEXT NOT NULL, detail_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL, hash TEXT NOT NULL
             );
             PRAGMA user_version = 1;",
        )
        .unwrap();
        let rel = |id: &str, updated: u64| {
            format!(
                "('{id}', 'prg_bob', 'Bob', 'ed', 'x', '127.0.0.1:1', 'collaborator', 'active',
                  0, 1, 1, 100, {updated}, {updated})"
            )
        };
        conn.execute_batch(&format!(
            "INSERT INTO relationships VALUES {};
             INSERT INTO relationships VALUES {};",
            rel("rel-old", 100),
            rel("rel-new", 200)
        ))
        .unwrap();
        let mut approval = sample_approval("appr-legacy", "rel-new", "prg_bob");
        approval.status = ApprovalStatus::Sending;
        conn.execute(
            "INSERT INTO approvals (id, relationship_id, status, created_at_ms, resolved_at_ms, payload_json)
             VALUES ('appr-legacy', 'rel-new', 'sending', 100, NULL, ?1)",
            [serde_json::to_string(&approval).unwrap()],
        )
        .unwrap();
    }

    // Opening the migrated database twice must succeed (no duplicate column).
    drop(Store::open(&path).unwrap());
    let mut store = Store::open(&path).unwrap();

    // Older duplicate live relationship was revoked; the newest stays active.
    let rels = store.list_relationships().unwrap();
    let old = rels
        .iter()
        .find(|r| r.relationship.id == "rel-old")
        .unwrap();
    let new = rels
        .iter()
        .find(|r| r.relationship.id == "rel-new")
        .unwrap();
    assert_eq!(old.relationship.state, RelationshipState::Revoked);
    assert_eq!(new.relationship.state, RelationshipState::Active);
    assert_eq!(new.relationship.mode, RelationshipMode::Mediated);
    assert_eq!(old.relationship.mode, RelationshipMode::Mediated);
    // Legacy listen_addr was backfilled as a TCP endpoint descriptor.
    assert_eq!(
        new.peer_endpoints,
        vec![EndpointDescriptor::tcp("127.0.0.1:1")]
    );
    assert_eq!(
        old.peer_endpoints,
        vec![EndpointDescriptor::tcp("127.0.0.1:1")]
    );

    // The database now enforces one live relationship per peer.
    let duplicate = stored_relationship("rel-dup", "prg_bob");
    assert!(store.upsert_relationship(&duplicate).is_err());
    let superseding = stored_relationship("rel-dup", "prg_bob");
    let (superseded, cancelled_jobs) = store
        .upsert_relationship_superseding(&superseding, 300)
        .unwrap();
    assert_eq!(superseded, vec!["rel-new".to_string()]);
    assert!(cancelled_jobs.is_empty());
    let rels = store.list_relationships().unwrap();
    assert_eq!(
        rels.iter()
            .filter(|r| !matches!(
                r.relationship.state,
                RelationshipState::Revoked | RelationshipState::Expired
            ))
            .count(),
        1
    );
    assert_eq!(
        rels.iter()
            .find(|r| r.relationship.id == "rel-dup")
            .unwrap()
            .relationship
            .state,
        RelationshipState::Pending
    );
    assert_eq!(
        rels.iter()
            .find(|r| r.relationship.id == "rel-new")
            .unwrap()
            .relationship
            .state,
        RelationshipState::Revoked
    );

    // Legacy in-flight approval (sending with no live resolver) is normalized
    // to pending by the v8->v9 migration, so no extra recovery is needed.
    assert_eq!(
        store.get_approval("appr-legacy").unwrap().unwrap().status,
        ApprovalStatus::Pending
    );
    assert_eq!(store.recover_stale_approvals(1_000, 120_000).unwrap(), 0);
    let claim = store.claim_approval("appr-legacy", 2_000).unwrap().unwrap();
    assert!(
        store
            .approval_claim_matches("appr-legacy", claim.claim_id())
            .unwrap()
    );
}

#[test]
fn relationship_supersede_and_revoke_are_transactional() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .upsert_relationship(&stored_relationship("rel-1", "prg_bob"))
        .unwrap();
    let (other, cancelled) = store
        .upsert_relationship_superseding(&stored_relationship("rel-2", "prg_bob"), 200)
        .unwrap();
    assert_eq!(other, vec!["rel-1".to_string()]);
    assert!(cancelled.is_empty());
    // Idempotent upsert of the current relationship does not revoke itself.
    let (again, cancelled) = store
        .upsert_relationship_superseding(&stored_relationship("rel-2", "prg_bob"), 300)
        .unwrap();
    assert!(again.is_empty());
    assert!(cancelled.is_empty());
    // Another peer is unaffected.
    store
        .upsert_relationship(&stored_relationship("rel-c", "prg_carol"))
        .unwrap();

    let (newest, revoked, cancelled_jobs) =
        store.revoke_relationships_for_peer("prg_bob", 400).unwrap();
    assert_eq!(revoked, 1);
    assert!(cancelled_jobs.is_empty());
    let newest = newest.unwrap();
    assert_eq!(newest.relationship.id, "rel-2");
    assert_eq!(newest.relationship.state, RelationshipState::Revoked);
    // Idempotent revoke reports zero newly revoked rows.
    let (newest, revoked, cancelled_jobs) =
        store.revoke_relationships_for_peer("prg_bob", 500).unwrap();
    assert_eq!(revoked, 0);
    assert!(cancelled_jobs.is_empty());
    assert_eq!(newest.unwrap().relationship.id, "rel-2");
    let carol = store
        .list_relationships()
        .unwrap()
        .into_iter()
        .find(|r| r.relationship.id == "rel-c")
        .unwrap();
    assert_eq!(carol.relationship.state, RelationshipState::Pending);
}

#[test]
fn v2_database_migrates_to_v4_with_endpoint_backfill_and_mediated_default() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("peergent-v2.sqlite");
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE identity (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                agent_id TEXT NOT NULL, display_name TEXT NOT NULL,
                ed25519_pub TEXT NOT NULL, x25519_pub TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL
             );
             CREATE TABLE relationships (
                id TEXT PRIMARY KEY, peer_agent_id TEXT NOT NULL,
                peer_display_name TEXT NOT NULL, peer_ed25519_pub TEXT NOT NULL,
                peer_x25519_pub TEXT NOT NULL, peer_listen_addr TEXT,
                preset TEXT NOT NULL, state TEXT NOT NULL, space_only INTEGER NOT NULL,
                generation INTEGER NOT NULL, revision INTEGER NOT NULL,
                started_at_ms INTEGER NOT NULL, created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL
             );
             CREATE INDEX idx_relationships_peer ON relationships(peer_agent_id);
             CREATE UNIQUE INDEX idx_relationships_one_live_peer
                ON relationships(peer_agent_id)
                WHERE state NOT IN ('revoked', 'expired');
             CREATE TABLE invites (
                id TEXT PRIMARY KEY, secret_hash TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL,
                consumed_at_ms INTEGER
             );
             CREATE TABLE messages (
                id TEXT PRIMARY KEY,
                relationship_id TEXT NOT NULL REFERENCES relationships(id),
                direction TEXT NOT NULL, envelope_json TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL
             );
             CREATE TABLE rules (
                id TEXT PRIMARY KEY,
                relationship_id TEXT NOT NULL REFERENCES relationships(id),
                rule_json TEXT NOT NULL, created_at_ms INTEGER NOT NULL
             );
             CREATE TABLE approvals (
                id TEXT PRIMARY KEY,
                relationship_id TEXT NOT NULL REFERENCES relationships(id),
                status TEXT NOT NULL, created_at_ms INTEGER NOT NULL,
                resolved_at_ms INTEGER, claimed_at_ms INTEGER, claim_id TEXT,
                payload_json TEXT NOT NULL
             );
             CREATE TABLE audit_log (
                seq INTEGER PRIMARY KEY AUTOINCREMENT, ts_ms INTEGER NOT NULL,
                actor TEXT NOT NULL, event TEXT NOT NULL, detail_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL, hash TEXT NOT NULL
             );
             INSERT INTO relationships VALUES
                ('rel-v2', 'prg_bob', 'Bob', 'ed', 'x', '192.0.2.7:7777',
                 'collaborator', 'active', 0, 1, 1, 100, 100, 100);
             INSERT INTO relationships VALUES
                ('rel-noaddr', 'prg_carol', 'Carol', 'ed2', 'x2', NULL,
                 'collaborator', 'revoked', 0, 1, 1, 100, 100, 100);
             INSERT INTO relationships VALUES
                ('rel-wildcard', 'prg_dave', 'Dave', 'ed3', 'x3', '0.0.0.0:7070',
                 'collaborator', 'revoked', 0, 1, 1, 100, 100, 100);
             INSERT INTO relationships VALUES
                ('rel-zero-port', 'prg_erin', 'Erin', 'ed4', 'x4', 'x:0',
                 'collaborator', 'revoked', 0, 1, 1, 100, 100, 100);
             PRAGMA user_version = 2;",
        )
        .unwrap();
        let long_addr = format!("127.0.0.1:{}", "9".repeat(300));
        conn.execute(
            "INSERT INTO relationships VALUES
                ('rel-long', 'prg_frank', 'Frank', 'ed5', 'x5', ?1,
                 'collaborator', 'revoked', 0, 1, 1, 100, 100, 100)",
            [long_addr],
        )
        .unwrap();
    }

    let store = Store::open(&path).unwrap();
    let rels = store.list_relationships().unwrap();
    let bob = rels.iter().find(|r| r.relationship.id == "rel-v2").unwrap();
    assert_eq!(bob.relationship.mode, RelationshipMode::Mediated);
    assert_eq!(
        bob.peer_endpoints,
        vec![EndpointDescriptor::tcp("192.0.2.7:7777")]
    );
    let carol = rels
        .iter()
        .find(|r| r.relationship.id == "rel-noaddr")
        .unwrap();
    assert!(carol.peer_endpoints.is_empty());
    // Invalid legacy listen_addr values are not copied into unreadable
    // descriptors: the rows stay readable with an empty endpoint list.
    for id in ["rel-wildcard", "rel-zero-port", "rel-long"] {
        let rel = rels
            .iter()
            .find(|r| r.relationship.id == id)
            .unwrap_or_else(|| panic!("migrated row {id} must be readable"));
        assert!(
            rel.peer_endpoints.is_empty(),
            "{id} invalid legacy address must not be backfilled: {:?}",
            rel.peer_endpoints
        );
    }
    drop(store);
    // Idempotent: reopening the migrated store must not fail.
    let reopened = Store::open(&path).unwrap();
    assert_eq!(reopened.list_relationships().unwrap().len(), 5);
}

#[test]
fn relationship_mode_roundtrips_and_updates_transactionally() {
    let mut store = Store::open_in_memory().unwrap();
    let mut sr = stored_relationship("rel-1", "prg_bob");
    assert_eq!(sr.relationship.mode, RelationshipMode::Mediated);
    store.upsert_relationship(&sr).unwrap();

    let changed = store
        .set_relationship_mode("prg_bob", RelationshipMode::Direct, 500)
        .unwrap();
    match changed {
        ModeUpdateOutcome::Changed {
            relationship,
            previous,
        } => {
            assert_eq!(previous, RelationshipMode::Mediated);
            assert_eq!(relationship.relationship.mode, RelationshipMode::Direct);
            assert_eq!(relationship.relationship.revision, 2);
            assert_eq!(relationship.relationship.updated_at_ms, 500);
            assert_eq!(relationship.relationship.preset, TrustPreset::Collaborator);
        }
        other => panic!("expected Changed, got {other:?}"),
    }
    assert_eq!(
        store
            .get_relationship("rel-1")
            .unwrap()
            .unwrap()
            .relationship
            .mode,
        RelationshipMode::Direct
    );

    // Idempotent: same mode does not bump revision or updated_at.
    let unchanged = store
        .set_relationship_mode("prg_bob", RelationshipMode::Direct, 600)
        .unwrap();
    match unchanged {
        ModeUpdateOutcome::Unchanged(rel) => {
            assert_eq!(rel.relationship.revision, 2);
            assert_eq!(rel.relationship.updated_at_ms, 500);
        }
        other => panic!("expected Unchanged, got {other:?}"),
    }

    // Unknown peer.
    assert!(matches!(
        store
            .set_relationship_mode("prg_nobody", RelationshipMode::Direct, 700)
            .unwrap(),
        ModeUpdateOutcome::NotFound
    ));

    // Upserting the row preserves explicit mode.
    sr.relationship.mode = RelationshipMode::Direct;
    store.upsert_relationship(&sr).unwrap();
    assert_eq!(
        store
            .get_relationship("rel-1")
            .unwrap()
            .unwrap()
            .relationship
            .mode,
        RelationshipMode::Direct
    );

    // Revoked relationships reject mode changes.
    store.revoke_relationships_for_peer("prg_bob", 800).unwrap();
    match store
        .set_relationship_mode("prg_bob", RelationshipMode::Mediated, 900)
        .unwrap()
    {
        ModeUpdateOutcome::Inactive(rel) => {
            assert_eq!(rel.relationship.state, RelationshipState::Revoked);
            assert_eq!(rel.relationship.mode, RelationshipMode::Direct);
        }
        other => panic!("expected Inactive, got {other:?}"),
    }

    // Expired relationships reject mode changes too.
    let mut expired_sr = stored_relationship("rel-exp", "prg_dave");
    expired_sr
        .relationship
        .transition(RelationshipState::Expired, 100)
        .unwrap();
    store.upsert_relationship(&expired_sr).unwrap();
    match store
        .set_relationship_mode("prg_dave", RelationshipMode::Direct, 1_000)
        .unwrap()
    {
        ModeUpdateOutcome::Inactive(rel) => {
            assert_eq!(rel.relationship.state, RelationshipState::Expired);
            assert_eq!(rel.relationship.mode, RelationshipMode::Mediated);
        }
        other => panic!("expected Inactive, got {other:?}"),
    }
}

#[test]
fn corrupt_relationship_mode_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("peergent-corrupt-mode.sqlite");
    {
        let mut store = Store::open(&path).unwrap();
        store
            .upsert_relationship(&stored_relationship("rel-1", "prg_bob"))
            .unwrap();
    }
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute(
            "UPDATE relationships SET mode = 'bogus' WHERE id = 'rel-1'",
            [],
        )
        .unwrap();
    }
    let store = Store::open(&path).unwrap();
    let err = store.get_relationship("rel-1").unwrap_err();
    assert!(
        matches!(err, StoreError::Core(CoreError::InvalidMode(_))),
        "unexpected error: {err:?}"
    );
}

#[test]
fn v3_database_migrates_to_v4_with_mediated_default() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("peergent-v3.sqlite");
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE identity (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                agent_id TEXT NOT NULL, display_name TEXT NOT NULL,
                ed25519_pub TEXT NOT NULL, x25519_pub TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL
             );
             CREATE TABLE relationships (
                id TEXT PRIMARY KEY, peer_agent_id TEXT NOT NULL,
                peer_display_name TEXT NOT NULL, peer_ed25519_pub TEXT NOT NULL,
                peer_x25519_pub TEXT NOT NULL,
                peer_endpoints_json TEXT NOT NULL DEFAULT '[]',
                preset TEXT NOT NULL, state TEXT NOT NULL, space_only INTEGER NOT NULL,
                generation INTEGER NOT NULL, revision INTEGER NOT NULL,
                started_at_ms INTEGER NOT NULL, created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL
             );
             CREATE INDEX idx_relationships_peer ON relationships(peer_agent_id);
             CREATE UNIQUE INDEX idx_relationships_one_live_peer
                ON relationships(peer_agent_id)
                WHERE state NOT IN ('revoked', 'expired');
             CREATE TABLE invites (
                id TEXT PRIMARY KEY, secret_hash TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL,
                consumed_at_ms INTEGER
             );
             CREATE TABLE messages (
                id TEXT PRIMARY KEY,
                relationship_id TEXT NOT NULL REFERENCES relationships(id),
                direction TEXT NOT NULL, envelope_json TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL
             );
             CREATE TABLE rules (
                id TEXT PRIMARY KEY,
                relationship_id TEXT NOT NULL REFERENCES relationships(id),
                rule_json TEXT NOT NULL, created_at_ms INTEGER NOT NULL
             );
             CREATE TABLE approvals (
                id TEXT PRIMARY KEY,
                relationship_id TEXT NOT NULL REFERENCES relationships(id),
                status TEXT NOT NULL, created_at_ms INTEGER NOT NULL,
                resolved_at_ms INTEGER, claimed_at_ms INTEGER, claim_id TEXT,
                payload_json TEXT NOT NULL
             );
             CREATE TABLE audit_log (
                seq INTEGER PRIMARY KEY AUTOINCREMENT, ts_ms INTEGER NOT NULL,
                actor TEXT NOT NULL, event TEXT NOT NULL, detail_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL, hash TEXT NOT NULL
             );
             INSERT INTO relationships VALUES
                ('rel-active', 'prg_bob', 'Bob', 'ed', 'x',
                 '[{\"transport\":\"tcp\",\"addr\":\"192.0.2.7:7777\"}]',
                 'collaborator', 'active', 0, 1, 3, 100, 100, 100);
             INSERT INTO relationships VALUES
                ('rel-revoked', 'prg_carol', 'Carol', 'ed2', 'x2', '[]',
                 'restricted', 'revoked', 0, 1, 2, 100, 100, 100);
             PRAGMA user_version = 3;",
        )
        .unwrap();
    }

    let mut store = Store::open(&path).unwrap();
    let rels = store.list_relationships().unwrap();
    let active = rels
        .iter()
        .find(|r| r.relationship.id == "rel-active")
        .unwrap();
    assert_eq!(active.relationship.mode, RelationshipMode::Mediated);
    assert_eq!(active.relationship.state, RelationshipState::Active);
    assert_eq!(active.relationship.revision, 3);
    assert_eq!(
        active.peer_endpoints,
        vec![EndpointDescriptor::tcp("192.0.2.7:7777")]
    );
    let revoked = rels
        .iter()
        .find(|r| r.relationship.id == "rel-revoked")
        .unwrap();
    assert_eq!(revoked.relationship.mode, RelationshipMode::Mediated);
    assert_eq!(revoked.relationship.state, RelationshipState::Revoked);

    // Changing an active migrated row to direct works and survives reopen.
    assert!(matches!(
        store
            .set_relationship_mode("prg_bob", RelationshipMode::Direct, 200)
            .unwrap(),
        ModeUpdateOutcome::Changed { .. }
    ));
    drop(store);
    let reopened = Store::open(&path).unwrap();
    assert_eq!(
        reopened
            .get_relationship("rel-active")
            .unwrap()
            .unwrap()
            .relationship
            .mode,
        RelationshipMode::Direct
    );
}

// ----- Postbox outbox (schema v5) -----

fn active_relationship(id: &str, peer: &str) -> StoredRelationship {
    let mut sr = stored_relationship(id, peer);
    sr.relationship
        .transition(RelationshipState::Accepted, 150)
        .unwrap();
    sr.relationship
        .transition(RelationshipState::Connecting, 160)
        .unwrap();
    sr.relationship
        .transition(RelationshipState::Active, 170)
        .unwrap();
    sr
}

fn save_relationship_state(
    store: &mut Store,
    id: &str,
    update: impl FnOnce(&mut StoredRelationship),
) {
    let mut sr = store.get_relationship(id).unwrap().unwrap();
    update(&mut sr);
    store.upsert_relationship(&sr).unwrap();
}

fn outbox_item(id: &str, rel: &str, generation: u64, to: &str) -> NewPostboxOutbox {
    let mut envelope = MessageEnvelope::new(
        rel,
        generation,
        "conv-1",
        "prg_alice",
        to,
        1_000,
        MessageKind::Message,
        vec![text("hello postbox")],
    );
    envelope.id = id.to_string();
    NewPostboxOutbox {
        message_id: id.to_string(),
        relationship_id: rel.to_string(),
        generation,
        routing_id: format!("route-{id}"),
        deposit_id: format!("deposit-{id}"),
        expires_at_ms: 10_000,
        record_json: format!("{{\"record\":\"{id}\"}}"),
        envelope,
        next_attempt_at_ms: 1_000,
        created_at_ms: 1_000,
    }
}

fn committed(outcome: PostboxCommitOutcome) -> (peergent_store::StoredPostboxOutbox, bool) {
    match outcome {
        PostboxCommitOutcome::Committed {
            row,
            message_inserted,
            ..
        } => (row, message_inserted),
        other => panic!("expected commit, got {other:?}"),
    }
}

fn rejected(outcome: PostboxCommitOutcome) -> PostboxCommitRejection {
    match outcome {
        PostboxCommitOutcome::Rejected(reason) => reason,
        other => panic!("expected rejection, got {other:?}"),
    }
}

#[test]
fn fresh_store_and_v4_database_migrate_to_schema_v7_with_outbox_and_pq_columns() {
    // Fresh store uses schema v7 and creates the outbox table/indexes.
    let dir = tempfile::tempdir().unwrap();
    let fresh_path = dir.path().join("fresh.sqlite");
    drop(Store::open(&fresh_path).unwrap());
    {
        let conn = rusqlite::Connection::open(&fresh_path).unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, 10);
        for (table, cols) in [
            ("identity", "('ml_dsa_pub','ml_kem_pub')"),
            ("relationships", "('peer_ml_dsa_pub','peer_ml_kem_pub')"),
        ] {
            let found: i64 = conn
                .query_row(
                    &format!(
                        "SELECT COUNT(*) FROM pragma_table_info('{table}') WHERE name IN {cols}"
                    ),
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(found, 2, "PQ columns missing in {table}");
        }
        let table: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'postbox_outbox'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(table, 1);
        let indexes: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name IN
                    ('idx_postbox_outbox_state_next', 'idx_postbox_outbox_rel')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(indexes, 2);
    }

    // v4 fixture (pre-outbox) migrates in place, preserving existing rows.
    let path = dir.path().join("peergent-v4.sqlite");
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE identity (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                agent_id TEXT NOT NULL, display_name TEXT NOT NULL,
                ed25519_pub TEXT NOT NULL, x25519_pub TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL
             );
             CREATE TABLE relationships (
                id TEXT PRIMARY KEY, peer_agent_id TEXT NOT NULL,
                peer_display_name TEXT NOT NULL, peer_ed25519_pub TEXT NOT NULL,
                peer_x25519_pub TEXT NOT NULL,
                peer_endpoints_json TEXT NOT NULL DEFAULT '[]',
                preset TEXT NOT NULL, mode TEXT NOT NULL DEFAULT 'mediated',
                state TEXT NOT NULL, space_only INTEGER NOT NULL,
                generation INTEGER NOT NULL, revision INTEGER NOT NULL,
                started_at_ms INTEGER NOT NULL, created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL
             );
             CREATE INDEX idx_relationships_peer ON relationships(peer_agent_id);
             CREATE UNIQUE INDEX idx_relationships_one_live_peer
                ON relationships(peer_agent_id)
                WHERE state NOT IN ('revoked', 'expired');
             CREATE TABLE invites (
                id TEXT PRIMARY KEY, secret_hash TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL,
                consumed_at_ms INTEGER
             );
             CREATE TABLE messages (
                id TEXT PRIMARY KEY,
                relationship_id TEXT NOT NULL REFERENCES relationships(id),
                direction TEXT NOT NULL, envelope_json TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL
             );
             CREATE TABLE rules (
                id TEXT PRIMARY KEY,
                relationship_id TEXT NOT NULL REFERENCES relationships(id),
                rule_json TEXT NOT NULL, created_at_ms INTEGER NOT NULL
             );
             CREATE TABLE approvals (
                id TEXT PRIMARY KEY,
                relationship_id TEXT NOT NULL REFERENCES relationships(id),
                status TEXT NOT NULL, created_at_ms INTEGER NOT NULL,
                resolved_at_ms INTEGER, claimed_at_ms INTEGER, claim_id TEXT,
                payload_json TEXT NOT NULL
             );
             CREATE TABLE audit_log (
                seq INTEGER PRIMARY KEY AUTOINCREMENT, ts_ms INTEGER NOT NULL,
                actor TEXT NOT NULL, event TEXT NOT NULL, detail_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL, hash TEXT NOT NULL
             );
             INSERT INTO relationships VALUES
                ('rel-v4', 'prg_bob', 'Bob', 'ed', 'x', '[]',
                 'collaborator', 'direct', 'active', 0, 1, 3, 100, 100, 100);
             PRAGMA user_version = 4;",
        )
        .unwrap();
    }
    let mut store = Store::open(&path).unwrap();
    let rel = store.get_relationship("rel-v4").unwrap().unwrap();
    assert_eq!(rel.relationship.state, RelationshipState::Active);
    assert_eq!(rel.relationship.mode, RelationshipMode::Direct);
    assert_eq!(rel.relationship.generation, 1);
    assert!(
        rel.is_legacy_v2(),
        "migrated rows start with empty PQ columns"
    );
    // The migrated table accepts atomic outbox commits immediately.
    let item = outbox_item("m-v4", "rel-v4", 1, "prg_bob");
    let (row, inserted) = committed(store.commit_queued_postbox(&item, 2_000).unwrap());
    assert!(inserted);
    assert_eq!(row.state, PostboxOutboxState::Pending);
    drop(store);
    let reopened = Store::open(&path).unwrap();
    assert_eq!(reopened.postbox_outbox_counts().unwrap().pending, 1);
    drop(reopened);
    let conn = rusqlite::Connection::open(&path).unwrap();
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, 10);
}

#[test]
fn postbox_commit_is_atomic_idempotent_and_checks_relationship_context() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .upsert_relationship(&active_relationship("rel-1", "prg_bob"))
        .unwrap();
    let item = outbox_item("m1", "rel-1", 1, "prg_bob");
    let (row, inserted) = committed(store.commit_queued_postbox(&item, 2_000).unwrap());
    assert!(inserted);
    assert_eq!(row.message_id, "m1");
    assert_eq!(row.relationship_id, "rel-1");
    assert_eq!(row.generation, 1);
    assert_eq!(row.routing_id, "route-m1");
    assert_eq!(row.deposit_id, "deposit-m1");
    assert_eq!(row.expires_at_ms, 10_000);
    assert_eq!(row.record_json, "{\"record\":\"m1\"}");
    assert_eq!(row.state, PostboxOutboxState::Pending);
    assert_eq!(row.attempts, 0);
    assert_eq!(row.next_attempt_at_ms, 1_000);
    assert_eq!(row.last_error, None);
    assert_eq!(row.created_at_ms, 1_000);
    assert_eq!(row.updated_at_ms, 2_000);
    let stored_message = store.get_message("m1").unwrap().unwrap();
    assert_eq!(stored_message.relationship_id, "rel-1");
    assert_eq!(stored_message.direction, MessageDirection::Outbound);
    assert_eq!(
        stored_message.envelope,
        StoredEnvelope::V3(item.envelope.clone())
    );
    assert_eq!(
        store.postbox_outbox_counts().unwrap(),
        PostboxOutboxCounts {
            pending: 1,
            deposited: 0,
            withdraw_pending: 0
        }
    );

    // Idempotent retry: existing row returned, no duplicate message/quota charge.
    let (again, inserted) = committed(store.commit_queued_postbox(&item, 2_500).unwrap());
    assert!(!inserted);
    assert_eq!(again, row);
    assert_eq!(store.postbox_outbox_counts().unwrap().pending, 1);
    assert_eq!(store.list_messages("rel-1").unwrap().len(), 1);

    // Reusing the message id under another relationship conflicts.
    store
        .upsert_relationship(&active_relationship("rel-2", "prg_carol"))
        .unwrap();
    let conflicting_rel = outbox_item("m1", "rel-2", 1, "prg_carol");
    assert_eq!(
        rejected(
            store
                .commit_queued_postbox(&conflicting_rel, 2_000)
                .unwrap()
        ),
        PostboxCommitRejection::MessageConflict
    );

    // Envelope context mismatch (rel, generation, recipient, message id).
    let mut bad = outbox_item("m-bad-rel", "rel-1", 1, "prg_bob");
    bad.envelope.rel = "rel-other".to_string();
    assert_eq!(
        rejected(store.commit_queued_postbox(&bad, 2_000).unwrap()),
        PostboxCommitRejection::RelationshipMismatch
    );
    let mut bad = outbox_item("m-bad-to", "rel-1", 1, "prg_bob");
    bad.envelope.to = "prg_carol".to_string();
    assert_eq!(
        rejected(store.commit_queued_postbox(&bad, 2_000).unwrap()),
        PostboxCommitRejection::RelationshipMismatch
    );
    let mut bad = outbox_item("m-bad-id", "rel-1", 1, "prg_bob");
    bad.envelope.id = "other-id".to_string();
    assert_eq!(
        rejected(store.commit_queued_postbox(&bad, 2_000).unwrap()),
        PostboxCommitRejection::RelationshipMismatch
    );
    let mut bad = outbox_item("m-bad-gen", "rel-1", 2, "prg_bob");
    bad.envelope.generation = 2;
    assert_eq!(
        rejected(store.commit_queued_postbox(&bad, 2_000).unwrap()),
        PostboxCommitRejection::GenerationMismatch
    );

    // Inactive/missing relationships and missing capability reject before writes.
    let missing = outbox_item("m-missing", "rel-none", 1, "prg_bob");
    assert_eq!(
        rejected(store.commit_queued_postbox(&missing, 2_000).unwrap()),
        PostboxCommitRejection::RelationshipInactive
    );
    store
        .upsert_relationship(&stored_relationship("rel-pending", "prg_dave"))
        .unwrap();
    let pending = outbox_item("m-pending", "rel-pending", 1, "prg_dave");
    assert_eq!(
        rejected(store.commit_queued_postbox(&pending, 2_000).unwrap()),
        PostboxCommitRejection::RelationshipInactive
    );
    store
        .upsert_relationship(&stored_relationship("rel-expired", "prg_erin"))
        .unwrap();
    save_relationship_state(&mut store, "rel-expired", |sr| {
        sr.relationship
            .transition(RelationshipState::Expired, 200)
            .unwrap();
    });
    let expired = outbox_item("m-expired", "rel-expired", 1, "prg_erin");
    assert_eq!(
        rejected(store.commit_queued_postbox(&expired, 2_000).unwrap()),
        PostboxCommitRejection::RelationshipInactive
    );
    store
        .upsert_relationship(&active_relationship("rel-paused", "prg_frank"))
        .unwrap();
    save_relationship_state(&mut store, "rel-paused", |sr| {
        sr.relationship
            .transition(RelationshipState::Paused, 300)
            .unwrap();
    });
    let paused = outbox_item("m-paused", "rel-paused", 1, "prg_frank");
    assert_eq!(
        rejected(store.commit_queued_postbox(&paused, 2_000).unwrap()),
        PostboxCommitRejection::RelationshipInactive
    );
    let mut space = active_relationship("rel-space", "prg_grace");
    space.relationship.space_only = true;
    store.upsert_relationship(&space).unwrap();
    let space_item = outbox_item("m-space", "rel-space", 1, "prg_grace");
    assert_eq!(
        rejected(store.commit_queued_postbox(&space_item, 2_000).unwrap()),
        PostboxCommitRejection::CapabilityMissing
    );
    assert_eq!(store.postbox_outbox_counts().unwrap().pending, 1);
    assert!(store.get_message("m-bad-rel").unwrap().is_none());
    assert!(store.get_message("m-pending").unwrap().is_none());
    assert!(store.get_message("m-space").unwrap().is_none());

    // Duplicate (routing_id, deposit_id) under another message id conflicts.
    let mut dup_deposit = outbox_item("m-dup", "rel-1", 1, "prg_bob");
    dup_deposit.routing_id = item.routing_id.clone();
    dup_deposit.deposit_id = item.deposit_id.clone();
    assert_eq!(
        rejected(store.commit_queued_postbox(&dup_deposit, 2_000).unwrap()),
        PostboxCommitRejection::MessageConflict
    );

    // A pre-existing identical outbound message row is reused (not duplicated);
    // a differing row with the same id conflicts.
    let mut different = outbox_item("m-pre", "rel-1", 1, "prg_bob").envelope;
    different.parts = vec![text("different body")];
    store
        .insert_message("rel-1", MessageDirection::Outbound, &different, 1_000)
        .unwrap();
    let pre = outbox_item("m-pre", "rel-1", 1, "prg_bob");
    assert_eq!(
        rejected(store.commit_queued_postbox(&pre, 2_000).unwrap()),
        PostboxCommitRejection::MessageConflict
    );
    // Overwrite with the identical envelope content: message_inserted=false.
    store
        .insert_message(
            "rel-1",
            MessageDirection::Outbound,
            &outbox_item("m-same", "rel-1", 1, "prg_bob").envelope,
            1_000,
        )
        .unwrap();
    let same = outbox_item("m-same", "rel-1", 1, "prg_bob");
    let (_, inserted) = committed(store.commit_queued_postbox(&same, 2_000).unwrap());
    assert!(!inserted);
    assert_eq!(
        store.get_postbox_outbox("m-same").unwrap().unwrap().state,
        PostboxOutboxState::Pending
    );
}

#[test]
fn postbox_approval_commit_is_atomic_and_rollback_reopens_pending() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .upsert_relationship(&active_relationship("rel-1", "prg_bob"))
        .unwrap();
    store
        .create_approval(&sample_approval("appr-1", "rel-1", "prg_bob"))
        .unwrap();
    let claim = store.claim_approval("appr-1", 5_000).unwrap().unwrap();
    let claim_id = claim.claim_id().to_string();
    let item = outbox_item("appr-msg-1", "rel-1", 1, "prg_bob");

    // Wrong claim fences are rejected without touching approval/messages/outbox.
    assert_eq!(
        rejected(
            store
                .commit_queued_postbox_approval(&item, "appr-1", "wrong-claim", 3_000)
                .unwrap()
        ),
        PostboxCommitRejection::ApprovalClaimLost
    );
    assert_eq!(
        store.get_approval("appr-1").unwrap().unwrap().status,
        ApprovalStatus::Sending
    );
    assert!(store.get_postbox_outbox("appr-msg-1").unwrap().is_none());
    assert!(store.get_message("appr-msg-1").unwrap().is_none());

    // Correct claim commits message + outbox and finishes approval atomically.
    let (row, inserted) = committed(
        store
            .commit_queued_postbox_approval(&item, "appr-1", &claim_id, 3_000)
            .unwrap(),
    );
    assert!(inserted);
    assert_eq!(row.state, PostboxOutboxState::Pending);
    let approval = store.get_approval("appr-1").unwrap().unwrap();
    assert_eq!(approval.status, ApprovalStatus::Approved);
    assert_eq!(approval.resolved_at_ms, Some(3_000));
    assert!(!store.approval_claim_matches("appr-1", &claim_id).unwrap());
    assert_eq!(store.list_messages("rel-1").unwrap().len(), 1);

    // Idempotent retry after the atomic commit finds the existing row/message.
    let (again, inserted) = committed(
        store
            .commit_queued_postbox_approval(&item, "appr-1", &claim_id, 3_500)
            .unwrap(),
    );
    assert!(!inserted);
    assert_eq!(again, row);
    assert_eq!(store.postbox_outbox_counts().unwrap().pending, 1);
    assert_eq!(store.list_messages("rel-1").unwrap().len(), 1);
    drop(claim);

    // Pending/denied/missing approvals are not sending.
    assert_eq!(
        rejected(
            store
                .commit_queued_postbox_approval(
                    &outbox_item("appr-msg-2", "rel-1", 1, "prg_bob"),
                    "appr-1",
                    &claim_id,
                    3_000
                )
                .unwrap()
        ),
        PostboxCommitRejection::ApprovalNotSending
    );
    assert_eq!(
        rejected(
            store
                .commit_queued_postbox_approval(&item, "missing-approval", "claim", 3_000)
                .unwrap()
        ),
        PostboxCommitRejection::ApprovalNotSending
    );
    store
        .create_approval(&sample_approval("appr-denied", "rel-1", "prg_bob"))
        .unwrap();
    let denied_claim = store.claim_approval("appr-denied", 5_000).unwrap().unwrap();
    assert!(
        store
            .finish_approval(
                "appr-denied",
                denied_claim.claim_id(),
                ApprovalStatus::Denied,
                Some("no"),
                4_000
            )
            .unwrap()
    );
    assert_eq!(
        rejected(
            store
                .commit_queued_postbox_approval(
                    &outbox_item("appr-msg-denied", "rel-1", 1, "prg_bob"),
                    "appr-denied",
                    denied_claim.claim_id(),
                    4_000
                )
                .unwrap()
        ),
        PostboxCommitRejection::ApprovalNotSending
    );

    // Rollback reopens the approval and removes outbox + message, after which a
    // fresh claim can commit again.
    assert!(
        store
            .rollback_queued_postbox_approval("appr-1", "appr-msg-1", true)
            .unwrap()
    );
    let reopened = store.get_approval("appr-1").unwrap().unwrap();
    assert_eq!(reopened.status, ApprovalStatus::Pending);
    assert_eq!(reopened.resolved_at_ms, None);
    assert!(store.get_postbox_outbox("appr-msg-1").unwrap().is_none());
    assert!(store.get_message("appr-msg-1").unwrap().is_none());
    assert!(!store.approval_claim_matches("appr-1", &claim_id).unwrap());
    // Second rollback is a no-op.
    assert!(
        !store
            .rollback_queued_postbox_approval("appr-1", "appr-msg-1", true)
            .unwrap()
    );
    let new_claim = store.claim_approval("appr-1", 6_000).unwrap().unwrap();
    let (row, inserted) = committed(
        store
            .commit_queued_postbox_approval(&item, "appr-1", new_claim.claim_id(), 4_000)
            .unwrap(),
    );
    assert!(inserted);
    assert_eq!(row.state, PostboxOutboxState::Pending);

    // Rollback with delete_message=false preserves even the message row.
    let keep_item = outbox_item("appr-keep-msg", "rel-1", 1, "prg_bob");
    store
        .create_approval(&sample_approval("appr-keep", "rel-1", "prg_bob"))
        .unwrap();
    let keep_claim = store.claim_approval("appr-keep", 5_000).unwrap().unwrap();
    committed(
        store
            .commit_queued_postbox_approval(&keep_item, "appr-keep", keep_claim.claim_id(), 3_000)
            .unwrap(),
    );
    assert!(
        store
            .rollback_queued_postbox_approval("appr-keep", "appr-keep-msg", false)
            .unwrap()
    );
    assert_eq!(
        store.get_approval("appr-keep").unwrap().unwrap().status,
        ApprovalStatus::Pending
    );
    assert!(store.get_postbox_outbox("appr-keep-msg").unwrap().is_none());
    assert!(store.get_message("appr-keep-msg").unwrap().is_some());

    // Rollback must not touch a row a concurrent drain already deposited.
    assert!(
        store
            .mark_postbox_deposited("appr-msg-1", "deposit-appr-msg-1", 4_000)
            .unwrap()
    );
    assert!(
        !store
            .rollback_queued_postbox_approval("appr-1", "appr-msg-1", true)
            .unwrap()
    );
    assert_eq!(
        store.get_approval("appr-1").unwrap().unwrap().status,
        ApprovalStatus::Approved
    );
    assert_eq!(
        store
            .get_postbox_outbox("appr-msg-1")
            .unwrap()
            .unwrap()
            .state,
        PostboxOutboxState::Deposited
    );
    assert!(store.get_message("appr-msg-1").unwrap().is_some());
}

#[test]
fn postbox_rollback_only_removes_still_pending_rows() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .upsert_relationship(&active_relationship("rel-1", "prg_bob"))
        .unwrap();
    let item = outbox_item("m-rollback", "rel-1", 1, "prg_bob");
    committed(store.commit_queued_postbox(&item, 2_000).unwrap());
    assert!(store.rollback_queued_postbox("m-rollback", true).unwrap());
    assert!(store.get_postbox_outbox("m-rollback").unwrap().is_none());
    assert!(store.get_message("m-rollback").unwrap().is_none());
    assert!(!store.rollback_queued_postbox("m-rollback", true).unwrap());

    // delete_message=false leaves the message row as history.
    let item = outbox_item("m-keep-msg", "rel-1", 1, "prg_bob");
    committed(store.commit_queued_postbox(&item, 2_000).unwrap());
    assert!(store.rollback_queued_postbox("m-keep-msg", false).unwrap());
    assert!(store.get_postbox_outbox("m-keep-msg").unwrap().is_none());
    assert!(store.get_message("m-keep-msg").unwrap().is_some());

    // A pre-existing identical outbound message row (message_inserted=false)
    // is preserved when rollback does not delete messages.
    let item = outbox_item("m-preexist", "rel-1", 1, "prg_bob");
    store
        .insert_message("rel-1", MessageDirection::Outbound, &item.envelope, 900)
        .unwrap();
    let (_, inserted) = committed(store.commit_queued_postbox(&item, 2_000).unwrap());
    assert!(!inserted);
    assert!(store.rollback_queued_postbox("m-preexist", false).unwrap());
    assert!(store.get_postbox_outbox("m-preexist").unwrap().is_none());
    assert!(store.get_message("m-preexist").unwrap().is_some());

    // Deposited rows are never rolled back (no orphaned relay record).
    let item = outbox_item("m-deposited", "rel-1", 1, "prg_bob");
    committed(store.commit_queued_postbox(&item, 2_000).unwrap());
    assert!(
        store
            .mark_postbox_deposited("m-deposited", "deposit-m-deposited", 3_000)
            .unwrap()
    );
    assert!(!store.rollback_queued_postbox("m-deposited", true).unwrap());
    assert!(store.get_postbox_outbox("m-deposited").unwrap().is_some());
    assert!(store.get_message("m-deposited").unwrap().is_some());
}

#[test]
fn postbox_commit_quota_purges_expired_first_and_enforces_limits() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .upsert_relationship(&active_relationship("rel-1", "prg_bob"))
        .unwrap();

    // 32 per relationship across all states; expired rows purge first.
    for i in 0..MAX_POSTBOX_OUTBOX_PER_RELATIONSHIP {
        let mut item = outbox_item(&format!("q-{i}"), "rel-1", 1, "prg_bob");
        if i == 0 {
            item.expires_at_ms = 1_500;
        }
        committed(store.commit_queued_postbox(&item, 1_000).unwrap());
    }
    // Mark one deposited: it still occupies quota.
    assert!(
        store
            .mark_postbox_deposited("q-1", "deposit-q-1", 1_100)
            .unwrap()
    );
    let extra = outbox_item("q-extra", "rel-1", 1, "prg_bob");
    assert_eq!(
        rejected(store.commit_queued_postbox(&extra, 1_000).unwrap()),
        PostboxCommitRejection::QuotaExceeded
    );
    // At 1_500 the expired row is purged before quota is checked.
    committed(store.commit_queued_postbox(&extra, 1_500).unwrap());
    assert_eq!(
        store.postbox_outbox_counts().unwrap(),
        PostboxOutboxCounts {
            pending: 31,
            deposited: 1,
            withdraw_pending: 0
        }
    );
    assert!(store.get_postbox_outbox("q-0").unwrap().is_none());

    // 256 total across relationships; deposited/withdraw rows count.
    let mut store = Store::open_in_memory().unwrap();
    let mut index = 0usize;
    for rel_index in 0..(MAX_POSTBOX_OUTBOX_TOTAL / MAX_POSTBOX_OUTBOX_PER_RELATIONSHIP) {
        let rel = format!("rel-total-{rel_index}");
        let peer = format!("prg_peer_{rel_index}");
        store
            .upsert_relationship(&active_relationship(&rel, &peer))
            .unwrap();
        for _ in 0..MAX_POSTBOX_OUTBOX_PER_RELATIONSHIP {
            let id = format!("t-{index}");
            let mut item = outbox_item(&id, &rel, 1, &peer);
            if index == 0 {
                item.expires_at_ms = 1_500;
            }
            committed(store.commit_queued_postbox(&item, 1_000).unwrap());
            index += 1;
        }
    }
    assert_eq!(index, MAX_POSTBOX_OUTBOX_TOTAL);
    let ninth_rel = "rel-total-8";
    store
        .upsert_relationship(&active_relationship(ninth_rel, "prg_peer_8"))
        .unwrap();
    let extra = outbox_item("t-extra", ninth_rel, 1, "prg_peer_8");
    assert_eq!(
        rejected(store.commit_queued_postbox(&extra, 1_000).unwrap()),
        PostboxCommitRejection::QuotaExceeded
    );
    assert_eq!(
        store.postbox_outbox_counts().unwrap().pending,
        MAX_POSTBOX_OUTBOX_TOTAL
    );
    // Purging the single expired row makes room for the 257th.
    committed(store.commit_queued_postbox(&extra, 1_500).unwrap());
    assert_eq!(
        store.postbox_outbox_counts().unwrap().pending,
        MAX_POSTBOX_OUTBOX_TOTAL
    );
}

#[test]
fn postbox_outbox_cas_transitions_due_queries_and_paused_suspension() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .upsert_relationship(&active_relationship("rel-1", "prg_bob"))
        .unwrap();
    for (id, next, expires, created) in [
        ("a", 1_000, 10_000, 100),
        ("b", 2_000, 10_000, 200),
        ("c", 1_000, 1_000, 300),
        ("d", 1_000, 10_000, 400),
    ] {
        let mut item = outbox_item(id, "rel-1", 1, "prg_bob");
        item.next_attempt_at_ms = next;
        item.expires_at_ms = expires;
        item.created_at_ms = created;
        committed(store.commit_queued_postbox(&item, 1_000).unwrap());
    }

    // Failure records attempts/backoff/error only while pending.
    assert!(
        !store
            .mark_postbox_deposit_failed("a", "wrong-deposit", 1_000, 1, 2_000, "io")
            .unwrap()
    );
    assert!(
        store
            .mark_postbox_deposit_failed("d", "deposit-d", 1_000, 1, 5_000, "timeout")
            .unwrap()
    );
    let d = store.get_postbox_outbox("d").unwrap().unwrap();
    assert_eq!(d.attempts, 1);
    assert_eq!(d.next_attempt_at_ms, 5_000);
    assert_eq!(d.last_error.as_deref(), Some("timeout"));
    assert_eq!(d.updated_at_ms, 1_000);
    assert!(!store.mark_postbox_deposited("d", "wrong", 1_000).unwrap());
    assert!(
        store
            .mark_postbox_deposited("a", "deposit-a", 1_200)
            .unwrap()
    );
    let a = store.get_postbox_outbox("a").unwrap().unwrap();
    assert_eq!(a.state, PostboxOutboxState::Deposited);
    assert_eq!(a.record_json, "");
    assert!(
        !store
            .mark_postbox_deposit_failed("a", "deposit-a", 1_300, 2, 2_000, "x")
            .unwrap()
    );
    assert!(
        !store
            .mark_postbox_deposited("a", "deposit-a", 1_300)
            .unwrap()
    );

    // Due pending rows: expired row c excluded, non-due rows excluded, deposited excluded.
    assert!(store.list_due_postbox_outbox(1_000, 10).unwrap().is_empty());
    let due = store.list_due_postbox_outbox(2_000, 10).unwrap();
    assert_eq!(
        due.iter()
            .map(|r| r.message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["b"]
    );
    let due = store.list_due_postbox_outbox(5_000, 10).unwrap();
    assert_eq!(
        due.iter()
            .map(|r| r.message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["b", "d"]
    );
    let limited = store.list_due_postbox_outbox(5_000, 1).unwrap();
    assert_eq!(limited.len(), 1);
    assert_eq!(limited[0].message_id, "b");

    // Withdraw CAS resets record, attempts, and schedules immediately.
    assert!(store.mark_postbox_withdraw_pending("a", 3_000).unwrap());
    let a = store.get_postbox_outbox("a").unwrap().unwrap();
    assert_eq!(a.state, PostboxOutboxState::WithdrawPending);
    assert_eq!(a.record_json, "");
    assert_eq!(a.attempts, 0);
    assert_eq!(a.next_attempt_at_ms, 3_000);
    assert!(!store.mark_postbox_withdraw_pending("a", 3_100).unwrap());
    assert!(
        !store
            .mark_postbox_deposit_failed("a", "deposit-a", 3_100, 1, 4_000, "x")
            .unwrap()
    );
    assert!(
        store
            .mark_postbox_withdraw_failed("a", "deposit-a", 3_100, 2, 7_000, "closed")
            .unwrap()
    );
    let a = store.get_postbox_outbox("a").unwrap().unwrap();
    assert_eq!(a.attempts, 2);
    assert_eq!(a.next_attempt_at_ms, 7_000);
    assert_eq!(a.last_error.as_deref(), Some("closed"));
    assert!(
        store
            .list_withdraw_postbox_outbox(3_100, 10)
            .unwrap()
            .is_empty()
    );
    let withdrawing = store.list_withdraw_postbox_outbox(7_000, 10).unwrap();
    assert_eq!(
        withdrawing
            .iter()
            .map(|r| r.message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["a"]
    );
    assert!(
        !store
            .delete_postbox_outbox("a", PostboxOutboxState::Pending)
            .unwrap()
    );
    assert!(
        store
            .delete_postbox_outbox("a", PostboxOutboxState::WithdrawPending)
            .unwrap()
    );
    assert!(store.get_postbox_outbox("a").unwrap().is_none());

    // Pending -> withdraw_pending also works (cancelled before deposit).
    assert!(store.mark_postbox_withdraw_pending("b", 3_000).unwrap());
    assert_eq!(
        store.get_postbox_outbox("b").unwrap().unwrap().state,
        PostboxOutboxState::WithdrawPending
    );

    // Paused relationships suspend rows: excluded from due/withdraw, reconcile
    // leaves them alone, and they resume when the relationship becomes active.
    store
        .upsert_relationship(&active_relationship("rel-paused", "prg_carol"))
        .unwrap();
    let mut item = outbox_item("p", "rel-paused", 1, "prg_carol");
    item.next_attempt_at_ms = 1_000;
    item.expires_at_ms = 10_000;
    committed(store.commit_queued_postbox(&item, 1_000).unwrap());
    save_relationship_state(&mut store, "rel-paused", |sr| {
        sr.relationship
            .transition(RelationshipState::Paused, 2_000)
            .unwrap();
    });
    let due = store.list_due_postbox_outbox(5_000, 10).unwrap();
    assert_eq!(
        due.iter()
            .map(|r| r.message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["d"],
        "paused row must be excluded while other due rows remain"
    );
    assert!(store.reconcile_postbox_outbox(5_000).unwrap().is_empty());
    assert_eq!(
        store.get_postbox_outbox("p").unwrap().unwrap().state,
        PostboxOutboxState::Pending
    );
    save_relationship_state(&mut store, "rel-paused", |sr| {
        sr.relationship
            .transition(RelationshipState::Active, 6_000)
            .unwrap();
    });
    let due = store.list_due_postbox_outbox(6_000, 10).unwrap();
    assert_eq!(
        due.iter()
            .map(|r| r.message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["p", "d"]
    );
}

#[test]
fn postbox_expire_and_reconcile_cover_all_cancel_reasons() {
    let mut store = Store::open_in_memory().unwrap();

    // Expire deletes rows in every state and returns refs; messages remain.
    store
        .upsert_relationship(&active_relationship("rel-expire", "prg_bob"))
        .unwrap();
    for id in ["e-pending", "e-deposited", "e-withdraw"] {
        let mut item = outbox_item(id, "rel-expire", 1, "prg_bob");
        item.expires_at_ms = 5_000;
        committed(store.commit_queued_postbox(&item, 1_000).unwrap());
    }
    assert!(
        store
            .mark_postbox_deposited("e-deposited", "deposit-e-deposited", 1_100)
            .unwrap()
    );
    assert!(
        store
            .mark_postbox_withdraw_pending("e-withdraw", 1_200)
            .unwrap()
    );
    assert!(store.expire_postbox_outbox(4_999).unwrap().is_empty());
    let expired = store.expire_postbox_outbox(5_000).unwrap();
    assert_eq!(
        expired
            .iter()
            .map(|r| r.message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["e-deposited", "e-pending", "e-withdraw"]
    );
    assert!(expired.iter().all(|r| r.relationship_id == "rel-expire"));
    assert_eq!(
        store.postbox_outbox_counts().unwrap(),
        PostboxOutboxCounts::default()
    );
    assert!(store.get_message("e-pending").unwrap().is_some());
    assert!(store.reconcile_postbox_outbox(5_000).unwrap().is_empty());

    // Revoked relationship: pending and deposited rows both become withdraw_pending once.
    store
        .upsert_relationship(&active_relationship("rel-revoked", "prg_carol"))
        .unwrap();
    committed(
        store
            .commit_queued_postbox(
                &outbox_item("r-pending", "rel-revoked", 1, "prg_carol"),
                1_000,
            )
            .unwrap(),
    );
    committed(
        store
            .commit_queued_postbox(
                &outbox_item("r-deposited", "rel-revoked", 1, "prg_carol"),
                1_000,
            )
            .unwrap(),
    );
    assert!(
        store
            .mark_postbox_deposited("r-deposited", "deposit-r-deposited", 1_100)
            .unwrap()
    );
    save_relationship_state(&mut store, "rel-revoked", |sr| {
        sr.relationship
            .transition(RelationshipState::Revoked, 2_000)
            .unwrap();
    });
    let cancels = store.reconcile_postbox_outbox(3_000).unwrap();
    assert_eq!(cancels.len(), 2);
    for cancel in &cancels {
        assert_eq!(cancel.reason, PostboxCancelReason::RelationshipInactive);
        assert_eq!(cancel.reason.as_str(), "relationship_inactive");
        let row = store
            .get_postbox_outbox(&cancel.message_id)
            .unwrap()
            .unwrap();
        assert_eq!(row.state, PostboxOutboxState::WithdrawPending);
        assert_eq!(row.record_json, "");
        assert_eq!(row.attempts, 0);
        assert_eq!(row.next_attempt_at_ms, 3_000);
    }
    assert_eq!(
        cancels
            .iter()
            .map(|c| c.message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["r-deposited", "r-pending"]
    );
    // Reconciliation is not repeated for rows already withdraw_pending.
    assert!(store.reconcile_postbox_outbox(3_100).unwrap().is_empty());
    let withdraw = store.list_withdraw_postbox_outbox(3_000, 10).unwrap();
    assert_eq!(withdraw.len(), 2);

    // Generation mismatch (same live relationship id, bumped generation).
    store
        .upsert_relationship(&active_relationship("rel-gen", "prg_dave"))
        .unwrap();
    committed(
        store
            .commit_queued_postbox(&outbox_item("g-row", "rel-gen", 1, "prg_dave"), 1_000)
            .unwrap(),
    );
    save_relationship_state(&mut store, "rel-gen", |sr| {
        sr.relationship.generation = 2;
    });
    let cancels = store.reconcile_postbox_outbox(3_000).unwrap();
    assert_eq!(cancels.len(), 1);
    assert_eq!(cancels[0].message_id, "g-row");
    assert_eq!(cancels[0].reason, PostboxCancelReason::GenerationMismatch);
    assert_eq!(cancels[0].reason.as_str(), "generation_mismatch");

    // Capability missing (space-only active relationship lacks chat.send).
    store
        .upsert_relationship(&active_relationship("rel-cap", "prg_erin"))
        .unwrap();
    committed(
        store
            .commit_queued_postbox(&outbox_item("c-row", "rel-cap", 1, "prg_erin"), 1_000)
            .unwrap(),
    );
    save_relationship_state(&mut store, "rel-cap", |sr| {
        sr.relationship.space_only = true;
    });
    let cancels = store.reconcile_postbox_outbox(3_000).unwrap();
    assert_eq!(cancels.len(), 1);
    assert_eq!(cancels[0].message_id, "c-row");
    assert_eq!(cancels[0].reason, PostboxCancelReason::CapabilityMissing);
    assert_eq!(cancels[0].reason.as_str(), "capability_missing");
    assert!(store.list_due_postbox_outbox(3_000, 10).unwrap().is_empty());

    // Paused relationships also suspend withdraw-pending rows.
    store
        .upsert_relationship(&active_relationship("rel-pause-w", "prg_frank"))
        .unwrap();
    committed(
        store
            .commit_queued_postbox(&outbox_item("pw-row", "rel-pause-w", 1, "prg_frank"), 1_000)
            .unwrap(),
    );
    assert!(
        store
            .mark_postbox_withdraw_pending("pw-row", 1_100)
            .unwrap()
    );
    assert_eq!(
        store.list_withdraw_postbox_outbox(2_000, 10).unwrap().len(),
        1
    );
    save_relationship_state(&mut store, "rel-pause-w", |sr| {
        sr.relationship
            .transition(RelationshipState::Paused, 2_000)
            .unwrap();
    });
    assert!(
        store
            .list_withdraw_postbox_outbox(2_000, 10)
            .unwrap()
            .is_empty()
    );
    save_relationship_state(&mut store, "rel-pause-w", |sr| {
        sr.relationship
            .transition(RelationshipState::Active, 2_100)
            .unwrap();
    });
    let withdraw = store.list_withdraw_postbox_outbox(2_100, 10).unwrap();
    assert_eq!(
        withdraw
            .iter()
            .map(|r| r.message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["pw-row"]
    );
}

fn legacy_v1_envelope_json(id: &str, rel: &str, from: &str, to: &str, body: &str) -> String {
    serde_json::json!({
        "v": 1,
        "id": id,
        "rel": rel,
        "generation": 1,
        "conv": rel,
        "from": from,
        "to": to,
        "ts_ms": 1_000,
        "kind": "message",
        "parts": [{"type": "text", "text": body}],
        "in_reply_to": null,
        "expires_at_ms": null,
        "sig": "bGVnYWN5LXNpZw"
    })
    .to_string()
}

fn write_v5_fixture(path: &std::path::Path, legacy_msg: &str) {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute_batch(
        "CREATE TABLE identity (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            agent_id TEXT NOT NULL, display_name TEXT NOT NULL,
            ed25519_pub TEXT NOT NULL, x25519_pub TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL
         );
         CREATE TABLE relationships (
            id TEXT PRIMARY KEY, peer_agent_id TEXT NOT NULL,
            peer_display_name TEXT NOT NULL, peer_ed25519_pub TEXT NOT NULL,
            peer_x25519_pub TEXT NOT NULL,
            peer_endpoints_json TEXT NOT NULL DEFAULT '[]',
            preset TEXT NOT NULL, mode TEXT NOT NULL DEFAULT 'mediated',
            state TEXT NOT NULL, space_only INTEGER NOT NULL,
            generation INTEGER NOT NULL, revision INTEGER NOT NULL,
            started_at_ms INTEGER NOT NULL, created_at_ms INTEGER NOT NULL,
            updated_at_ms INTEGER NOT NULL
         );
         CREATE INDEX idx_relationships_peer ON relationships(peer_agent_id);
         CREATE UNIQUE INDEX idx_relationships_one_live_peer
            ON relationships(peer_agent_id)
            WHERE state NOT IN ('revoked', 'expired');
         CREATE TABLE messages (
            id TEXT PRIMARY KEY,
            relationship_id TEXT NOT NULL REFERENCES relationships(id),
            direction TEXT NOT NULL, envelope_json TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL
         );
         CREATE TABLE audit_log (
            seq INTEGER PRIMARY KEY AUTOINCREMENT, ts_ms INTEGER NOT NULL,
            actor TEXT NOT NULL, event TEXT NOT NULL, detail_json TEXT NOT NULL,
            prev_hash TEXT NOT NULL, hash TEXT NOT NULL
         );
         CREATE TABLE approvals (
            id TEXT PRIMARY KEY,
            relationship_id TEXT NOT NULL REFERENCES relationships(id),
            status TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL,
            resolved_at_ms INTEGER,
            claimed_at_ms INTEGER,
            claim_id TEXT,
            payload_json TEXT NOT NULL
         );
         CREATE INDEX idx_approvals_status ON approvals(status, created_at_ms);
         CREATE TABLE postbox_outbox (
            message_id TEXT PRIMARY KEY,
            relationship_id TEXT NOT NULL REFERENCES relationships(id),
            generation INTEGER NOT NULL,
            routing_id TEXT NOT NULL,
            deposit_id TEXT NOT NULL,
            expires_at_ms INTEGER NOT NULL,
            record_json TEXT NOT NULL,
            state TEXT NOT NULL CHECK (state IN ('pending','deposited','withdraw_pending')),
            attempts INTEGER NOT NULL DEFAULT 0,
            next_attempt_at_ms INTEGER NOT NULL,
            last_error TEXT,
            created_at_ms INTEGER NOT NULL,
            updated_at_ms INTEGER NOT NULL,
            UNIQUE(routing_id, deposit_id)
         );
         CREATE INDEX idx_postbox_outbox_state_next ON postbox_outbox(state, next_attempt_at_ms);
         CREATE INDEX idx_postbox_outbox_rel ON postbox_outbox(relationship_id, state);
         INSERT INTO identity (id, agent_id, display_name, ed25519_pub, x25519_pub, created_at_ms)
            VALUES (1, 'prg_alice', 'Alice', 'ed', 'x', 10);
         INSERT INTO relationships (
            id, peer_agent_id, peer_display_name, peer_ed25519_pub, peer_x25519_pub,
            peer_endpoints_json, preset, mode, state, space_only, generation, revision,
            started_at_ms, created_at_ms, updated_at_ms)
            VALUES ('rel-legacy', 'prg_bob', 'Bob', 'peer-ed', 'peer-x',
                    '[]', 'collaborator', 'mediated', 'active', 0, 1, 1, 100, 100, 100);
         PRAGMA user_version = 5;",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO messages (id, relationship_id, direction, envelope_json, created_at_ms)
         VALUES ('m-legacy', 'rel-legacy', 'inbound', ?1, 1_000)",
        rusqlite::params![legacy_msg],
    )
    .unwrap();
}

#[test]
fn v5_database_migrates_to_v7_with_legacy_history_and_display_only_envelopes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("peergent-v5.sqlite");
    let legacy_msg =
        legacy_v1_envelope_json("m-legacy", "rel-legacy", "prg_bob", "prg_alice", "old");
    write_v5_fixture(&path, &legacy_msg);

    let mut store = Store::open(&path).unwrap();
    let conn = rusqlite::Connection::open(&path).unwrap();
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, 10);

    let identity = store.get_identity().unwrap().unwrap();
    assert_eq!(identity.agent_id, "prg_alice");
    assert!(identity.ml_dsa_pub.is_empty() && identity.ml_kem_pub.is_empty());

    let rel = store.get_relationship("rel-legacy").unwrap().unwrap();
    assert!(rel.is_legacy_v2());
    assert!(rel.peer_ml_dsa_pub.is_empty() && rel.peer_ml_kem_pub.is_empty());

    // Legacy v1 message rows remain readable as display-only history.
    let messages = store.list_messages("rel-legacy").unwrap();
    assert_eq!(messages.len(), 1);
    let StoredEnvelope::LegacyV1(legacy) = &messages[0].envelope else {
        panic!("expected legacy envelope");
    };
    assert!(messages[0].envelope.is_legacy_v2());
    assert_eq!(legacy.v, 1);
    assert_eq!(legacy.id, "m-legacy");
    assert_eq!(legacy.sig, "bGVnYWN5LXNpZw");
    assert_eq!(messages[0].envelope.id(), "m-legacy");
    assert_eq!(messages[0].envelope.from(), "prg_bob");
    assert_eq!(messages[0].envelope.parts(), &[text("old")]);
    assert!(messages[0].envelope.as_v3().is_none());

    // New v3 envelopes roundtrip and duplicate properly.
    let mut env = MessageEnvelope::new(
        "rel-legacy",
        1,
        "rel-legacy",
        "prg_alice",
        "prg_bob",
        2_000,
        MessageKind::Message,
        vec![text("new")],
    );
    env.id = "m-v3".to_string();
    assert!(
        store
            .insert_message("rel-legacy", MessageDirection::Outbound, &env, 2_000)
            .unwrap()
    );
    let after = store.list_messages("rel-legacy").unwrap();
    assert_eq!(after.len(), 2);
    assert_eq!(after[1].envelope, StoredEnvelope::V3(env.clone()));

    // Only v3 envelopes can be inserted into the active messages table.
    let mut v2 = env.clone();
    v2.id = "m-bad-version".to_string();
    v2.v = 2;
    assert!(
        store
            .insert_message("rel-legacy", MessageDirection::Outbound, &v2, 2_100)
            .is_err()
    );

    // Corrupt stored envelope versions fail closed when reading.
    conn.execute(
        "INSERT INTO messages (id, relationship_id, direction, envelope_json, created_at_ms)
         VALUES ('m-bad', 'rel-legacy', 'inbound', '{\"v\":2,\"id\":\"x\"}', 2_200)",
        [],
    )
    .unwrap();
    assert!(matches!(
        store.list_messages("rel-legacy"),
        Err(StoreError::Corrupt(_))
    ));
}

#[test]
fn identity_pq_migration_is_transactional_and_audited_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("peergent-v5.sqlite");
    let legacy_msg =
        legacy_v1_envelope_json("m-legacy", "rel-legacy", "prg_bob", "prg_alice", "old");
    write_v5_fixture(&path, &legacy_msg);

    let mut store = Store::open(&path).unwrap();
    assert!(
        store
            .list_audit()
            .unwrap()
            .iter()
            .all(|e| e.event != "identity_pq_migrated")
    );
    // Wrong agent or partial/mismatched values fail closed.
    assert!(matches!(
        store.migrate_identity_pq("prg_other", "dsa", "kem", 50),
        Err(StoreError::Corrupt(_))
    ));

    assert!(
        store
            .migrate_identity_pq("prg_alice", "local-dsa", "local-kem", 50)
            .unwrap()
    );
    let identity = store.get_identity().unwrap().unwrap();
    assert_eq!(identity.ml_dsa_pub, "local-dsa");
    assert_eq!(identity.ml_kem_pub, "local-kem");
    let migrations: Vec<_> = store
        .list_audit()
        .unwrap()
        .into_iter()
        .filter(|e| e.event == "identity_pq_migrated")
        .collect();
    assert_eq!(migrations.len(), 1);
    assert!(migrations[0].detail_json.contains("prg_alice"));
    assert!(!migrations[0].detail_json.contains("local-dsa"));
    assert!(!migrations[0].detail_json.contains("local-kem"));

    // Idempotent reopen/retry: equal values are a no-op with no second audit.
    assert!(
        !store
            .migrate_identity_pq("prg_alice", "local-dsa", "local-kem", 60)
            .unwrap()
    );
    assert!(
        !store
            .migrate_identity_pq("prg_alice", "local-dsa", "local-kem", 70)
            .unwrap()
    );
    assert_eq!(
        store
            .list_audit()
            .unwrap()
            .into_iter()
            .filter(|e| e.event == "identity_pq_migrated")
            .count(),
        1
    );
    // Mismatched values are rejected without modifying the row or audit.
    assert!(matches!(
        store.migrate_identity_pq("prg_alice", "other-dsa", "local-kem", 80),
        Err(StoreError::Corrupt(_))
    ));
    assert_eq!(
        store
            .list_audit()
            .unwrap()
            .into_iter()
            .filter(|e| e.event == "identity_pq_migrated")
            .count(),
        1
    );
    drop(store);
    let mut reopened = Store::open(&path).unwrap();
    assert!(
        !reopened
            .migrate_identity_pq("prg_alice", "local-dsa", "local-kem", 90)
            .unwrap()
    );
    drop(reopened);

    // Partial columns (one empty) are rejected by migrate_identity_pq.
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute("UPDATE identity SET ml_kem_pub = '' WHERE id = 1", [])
        .unwrap();
    drop(conn);
    let mut reopened = Store::open(&path).unwrap();
    assert!(matches!(
        reopened.migrate_identity_pq("prg_alice", "local-dsa", "local-kem", 100),
        Err(StoreError::Corrupt(_))
    ));
}

#[test]
fn postbox_reconcile_handles_legacy_pending_and_deposited_rows_and_corrupt_local_cancel() {
    let mut store = Store::open_in_memory().unwrap();
    let mut legacy = active_relationship("rel-legacy", "prg_bob");
    legacy.peer_ml_dsa_pub.clear();
    legacy.peer_ml_kem_pub.clear();
    assert!(legacy.is_legacy_v2());
    store.upsert_relationship(&legacy).unwrap();

    committed(
        store
            .commit_queued_postbox(
                &outbox_item("leg-pending", "rel-legacy", 1, "prg_bob"),
                1_000,
            )
            .unwrap(),
    );
    committed(
        store
            .commit_queued_postbox(
                &outbox_item("leg-deposited", "rel-legacy", 1, "prg_bob"),
                1_000,
            )
            .unwrap(),
    );
    assert!(
        store
            .mark_postbox_deposited("leg-deposited", "deposit-leg-deposited", 1_100)
            .unwrap()
    );

    let cancels = store.reconcile_postbox_outbox(2_000).unwrap();
    assert_eq!(cancels.len(), 2);
    for cancel in &cancels {
        assert_eq!(cancel.reason, PostboxCancelReason::LegacyRelationship);
        assert_eq!(cancel.reason.as_str(), "legacy_relationship");
    }
    // Pending legacy row is deleted locally (never enters withdraw_pending);
    // deposited legacy row is withdrawn normally.
    assert!(store.get_postbox_outbox("leg-pending").unwrap().is_none());
    let deposited = store.get_postbox_outbox("leg-deposited").unwrap().unwrap();
    assert_eq!(deposited.state, PostboxOutboxState::WithdrawPending);
    let withdraw = store.list_withdraw_postbox_outbox(2_000, 10).unwrap();
    assert_eq!(
        withdraw
            .iter()
            .map(|r| r.message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["leg-deposited"]
    );

    // Daemon-side local cancel helper deletes only pending rows.
    store
        .upsert_relationship(&active_relationship("rel-corrupt", "prg_carol"))
        .unwrap();
    committed(
        store
            .commit_queued_postbox(
                &outbox_item("corrupt-pending", "rel-corrupt", 1, "prg_carol"),
                1_000,
            )
            .unwrap(),
    );
    committed(
        store
            .commit_queued_postbox(
                &outbox_item("corrupt-deposited", "rel-corrupt", 1, "prg_carol"),
                1_000,
            )
            .unwrap(),
    );
    assert!(
        store
            .mark_postbox_deposited("corrupt-deposited", "deposit-corrupt-deposited", 1_100)
            .unwrap()
    );
    assert!(
        store
            .cancel_pending_postbox_outbox("corrupt-pending")
            .unwrap()
    );
    assert!(
        !store
            .cancel_pending_postbox_outbox("corrupt-pending")
            .unwrap()
    );
    assert!(
        !store
            .cancel_pending_postbox_outbox("corrupt-deposited")
            .unwrap()
    );
    assert!(
        store
            .get_postbox_outbox("corrupt-pending")
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .get_postbox_outbox("corrupt-deposited")
            .unwrap()
            .is_some()
    );
}

#[test]
fn queued_approval_commit_records_human_reason_and_clears_hold_reason() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .upsert_relationship(&active_relationship("rel-1", "prg_bob"))
        .unwrap();
    let mut approval = sample_approval("appr-1", "rel-1", "prg_bob");
    approval.reason = Some("hold reason".to_string());
    store.create_approval(&approval).unwrap();
    let claim = store.claim_approval("appr-1", 1_000).unwrap().unwrap();
    let item = outbox_item("appr-msg-1", "rel-1", 1, "prg_bob");
    committed(
        store
            .commit_queued_postbox_approval_with_reason(
                &item,
                "appr-1",
                claim.claim_id(),
                Some("human note"),
                2_000,
            )
            .unwrap(),
    );
    assert_eq!(
        store
            .get_approval("appr-1")
            .unwrap()
            .unwrap()
            .reason
            .as_deref(),
        Some("human note")
    );

    // The compat method clears the hold reason when no human note is supplied.
    store
        .upsert_relationship(&active_relationship("rel-2", "prg_bob2"))
        .unwrap();
    let mut approval2 = sample_approval("appr-2", "rel-2", "prg_bob2");
    approval2.reason = Some("hold reason".to_string());
    store.create_approval(&approval2).unwrap();
    let claim2 = store.claim_approval("appr-2", 3_000).unwrap().unwrap();
    let item2 = outbox_item("appr-msg-2", "rel-2", 1, "prg_bob2");
    committed(
        store
            .commit_queued_postbox_approval(&item2, "appr-2", claim2.claim_id(), 4_000)
            .unwrap(),
    );
    assert_eq!(store.get_approval("appr-2").unwrap().unwrap().reason, None);
}

#[test]
fn queued_approval_rollback_handles_competing_pending_and_sending_duplicates() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .upsert_relationship(&active_relationship("rel-1", "prg_bob"))
        .unwrap();
    let approval = sample_approval("appr-1", "rel-1", "prg_bob");
    store.create_approval(&approval).unwrap();
    let claim = store.claim_approval("appr-1", 1_000).unwrap().unwrap();
    let item = outbox_item("appr-msg-1", "rel-1", 1, "prg_bob");
    committed(
        store
            .commit_queued_postbox_approval_with_reason(
                &item,
                "appr-1",
                claim.claim_id(),
                Some("ok"),
                2_000,
            )
            .unwrap(),
    );
    // Competing pending duplicate appears while A is temporarily approved.
    store
        .create_approval(&sample_approval("appr-dup", "rel-1", "prg_bob"))
        .unwrap();
    assert!(
        store
            .rollback_queued_postbox_approval("appr-1", "appr-msg-1", true)
            .unwrap()
    );
    assert_eq!(
        store.get_approval("appr-1").unwrap().unwrap().status,
        ApprovalStatus::Pending
    );
    assert_eq!(
        store.get_approval("appr-dup").unwrap().unwrap().status,
        ApprovalStatus::Dropped
    );
    assert!(store.get_postbox_outbox("appr-msg-1").unwrap().is_none());
    assert!(store.get_message("appr-msg-1").unwrap().is_none());
    // The restored pending row can be claimed again without a unique conflict.
    assert!(store.claim_approval("appr-1", 2_100).unwrap().is_some());
}

#[test]
fn queued_approval_rollback_marks_dropped_when_competing_duplicate_is_sending() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .upsert_relationship(&active_relationship("rel-1", "prg_bob"))
        .unwrap();
    let approval = sample_approval("appr-1", "rel-1", "prg_bob");
    store.create_approval(&approval).unwrap();
    let claim = store.claim_approval("appr-1", 1_000).unwrap().unwrap();
    let item = outbox_item("appr-msg-1", "rel-1", 1, "prg_bob");
    committed(
        store
            .commit_queued_postbox_approval_with_reason(
                &item,
                "appr-1",
                claim.claim_id(),
                Some("ok"),
                2_000,
            )
            .unwrap(),
    );
    store
        .create_approval(&sample_approval("appr-dup", "rel-1", "prg_bob"))
        .unwrap();
    let _dup_claim = store.claim_approval("appr-dup", 2_100).unwrap().unwrap();
    assert!(
        store
            .rollback_queued_postbox_approval("appr-1", "appr-msg-1", true)
            .unwrap()
    );
    assert_eq!(
        store.get_approval("appr-1").unwrap().unwrap().status,
        ApprovalStatus::Dropped
    );
    assert_eq!(
        store.get_approval("appr-dup").unwrap().unwrap().status,
        ApprovalStatus::Sending
    );
    assert!(store.get_postbox_outbox("appr-msg-1").unwrap().is_none());
    assert!(store.get_message("appr-msg-1").unwrap().is_none());
}
