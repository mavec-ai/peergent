use std::sync::{Arc, Barrier};

use peergent_core::{
    Approval, ApprovalStatus, Capability, CoreError, Draft, EndpointDescriptor, MessageEnvelope,
    MessageKind, Part, Relationship, RelationshipMode, RelationshipState, Rule, RuleConstraints,
    RuleEffect, TrustPreset, draft_hash,
};
use peergent_store::{
    MessageDirection, ModeUpdateOutcome, Store, StoreError, StoredIdentity, StoredRelationship,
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
        peer_endpoints: vec![EndpointDescriptor::tcp("127.0.0.1:7000")],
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
        trigger: "no_reviewer".to_string(),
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
        created_at_ms: 10,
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
    assert_eq!(msgs[0].envelope.id, "m-1");
    assert_eq!(msgs[0].direction, MessageDirection::Outbound);
    assert_eq!(msgs[1].envelope.id, "m-2");
    assert_eq!(msgs[2].envelope.id, "m-3");
    assert_eq!(store.get_message("m-2").unwrap().unwrap().envelope, env2);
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
    let superseded = store
        .upsert_relationship_superseding(&superseding, 300)
        .unwrap();
    assert_eq!(superseded, vec!["rel-new".to_string()]);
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

    // Legacy in-flight approval (NULL claimed_at_ms/claim_id) is recovered once
    // no live resolver holds its lock, even under a long lease.
    assert_eq!(store.recover_stale_approvals(1_000, 120_000).unwrap(), 1);
    assert_eq!(
        store.get_approval("appr-legacy").unwrap().unwrap().status,
        ApprovalStatus::Pending
    );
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
    let other = store
        .upsert_relationship_superseding(&stored_relationship("rel-2", "prg_bob"), 200)
        .unwrap();
    assert_eq!(other, vec!["rel-1".to_string()]);
    // Idempotent upsert of the current relationship does not revoke itself.
    let again = store
        .upsert_relationship_superseding(&stored_relationship("rel-2", "prg_bob"), 300)
        .unwrap();
    assert!(again.is_empty());
    // Another peer is unaffected.
    store
        .upsert_relationship(&stored_relationship("rel-c", "prg_carol"))
        .unwrap();

    let (newest, revoked) = store.revoke_relationships_for_peer("prg_bob", 400).unwrap();
    assert_eq!(revoked, 1);
    let newest = newest.unwrap();
    assert_eq!(newest.relationship.id, "rel-2");
    assert_eq!(newest.relationship.state, RelationshipState::Revoked);
    // Idempotent revoke reports zero newly revoked rows.
    let (newest, revoked) = store.revoke_relationships_for_peer("prg_bob", 500).unwrap();
    assert_eq!(revoked, 0);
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
