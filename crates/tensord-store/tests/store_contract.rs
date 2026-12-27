use std::sync::{Arc, Barrier};

use tensord_core::{
    Approval, ApprovalStatus, Capability, Draft, MessageEnvelope, MessageKind, Part, Relationship,
    RelationshipState, Rule, RuleConstraints, RuleEffect, TrustPreset, draft_hash,
};
use tensord_store::{MessageDirection, Store, StoredIdentity, StoredRelationship};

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
        peer_listen_addr: Some("127.0.0.1:7000".to_string()),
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
        agent_id: "td_alice".to_string(),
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
    assert_eq!(got.agent_id, "td_alice");
}

#[test]
fn relationship_upsert_lookup_and_state_update() {
    let mut store = Store::open_in_memory().unwrap();
    let mut sr = stored_relationship("rel-1", "td_bob");
    store.upsert_relationship(&sr).unwrap();
    assert_eq!(store.get_relationship("rel-1").unwrap().unwrap(), sr);
    assert_eq!(
        store
            .get_relationship_by_agent("td_bob")
            .unwrap()
            .unwrap()
            .relationship
            .id,
        "rel-1"
    );
    assert!(store.get_relationship("missing").unwrap().is_none());
    assert!(
        store
            .get_relationship_by_agent("td_nobody")
            .unwrap()
            .is_none()
    );

    sr.relationship
        .transition(RelationshipState::Accepted, 200)
        .unwrap();
    sr.peer_listen_addr = Some("127.0.0.1:7001".to_string());
    store.upsert_relationship(&sr).unwrap();
    let got = store.get_relationship("rel-1").unwrap().unwrap();
    assert_eq!(got.relationship.state, RelationshipState::Accepted);
    assert_eq!(got.relationship.revision, 2);
    assert_eq!(got.peer_listen_addr.as_deref(), Some("127.0.0.1:7001"));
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
    let path = dir.path().join("tensord.sqlite");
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
    let sr = stored_relationship("rel-1", "td_bob");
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
    let sr = stored_relationship("rel-1", "td_bob");
    store.upsert_relationship(&sr).unwrap();

    let mut env1 = MessageEnvelope::new(
        "rel-1",
        1,
        "conv-1",
        "td_alice",
        "td_bob",
        1_000,
        MessageKind::Message,
        vec![text("first")],
    );
    env1.id = "m-1".to_string();
    let mut env2 = MessageEnvelope::new(
        "rel-1",
        1,
        "conv-1",
        "td_alice",
        "td_bob",
        2_000,
        MessageKind::Message,
        vec![text("second")],
    );
    env2.id = "m-2".to_string();
    let mut env3 = MessageEnvelope::new(
        "rel-1",
        1,
        "conv-1",
        "td_bob",
        "td_alice",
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
    let sr = stored_relationship("rel-1", "td_bob");
    store.upsert_relationship(&sr).unwrap();

    let approval = sample_approval("appr-1", "rel-1", "td_bob");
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

    assert!(store.claim_approval("appr-1", 2_000).unwrap());
    assert!(!store.claim_approval("appr-1", 2_001).unwrap());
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

    // Releasing makes it pending again (delivery failed).
    assert!(store.release_approval("appr-1").unwrap());
    assert!(!store.release_approval("appr-1").unwrap());
    assert_eq!(
        store.get_approval("appr-1").unwrap().unwrap().status,
        ApprovalStatus::Pending
    );

    assert!(store.claim_approval("appr-1", 2_100).unwrap());
    assert!(
        store
            .finish_approval("appr-1", ApprovalStatus::Approved, Some("ok"), 2_200)
            .unwrap()
    );
    assert!(
        !store
            .finish_approval("appr-1", ApprovalStatus::Denied, None, 2_300)
            .unwrap()
    );
    assert!(!store.claim_approval("appr-1", 2_400).unwrap());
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

    let second = sample_approval("appr-2", "rel-1", "td_bob");
    store.create_approval(&second).unwrap();
    assert!(
        !store
            .finish_approval("appr-2", ApprovalStatus::Denied, None, 2_500)
            .unwrap()
    );
    assert!(!store.claim_approval("missing", 2_500).unwrap());

    // Recovery resets in-flight (sending) approvals to pending after a crash.
    assert!(store.claim_approval("appr-2", 2_600).unwrap());
    assert_eq!(store.recover_in_flight_approvals().unwrap(), 1);
    assert_eq!(
        store.get_approval("appr-2").unwrap().unwrap().status,
        ApprovalStatus::Pending
    );

    assert!(
        store
            .create_approval(&sample_approval("appr-orphan", "rel-missing", "td_bob"))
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
            .upsert_relationship(&stored_relationship("rel-1", "td_bob"))
            .unwrap();
        store
            .create_approval(&sample_approval("appr-race", "rel-1", "td_bob"))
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
            store.claim_approval("appr-race", 2_000).unwrap()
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
