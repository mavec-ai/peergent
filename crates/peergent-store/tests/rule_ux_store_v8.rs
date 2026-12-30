use std::sync::{Arc, Barrier};

use peergent_core::{
    Approval, ApprovalStatus, Capability, Draft, EndpointDescriptor, ExpiryBasis, OngoingJob,
    OngoingJobKind, OngoingJobStatus, Part, Relationship, RelationshipState, Rule, RuleConstraints,
    RuleEffect, RuleProposal, RuleProposalOrigin, RuleProposalStatus, TrustPreset, UserMessage,
    UserMessageKind, canonical_rule_text, draft_hash, user_quote_hash,
};
use peergent_store::{
    CancelOngoingJobOutcome, ClaimOngoingJobOutcome, ConfirmRuleProposalOutcome,
    InsertOngoingJobOutcome, Store, StoreError, StoredRelationship,
};

const NOW: u64 = 1_767_225_600_000;
const REL: &str = "rel-1";
const PEER: &str = "prg_peer";

fn classes(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

fn stored_relationship(id: &str, peer: &str, active: bool) -> StoredRelationship {
    let mut relationship = Relationship::new(id, peer, "Peer", TrustPreset::Collaborator, 100);
    if active {
        relationship
            .transition(RelationshipState::Accepted, 100)
            .unwrap();
        relationship
            .transition(RelationshipState::Connecting, 100)
            .unwrap();
        relationship
            .transition(RelationshipState::Active, 100)
            .unwrap();
    }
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

fn rule(
    id: &str,
    rel: &str,
    effect: RuleEffect,
    classes_in: &[&str],
    expires: Option<u64>,
) -> Rule {
    let data_classes = classes(classes_in);
    Rule {
        id: id.to_string(),
        relationship_id: rel.to_string(),
        effect,
        capabilities: vec![Capability::ChatSend],
        text: canonical_rule_text(effect, &data_classes),
        data_classes,
        constraints: RuleConstraints::default(),
        source_quote_hash: None,
        created_at_ms: NOW,
        expires_at_ms: expires,
    }
}

fn proposal(
    id: &str,
    origin: RuleProposalOrigin,
    setup_group: Option<&str>,
    classes_in: &[&str],
    expires: Option<u64>,
    basis: ExpiryBasis,
    created_at_ms: u64,
) -> RuleProposal {
    let data_classes = classes(classes_in);
    let effect = match &origin {
        RuleProposalOrigin::Setup { option: 3 } => RuleEffect::Ask,
        _ => RuleEffect::Allow,
    };
    let request = match &origin {
        RuleProposalOrigin::Setup { .. } => {
            "Ask me before sending messages, links, or files for 30 days.".to_string()
        }
        RuleProposalOrigin::Promotion { .. } => {
            "Promote repeated approvals to a bounded standing rule.".to_string()
        }
        RuleProposalOrigin::Edit {
            previous_proposal_id,
        } => {
            format!("Edit of {previous_proposal_id}")
        }
        RuleProposalOrigin::Authoring => "Allow plain-text replies for 2 days.".to_string(),
    };
    let replaces = match &origin {
        RuleProposalOrigin::Edit {
            previous_proposal_id,
        } => Some(previous_proposal_id.clone()),
        _ => None,
    };
    RuleProposal {
        id: id.to_string(),
        relationship_id: REL.to_string(),
        peer_agent_id: PEER.to_string(),
        peer_display_name: "Peer".to_string(),
        status: RuleProposalStatus::Pending,
        origin,
        setup_group: setup_group.map(str::to_string),
        original_request: request.clone(),
        effect,
        capabilities: vec![Capability::ChatSend],
        data_classes: data_classes.clone(),
        constraints: RuleConstraints::default(),
        expires_at_ms: expires,
        expiry_basis: basis,
        rule_text: canonical_rule_text(effect, &data_classes),
        source_message_id: "umsg_src".to_string(),
        source_quote_hash: user_quote_hash(REL, &request),
        scope_limit: peergent_core::RuleScopeLimit {
            effect,
            capabilities: vec![Capability::ChatSend],
            data_classes,
            expires_at_ms: expires,
            allow_permanent: expires.is_none(),
        },
        replaces,
        created_at_ms,
        resolved_at_ms: None,
        confirmed_rule_id: None,
    }
}

fn auth_proposal(id: &str, created_at_ms: u64) -> RuleProposal {
    proposal(
        id,
        RuleProposalOrigin::Authoring,
        None,
        &["message"],
        Some(created_at_ms + 2 * 86_400_000),
        ExpiryBasis::Explicit,
        created_at_ms,
    )
}

fn setup_proposal(id: &str, group: &str, option: u8, created_at_ms: u64) -> RuleProposal {
    if option == 3 {
        proposal(
            id,
            RuleProposalOrigin::Setup { option },
            Some(group),
            &["message", "link", "file"],
            Some(created_at_ms + 30 * 86_400_000),
            ExpiryBasis::Explicit,
            created_at_ms,
        )
    } else {
        proposal(
            id,
            RuleProposalOrigin::Setup { option },
            Some(group),
            &["message"],
            Some(created_at_ms + 7 * 86_400_000),
            ExpiryBasis::Explicit,
            created_at_ms,
        )
    }
}

fn rule_from_proposal(proposal: &RuleProposal, rule_id: &str, now: u64) -> Rule {
    proposal.to_rule(rule_id, now).unwrap()
}

fn message(id: &str, rel: &str, text: &str, created: u64) -> UserMessage {
    UserMessage {
        id: id.to_string(),
        relationship_id: rel.to_string(),
        peer_agent_id: PEER.to_string(),
        kind: UserMessageKind::ChatMessage,
        text: text.to_string(),
        created_at_ms: created,
        reply_to_approval_id: None,
        reply_to_proposal_id: None,
    }
}

fn job(id: &str, rel: &str, peer: &str, max_triggers: u32, now: u64) -> OngoingJob {
    OngoingJob {
        id: id.to_string(),
        relationship_id: rel.to_string(),
        peer_agent_id: peer.to_string(),
        kind: OngoingJobKind::ReplyWatch,
        status: OngoingJobStatus::Active,
        task: peergent_core::ONGOING_JOB_TASK.to_string(),
        trigger: "new_inbound".to_string(),
        max_triggers,
        triggers_used: 0,
        expires_at_ms: now + 60_000,
        created_at_ms: now,
        updated_at_ms: now,
    }
}

fn approval(id: &str, rel: &str, peer: &str) -> Approval {
    let draft = Draft::new(
        vec![Part::Text {
            text: "hello".to_string(),
        }],
        Capability::ChatSend,
        classes(&["message"]),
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
        created_at_ms: NOW,
        resolved_at_ms: None,
    }
}

#[test]
fn fresh_schema_is_v8_and_v7_migration_preserves_data() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v7.sqlite");
    {
        let mut store = Store::open(&path).unwrap();
        store
            .set_identity(&peergent_store::StoredIdentity {
                agent_id: "prg_alice".to_string(),
                display_name: "Alice".to_string(),
                ed25519_pub: "ed".to_string(),
                x25519_pub: "x".to_string(),
                ml_dsa_pub: "dsa".to_string(),
                ml_kem_pub: "kem".to_string(),
                created_at_ms: 1,
                key_generation: 0,
            })
            .unwrap();
        store
            .upsert_relationship(&stored_relationship(REL, PEER, true))
            .unwrap();
        store
            .upsert_rule(&rule(
                "rule_old",
                REL,
                RuleEffect::Allow,
                &["message"],
                None,
            ))
            .unwrap();
        store
            .create_approval(&approval("appr_old", REL, PEER))
            .unwrap();
        store
            .append_audit("prg_alice", "seed_event", "{}", 10)
            .unwrap();
    }
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, 11);
        for table in ["user_messages", "rule_proposals", "ongoing_jobs"] {
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
                    [table],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, 1, "missing {table}");
        }
        // Downgrade shape to a v7 database (new tables did not exist in v7).
        conn.execute_batch(
            "DROP TABLE ongoing_jobs; DROP TABLE rule_proposals; DROP TABLE user_messages;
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
             PRAGMA user_version = 7;",
        )
        .unwrap();
    }
    {
        let store = Store::open(&path).unwrap();
        assert_eq!(store.get_identity().unwrap().unwrap().agent_id, "prg_alice");
        assert!(store.get_relationship(REL).unwrap().is_some());
        assert_eq!(store.list_rules(REL).unwrap().len(), 1);
        assert_eq!(store.list_approvals(None).unwrap().len(), 1);
        assert_eq!(store.list_audit().unwrap().len(), 1);
        assert!(store.get_user_message("none").unwrap().is_none());
        assert!(store.get_rule_proposal("none").unwrap().is_none());
        assert!(store.get_ongoing_job("none").unwrap().is_none());
        assert!(store.verify_audit_chain().unwrap() >= 1);
    }
    let conn = rusqlite::Connection::open(&path).unwrap();
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, 11);
}

#[test]
fn user_messages_roundtrip_order_and_limit() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .upsert_relationship(&stored_relationship(REL, PEER, true))
        .unwrap();
    let mut m1 = message("umsg_b", REL, "first", 100);
    m1.reply_to_approval_id = Some("appr_1".to_string());
    let m2 = message("umsg_a", REL, "same-timestamp", 100);
    let m3 = message("umsg_c", REL, "newest", 200);
    let mut m3 = m3;
    m3.kind = UserMessageKind::ApprovalReply;
    m3.reply_to_approval_id = Some("appr_2".to_string());
    store.insert_user_message(&m1).unwrap();
    store.insert_user_message(&m2).unwrap();
    store.insert_user_message(&m3).unwrap();
    assert_eq!(store.get_user_message("umsg_b").unwrap().unwrap(), m1);
    let all = store.list_user_messages(REL, None).unwrap();
    assert_eq!(
        all.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
        vec!["umsg_a", "umsg_b", "umsg_c"]
    );
    let newest = store.list_user_messages(REL, Some(2)).unwrap();
    assert_eq!(
        newest.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
        vec!["umsg_b", "umsg_c"]
    );
    // FK enforcement for unknown relationships.
    assert!(
        store
            .insert_user_message(&message("umsg_x", "rel-missing", "x", 1))
            .is_err()
    );
}

#[test]
fn proposals_persist_validate_and_reject_column_payload_mismatch() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("proposals.sqlite");
    let mut store = Store::open(&path).unwrap();
    store
        .upsert_relationship(&stored_relationship(REL, PEER, true))
        .unwrap();
    let p1 = auth_proposal("rprop_1", NOW);
    let p2 = auth_proposal("rprop_2", NOW + 10);
    store.insert_rule_proposal(&p1).unwrap();
    store.insert_rule_proposal(&p2).unwrap();
    assert_eq!(store.get_rule_proposal("rprop_1").unwrap().unwrap(), p1);
    let listed = store.list_rule_proposals(REL, None).unwrap();
    assert_eq!(
        listed.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(),
        vec!["rprop_2", "rprop_1"]
    );
    assert_eq!(
        store
            .list_rule_proposals(REL, Some(RuleProposalStatus::Pending))
            .unwrap()
            .len(),
        2
    );
    assert!(
        store
            .list_rule_proposals(REL, Some(RuleProposalStatus::Confirmed))
            .unwrap()
            .is_empty()
    );
    drop(store);
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute(
            "UPDATE rule_proposals SET status = 'rejected' WHERE id = 'rprop_1'",
            [],
        )
        .unwrap();
    }
    let store = Store::open(&path).unwrap();
    assert!(matches!(
        store.get_rule_proposal("rprop_1"),
        Err(StoreError::Corrupt(_))
    ));
}

#[test]
fn proposal_write_invariants_and_edit_supersession() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .upsert_relationship(&stored_relationship(REL, PEER, true))
        .unwrap();
    // Authoring with a setup group is rejected.
    let mut bad = auth_proposal("rprop_bad", NOW);
    bad.setup_group = Some("setup_x".to_string());
    assert!(matches!(
        store.insert_rule_proposal(&bad),
        Err(StoreError::Corrupt(_))
    ));

    let previous = auth_proposal("rprop_prev", NOW);
    // Direct insertion of an edit proposal is rejected; edits must supersede atomically.
    let direct_edit = proposal(
        "rprop_direct_edit",
        RuleProposalOrigin::Edit {
            previous_proposal_id: previous.id.clone(),
        },
        None,
        &["message", "link"],
        Some(NOW + 3 * 86_400_000),
        ExpiryBasis::Explicit,
        NOW + 1,
    );
    assert!(matches!(
        store.insert_rule_proposal(&direct_edit),
        Err(StoreError::Corrupt(_))
    ));
    store.insert_rule_proposal(&previous).unwrap();
    let edit = proposal(
        "rprop_edit",
        RuleProposalOrigin::Edit {
            previous_proposal_id: previous.id.clone(),
        },
        None,
        &["message", "link"],
        Some(NOW + 3 * 86_400_000),
        ExpiryBasis::Explicit,
        NOW + 100,
    );
    let superseded = store
        .supersede_and_insert_rule_proposal(&previous.id, &edit, NOW + 100)
        .unwrap()
        .expect("previous pending");
    assert_eq!(superseded.status, RuleProposalStatus::Superseded);
    assert_eq!(superseded.resolved_at_ms, Some(NOW + 100));
    assert_eq!(
        store.get_rule_proposal("rprop_edit").unwrap().unwrap(),
        edit
    );
    // Repeating the edit on a resolved proposal yields None.
    let edit2 = proposal(
        "rprop_edit2",
        RuleProposalOrigin::Edit {
            previous_proposal_id: previous.id.clone(),
        },
        None,
        &["message", "link"],
        Some(NOW + 3 * 86_400_000),
        ExpiryBasis::Explicit,
        NOW + 200,
    );
    assert!(
        store
            .supersede_and_insert_rule_proposal(&previous.id, &edit2, NOW + 200)
            .unwrap()
            .is_none()
    );
    // Mismatched setup_group on edit of setup proposal -> Corrupt, no changes.
    let setup = setup_proposal("rprop_setup", "setup_group1", 1, NOW);
    store.insert_rule_proposal(&setup).unwrap();
    let bad_edit = proposal(
        "rprop_bad_edit",
        RuleProposalOrigin::Edit {
            previous_proposal_id: setup.id.clone(),
        },
        Some("setup_group2"),
        &["message"],
        Some(NOW + 86_400_000),
        ExpiryBasis::Explicit,
        NOW + 200,
    );
    assert!(matches!(
        store.supersede_and_insert_rule_proposal(&setup.id, &bad_edit, NOW + 200),
        Err(StoreError::Corrupt(_))
    ));
    assert_eq!(
        store.get_rule_proposal(&setup.id).unwrap().unwrap().status,
        RuleProposalStatus::Pending
    );
    assert!(store.get_rule_proposal("rprop_bad_edit").unwrap().is_none());
}

#[test]
fn setup_replace_and_confirm_supersede_only_same_setup_group() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .upsert_relationship(&stored_relationship(REL, PEER, true))
        .unwrap();
    let authoring = auth_proposal("rprop_auth", NOW);
    store.insert_rule_proposal(&authoring).unwrap();
    let old_group = "setup_group0";
    let old1 = setup_proposal("rprop_old1", old_group, 1, NOW);
    let old2 = setup_proposal("rprop_old2", old_group, 2, NOW);
    store.insert_rule_proposal(&old1).unwrap();
    store.insert_rule_proposal(&old2).unwrap();
    // Edit rooted in old setup keeps the group.
    let old_edit = proposal(
        "rprop_old_edit",
        RuleProposalOrigin::Edit {
            previous_proposal_id: old1.id.clone(),
        },
        Some(old_group),
        &["message", "link"],
        Some(NOW + 86_400_000),
        ExpiryBasis::Explicit,
        NOW + 10,
    );
    store
        .supersede_and_insert_rule_proposal(&old1.id, &old_edit, NOW + 10)
        .unwrap();

    let new_group = "setup_group1";
    let new1 = setup_proposal("rprop_new1", new_group, 1, NOW + 50);
    let new2 = setup_proposal("rprop_new2", new_group, 2, NOW + 50);
    let new3 = setup_proposal("rprop_new3", new_group, 3, NOW + 50);
    let superseded = store
        .replace_pending_setup_proposals(REL, &[new1.clone(), new2.clone(), new3.clone()], NOW + 50)
        .unwrap();
    let ids: Vec<&str> = superseded.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(ids, vec!["rprop_old_edit", "rprop_old2"]);
    assert!(
        superseded
            .iter()
            .all(|p| p.status == RuleProposalStatus::Superseded)
    );
    assert_eq!(
        store
            .get_rule_proposal("rprop_auth")
            .unwrap()
            .unwrap()
            .status,
        RuleProposalStatus::Pending
    );
    // Mixed groups / null group are corrupt and leave existing state untouched.
    let mixed = vec![
        setup_proposal("rprop_m1", "setup_group2", 1, NOW + 60),
        setup_proposal("rprop_m2", "setup_group3", 2, NOW + 60),
    ];
    assert!(matches!(
        store.replace_pending_setup_proposals(REL, &mixed, NOW + 60),
        Err(StoreError::Corrupt(_))
    ));
    assert!(store.get_rule_proposal("rprop_m1").unwrap().is_none());
    let null_group = setup_proposal("rprop_null", "setup_group4", 1, NOW + 60);
    let mut null_group = null_group;
    null_group.setup_group = None;
    assert!(matches!(
        store.replace_pending_setup_proposals(REL, &[null_group], NOW + 60),
        Err(StoreError::Corrupt(_))
    ));

    // Confirm new1: rule inserted, proposal confirmed, new2/new3 superseded; authoring untouched.
    let rule1 = rule_from_proposal(&new1, "rule_new1", NOW + 100);
    let confirmed = store
        .confirm_rule_proposal("rprop_new1", &rule1, NOW + 100)
        .unwrap();
    let ConfirmRuleProposalOutcome::Confirmed {
        proposal,
        rule,
        superseded_setup,
    } = confirmed
    else {
        panic!("expected confirmed");
    };
    assert_eq!(rule, rule1);
    assert_eq!(proposal.status, RuleProposalStatus::Confirmed);
    assert_eq!(proposal.confirmed_rule_id.as_deref(), Some("rule_new1"));
    let mut sibling_ids: Vec<&str> = superseded_setup.iter().map(|p| p.id.as_str()).collect();
    sibling_ids.sort_unstable();
    assert_eq!(sibling_ids, vec!["rprop_new2", "rprop_new3"]);
    assert!(
        superseded_setup
            .iter()
            .all(|p| p.status == RuleProposalStatus::Superseded)
    );
    assert_eq!(store.get_rule("rule_new1").unwrap().unwrap(), rule1);
    assert_eq!(
        store
            .get_rule_proposal("rprop_auth")
            .unwrap()
            .unwrap()
            .status,
        RuleProposalStatus::Pending
    );
    // Second confirm is NotPending and never inserts another rule.
    let rule_dup = rule_from_proposal(&new1, "rule_new1_dup", NOW + 200);
    assert_eq!(
        store
            .confirm_rule_proposal("rprop_new1", &rule_dup, NOW + 200)
            .unwrap(),
        ConfirmRuleProposalOutcome::NotPending
    );
    assert!(store.get_rule("rule_new1_dup").unwrap().is_none());

    // Cross-group isolation: confirming a setup proposal does not supersede a different group.
    let group_a = setup_proposal("rprop_ga", "setup_groupA", 1, NOW + 300);
    let group_b = setup_proposal("rprop_gb", "setup_groupB", 1, NOW + 300);
    store.insert_rule_proposal(&group_a).unwrap();
    store.insert_rule_proposal(&group_b).unwrap();
    let rule_a = rule_from_proposal(&group_a, "rule_ga", NOW + 400);
    let ConfirmRuleProposalOutcome::Confirmed {
        superseded_setup, ..
    } = store
        .confirm_rule_proposal("rprop_ga", &rule_a, NOW + 400)
        .unwrap()
    else {
        panic!("expected confirmed");
    };
    assert!(superseded_setup.is_empty());
    assert_eq!(
        store.get_rule_proposal("rprop_gb").unwrap().unwrap().status,
        RuleProposalStatus::Pending
    );
}

#[test]
fn confirm_rechecks_relationship_and_rule_match_atomically() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .upsert_relationship(&stored_relationship(REL, PEER, true))
        .unwrap();
    let p = setup_proposal("rprop_1", "setup_group1", 1, NOW);
    store.insert_rule_proposal(&p).unwrap();
    let rule_ok = rule_from_proposal(&p, "rule_1", NOW + 10);

    // Each mismatch rolls back as Corrupt and leaves proposal pending / no rule.
    let mut mismatches = Vec::new();
    let mut r = rule_ok.clone();
    r.relationship_id = "rel-other".to_string();
    mismatches.push(r);
    let mut r = rule_ok.clone();
    r.effect = RuleEffect::Deny;
    mismatches.push(r);
    let mut r = rule_ok.clone();
    r.capabilities = vec![Capability::FileShare];
    mismatches.push(r);
    let mut r = rule_ok.clone();
    r.data_classes = classes(&["message", "link"]);
    mismatches.push(r);
    let mut r = rule_ok.clone();
    r.constraints.time_window_start_ms = Some(NOW);
    mismatches.push(r);
    let mut r = rule_ok.clone();
    r.expires_at_ms = Some(NOW + 999_999_999);
    mismatches.push(r);
    let mut r = rule_ok.clone();
    r.text = "different text".to_string();
    mismatches.push(r);
    let mut r = rule_ok.clone();
    r.source_quote_hash = None;
    mismatches.push(r);
    for (index, bad_rule) in mismatches.iter().enumerate() {
        assert!(
            matches!(
                store.confirm_rule_proposal("rprop_1", bad_rule, NOW + 10),
                Err(StoreError::Corrupt(_))
            ),
            "mismatch {index} must be corrupt"
        );
        assert_eq!(
            store.get_rule_proposal("rprop_1").unwrap().unwrap().status,
            RuleProposalStatus::Pending
        );
        assert!(store.get_rule("rule_1").unwrap().is_none());
    }

    // Inactive relationship -> RelationshipInactive, no rule.
    store.revoke_relationships_for_peer(PEER, NOW + 20).unwrap();
    assert_eq!(
        store
            .confirm_rule_proposal("rprop_1", &rule_ok, NOW + 30)
            .unwrap(),
        ConfirmRuleProposalOutcome::RelationshipInactive
    );
    assert!(store.get_rule("rule_1").unwrap().is_none());
    assert_eq!(
        store.get_rule_proposal("rprop_1").unwrap().unwrap().status,
        RuleProposalStatus::Pending
    );

    // Reactivate via fresh relationship and confirm succeeds.
    let mut rel2 = stored_relationship("rel-2", PEER, true);
    rel2.relationship.state = RelationshipState::Active;
    store.upsert_relationship(&rel2).unwrap();
    let p2 = auth_proposal("rprop_2", NOW + 40);
    let mut p2 = p2;
    p2.relationship_id = "rel-2".to_string();
    p2.source_quote_hash = user_quote_hash("rel-2", &p2.original_request);
    store.insert_rule_proposal(&p2).unwrap();
    let mut r2 = rule_from_proposal(&p2, "rule_2", NOW + 50);
    r2.relationship_id = "rel-2".to_string();
    assert!(matches!(
        store
            .confirm_rule_proposal("rprop_2", &r2, NOW + 50)
            .unwrap(),
        ConfirmRuleProposalOutcome::Confirmed { .. }
    ));
}

#[test]
fn concurrent_confirm_has_exactly_one_winner() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("confirm.sqlite");
    {
        let mut store = Store::open(&path).unwrap();
        store
            .upsert_relationship(&stored_relationship(REL, PEER, true))
            .unwrap();
        store
            .insert_rule_proposal(&auth_proposal("rprop_race", NOW))
            .unwrap();
    }
    let base = auth_proposal("rprop_race", NOW);
    let rule_1 = base.to_rule("rule_race_1", NOW + 10).unwrap();
    let rule_2 = base.to_rule("rule_race_2", NOW + 10).unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let path1 = path.clone();
    let path2 = path.clone();
    let b1 = Arc::clone(&barrier);
    let b2 = Arc::clone(&barrier);
    let t1 = std::thread::spawn(move || {
        let mut store = Store::open(&path1).unwrap();
        b1.wait();
        store.confirm_rule_proposal("rprop_race", &rule_1, NOW + 10)
    });
    let t2 = std::thread::spawn(move || {
        let mut store = Store::open(&path2).unwrap();
        b2.wait();
        store.confirm_rule_proposal("rprop_race", &rule_2, NOW + 10)
    });
    let r1 = t1.join().unwrap();
    let r2 = t2.join().unwrap();
    let confirmed = [r1, r2]
        .into_iter()
        .filter(|r| matches!(r, Ok(ConfirmRuleProposalOutcome::Confirmed { .. })))
        .count();
    assert_eq!(confirmed, 1);
    let store = Store::open(&path).unwrap();
    let rel_rules = store.list_rules(REL).unwrap();
    assert_eq!(rel_rules.len(), 1);
    let _ = store.get_rule("rule_race_1").unwrap();
    let _ = store.get_rule("rule_race_2").unwrap();
}

#[test]
fn reject_rule_proposal_and_rule_delete_returning() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .upsert_relationship(&stored_relationship(REL, PEER, true))
        .unwrap();
    let p = auth_proposal("rprop_1", NOW);
    store.insert_rule_proposal(&p).unwrap();
    let rejected = store
        .reject_rule_proposal("rprop_1", NOW + 10)
        .unwrap()
        .unwrap();
    assert_eq!(rejected.status, RuleProposalStatus::Rejected);
    assert_eq!(rejected.resolved_at_ms, Some(NOW + 10));
    assert!(
        store
            .reject_rule_proposal("rprop_1", NOW + 20)
            .unwrap()
            .is_none()
    );

    let rule = rule("rule_1", REL, RuleEffect::Allow, &["message"], None);
    store.upsert_rule(&rule).unwrap();
    assert_eq!(store.get_rule("rule_1").unwrap().unwrap(), rule);
    assert_eq!(store.delete_rule_returning("rule_1").unwrap(), Some(rule));
    assert!(store.delete_rule_returning("rule_1").unwrap().is_none());
    assert!(!store.delete_rule("rule_1").unwrap());
}

#[test]
fn approval_dropped_finish_and_claim_fence() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .upsert_relationship(&stored_relationship(REL, PEER, true))
        .unwrap();
    store
        .create_approval(&approval("appr_drop", REL, PEER))
        .unwrap();
    let claim = store.claim_approval("appr_drop", NOW).unwrap().unwrap();
    assert!(
        !store
            .finish_approval("appr_drop", "wrong", ApprovalStatus::Dropped, None, NOW)
            .unwrap()
    );
    assert!(
        store
            .finish_approval(
                "appr_drop",
                claim.claim_id(),
                ApprovalStatus::Dropped,
                Some("stale"),
                NOW
            )
            .unwrap()
    );
    let finished = store.get_approval("appr_drop").unwrap().unwrap();
    assert_eq!(finished.status, ApprovalStatus::Dropped);
    assert_eq!(finished.reason.as_deref(), Some("stale"));
    assert_eq!(finished.resolved_at_ms, Some(NOW));
    assert_eq!(
        store.list_approvals(Some(ApprovalStatus::Dropped)).unwrap()[0].id,
        "appr_drop"
    );
    // Dropped is terminal and cannot be claimed again.
    assert!(
        store
            .claim_approval("appr_drop", NOW + 1)
            .unwrap()
            .is_none()
    );
}

#[test]
fn jobs_lifecycle_claim_bounds_and_payload_sync() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .upsert_relationship(&stored_relationship(REL, PEER, true))
        .unwrap();
    store
        .upsert_relationship(&stored_relationship("rel-2", "prg_other", true))
        .unwrap();

    let j1 = job("job_1", REL, PEER, 2, NOW);
    assert_eq!(
        store.insert_ongoing_job(&j1).unwrap(),
        InsertOngoingJobOutcome::Inserted
    );
    let mut j_dup = job("job_dup", REL, PEER, 2, NOW);
    j_dup.id = "job_dup".to_string();
    assert_eq!(
        store.insert_ongoing_job(&j_dup).unwrap(),
        InsertOngoingJobOutcome::ActiveJobExists
    );
    assert!(store.get_ongoing_job("job_dup").unwrap().is_none());
    assert_eq!(store.active_ongoing_job(REL).unwrap().unwrap(), j1);
    assert_eq!(store.list_ongoing_jobs(REL).unwrap(), vec![j1.clone()]);

    // Trigger 1: active, unexpired, under max.
    let claim1 = store
        .claim_ongoing_job_trigger("job_1", REL, NOW + 1)
        .unwrap();
    let ClaimOngoingJobClaimed {
        job: after1,
        trigger_index,
    } = ClaimOngoingJobClaimed::from(claim1);
    assert_eq!(trigger_index, 1);
    assert_eq!(after1.triggers_used, 1);
    assert_eq!(after1.status, OngoingJobStatus::Active);
    assert_eq!(store.get_ongoing_job("job_1").unwrap().unwrap(), after1);

    // Trigger 2 reaches max and marks exhausted in the same update.
    let ClaimOngoingJobClaimed {
        job: after2,
        trigger_index,
    } = ClaimOngoingJobClaimed::from(
        store
            .claim_ongoing_job_trigger("job_1", REL, NOW + 2)
            .unwrap(),
    );
    assert_eq!(trigger_index, 2);
    assert_eq!(after2.triggers_used, 2);
    assert_eq!(after2.status, OngoingJobStatus::Exhausted);
    assert_eq!(store.get_ongoing_job("job_1").unwrap().unwrap(), after2);
    assert!(matches!(
        store.claim_ongoing_job_trigger("job_1", REL, NOW + 3).unwrap(),
        ClaimOngoingJobOutcome::Exhausted(job) if job.status == OngoingJobStatus::Exhausted
    ));
    // Unavailable for missing job or wrong relationship.
    assert!(matches!(
        store
            .claim_ongoing_job_trigger("job_missing", REL, NOW)
            .unwrap(),
        ClaimOngoingJobOutcome::Unavailable
    ));
    assert!(matches!(
        store
            .claim_ongoing_job_trigger("job_1", "rel-2", NOW)
            .unwrap(),
        ClaimOngoingJobOutcome::Unavailable
    ));

    // Expiry on claim.
    let j2 = job("job_2", REL, PEER, 3, NOW + 10);
    assert_eq!(
        store.insert_ongoing_job(&j2).unwrap(),
        InsertOngoingJobOutcome::Inserted
    );
    assert!(matches!(
        store.claim_ongoing_job_trigger("job_2", REL, NOW + 10 + 60_000).unwrap(),
        ClaimOngoingJobOutcome::Expired(job) if job.status == OngoingJobStatus::Expired
    ));
    assert_eq!(
        store.get_ongoing_job("job_2").unwrap().unwrap().status,
        OngoingJobStatus::Expired
    );

    // Expire due updates once and syncs payload/columns.
    let j3 = job("job_3", REL, PEER, 2, NOW + 20);
    assert_eq!(
        store.insert_ongoing_job(&j3).unwrap(),
        InsertOngoingJobOutcome::Inserted
    );
    let expired = store
        .expire_due_ongoing_jobs(REL, NOW + 20 + 60_000)
        .unwrap();
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].id, "job_3");
    assert_eq!(expired[0].status, OngoingJobStatus::Expired);
    assert!(
        store
            .expire_due_ongoing_jobs(REL, NOW + 20 + 60_001)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store.get_ongoing_job("job_3").unwrap().unwrap().status,
        OngoingJobStatus::Expired
    );

    // Cancel outcomes.
    let j4 = job("job_4", REL, PEER, 2, NOW + 30);
    assert_eq!(
        store.insert_ongoing_job(&j4).unwrap(),
        InsertOngoingJobOutcome::Inserted
    );
    let cancelled = store.cancel_ongoing_job("job_4", NOW + 31).unwrap();
    assert!(matches!(
        cancelled,
        CancelOngoingJobOutcome::Cancelled(job) if job.status == OngoingJobStatus::Cancelled
    ));
    assert!(matches!(
        store.cancel_ongoing_job("job_4", NOW + 32).unwrap(),
        CancelOngoingJobOutcome::AlreadyTerminal(job) if job.status == OngoingJobStatus::Cancelled
    ));
    assert_eq!(
        store.cancel_ongoing_job("job_missing", NOW).unwrap(),
        CancelOngoingJobOutcome::NotFound
    );
    let j5 = job("job_5", REL, PEER, 2, NOW + 40);
    assert_eq!(
        store.insert_ongoing_job(&j5).unwrap(),
        InsertOngoingJobOutcome::Inserted
    );
    assert!(matches!(
        store.cancel_ongoing_job("job_5", NOW + 40 + 60_000).unwrap(),
        CancelOngoingJobOutcome::Expired(job) if job.status == OngoingJobStatus::Expired
    ));
    // After all terminal, a new active job can be inserted.
    assert_eq!(
        store
            .insert_ongoing_job(&job("job_6", REL, PEER, 1, NOW + 50))
            .unwrap(),
        InsertOngoingJobOutcome::Inserted
    );
    // get-after-cancel reflects the updated payload, not stale fields.
    assert_eq!(
        store.get_ongoing_job("job_4").unwrap().unwrap().status,
        OngoingJobStatus::Cancelled
    );
}

struct ClaimOngoingJobClaimed {
    job: OngoingJob,
    trigger_index: u32,
}

impl ClaimOngoingJobClaimed {
    fn from(outcome: ClaimOngoingJobOutcome) -> Self {
        match outcome {
            ClaimOngoingJobOutcome::Claimed { job, trigger_index } => Self { job, trigger_index },
            other => panic!("expected claimed, got {other:?}"),
        }
    }
}

#[test]
fn concurrent_job_claims_never_exceed_max_triggers() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("jobs.sqlite");
    {
        let mut store = Store::open(&path).unwrap();
        store
            .upsert_relationship(&stored_relationship(REL, PEER, true))
            .unwrap();
        assert_eq!(
            store
                .insert_ongoing_job(&job("job_race", REL, PEER, 4, NOW))
                .unwrap(),
            InsertOngoingJobOutcome::Inserted
        );
    }
    let threads = 9;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::new();
    for _ in 0..threads {
        let path = path.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let mut store = Store::open(&path).unwrap();
            barrier.wait();
            store.claim_ongoing_job_trigger("job_race", REL, NOW + 1)
        }));
    }
    let mut claimed_indices = Vec::new();
    for handle in handles {
        match handle.join().unwrap().unwrap() {
            ClaimOngoingJobOutcome::Claimed { trigger_index, .. } => {
                claimed_indices.push(trigger_index);
            }
            ClaimOngoingJobOutcome::Exhausted(_) => {}
            other => panic!("unexpected outcome {other:?}"),
        }
    }
    claimed_indices.sort_unstable();
    assert_eq!(claimed_indices, vec![1, 2, 3, 4]);
    let store = Store::open(&path).unwrap();
    let final_job = store.get_ongoing_job("job_race").unwrap().unwrap();
    assert_eq!(final_job.triggers_used, 4);
    assert_eq!(final_job.status, OngoingJobStatus::Exhausted);
}

#[test]
fn job_payload_column_mismatch_is_corrupt() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("jobs-corrupt.sqlite");
    {
        let mut store = Store::open(&path).unwrap();
        store
            .upsert_relationship(&stored_relationship(REL, PEER, true))
            .unwrap();
        assert_eq!(
            store
                .insert_ongoing_job(&job("job_1", REL, PEER, 2, NOW))
                .unwrap(),
            InsertOngoingJobOutcome::Inserted
        );
    }
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute(
            "UPDATE ongoing_jobs SET triggers_used = 1 WHERE id = 'job_1'",
            [],
        )
        .unwrap();
    }
    let mut store = Store::open(&path).unwrap();
    assert!(matches!(
        store.get_ongoing_job("job_1"),
        Err(StoreError::Corrupt(_))
    ));
    assert!(matches!(
        store.claim_ongoing_job_trigger("job_1", REL, NOW + 1),
        Err(StoreError::Corrupt(_))
    ));
}

#[test]
fn revoke_supersede_and_rotation_cancel_active_jobs_atomically() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .upsert_relationship(&stored_relationship("rel-old", "prg_bob", true))
        .unwrap();
    store
        .upsert_relationship(&stored_relationship("rel_keep", "prg_carol", true))
        .unwrap();
    store
        .upsert_relationship(&stored_relationship("rel_old_other", "prg_dave", true))
        .unwrap();
    store
        .insert_ongoing_job(&job("job_bob", "rel-old", "prg_bob", 2, NOW))
        .unwrap();
    store
        .insert_ongoing_job(&job("job_carol", "rel_keep", "prg_carol", 2, NOW))
        .unwrap();

    let (superseded, cancelled) = store
        .upsert_relationship_superseding(&stored_relationship("rel-new", "prg_bob", true), NOW + 10)
        .unwrap();
    assert_eq!(superseded, vec!["rel-old".to_string()]);
    assert_eq!(cancelled.len(), 1);
    assert_eq!(cancelled[0].id, "job_bob");
    assert_eq!(cancelled[0].status, OngoingJobStatus::Cancelled);
    assert_eq!(
        store.get_ongoing_job("job_bob").unwrap().unwrap().status,
        OngoingJobStatus::Cancelled
    );
    assert_eq!(
        store.get_ongoing_job("job_carol").unwrap().unwrap().status,
        OngoingJobStatus::Active
    );
    // list_relationships_for_peer returns all states (current first, old revoked retained).
    let bob_rels = store.list_relationships_for_peer("prg_bob").unwrap();
    let ids: Vec<&str> = bob_rels
        .iter()
        .map(|r| r.relationship.id.as_str())
        .collect();
    assert_eq!(ids, vec!["rel-new", "rel-old"]);

    // Revoke carol: active job cancelled and returned.
    let (newest, revoked, cancelled) = store
        .revoke_relationships_for_peer("prg_carol", NOW + 20)
        .unwrap();
    assert_eq!(revoked, 1);
    assert_eq!(newest.unwrap().relationship.id, "rel_keep");
    assert_eq!(cancelled.len(), 1);
    assert_eq!(cancelled[0].id, "job_carol");
    assert_eq!(
        store.get_ongoing_job("job_carol").unwrap().unwrap().status,
        OngoingJobStatus::Cancelled
    );
    // Idempotent revoke returns no cancelled jobs.
    let (_, revoked, cancelled) = store
        .revoke_relationships_for_peer("prg_carol", NOW + 30)
        .unwrap();
    assert_eq!(revoked, 0);
    assert!(cancelled.is_empty());

    // Revoking another peer cancels its active job and returns it.
    store
        .insert_ongoing_job(&job("job_dave", "rel_old_other", "prg_dave", 2, NOW + 40))
        .unwrap();
    let (_, revoked, cancelled) = store
        .revoke_relationships_for_peer("prg_dave", NOW + 50)
        .unwrap();
    assert_eq!(revoked, 1);
    assert_eq!(cancelled.len(), 1);
    assert_eq!(cancelled[0].id, "job_dave");
    assert_eq!(cancelled[0].status, OngoingJobStatus::Cancelled);
}

#[test]
fn rotation_cancels_active_jobs_atomically() {
    use peergent_store::{DeviceStatus, StoredDevice, StoredIdentity};

    let mut store = Store::open_in_memory().unwrap();
    let old_identity = StoredIdentity {
        agent_id: "prg_alice".to_string(),
        display_name: "Alice".to_string(),
        ed25519_pub: "ed".to_string(),
        x25519_pub: "x".to_string(),
        ml_dsa_pub: "dsa".to_string(),
        ml_kem_pub: "kem".to_string(),
        created_at_ms: 1,
        key_generation: 0,
    };
    let current = StoredDevice {
        device_id: "a".repeat(32),
        display_name: "Current".to_string(),
        status: DeviceStatus::Active,
        is_current: true,
        enrolled_at_ms: NOW,
        revoked_at_ms: None,
    };
    store
        .initialize_identity_with_devices(
            &old_identity,
            &current,
            None,
            "prg_alice",
            "identity_created",
            r#"{"agent_id":"prg_alice"}"#,
            NOW,
        )
        .unwrap();
    store
        .upsert_relationship(&stored_relationship("rel_a", "prg_a", true))
        .unwrap();
    store
        .upsert_relationship(&stored_relationship("rel_b", "prg_b", true))
        .unwrap();
    assert_eq!(
        store
            .insert_ongoing_job(&job("job_a", "rel_a", "prg_a", 2, NOW))
            .unwrap(),
        InsertOngoingJobOutcome::Inserted
    );
    assert_eq!(
        store
            .insert_ongoing_job(&job("job_b", "rel_b", "prg_b", 2, NOW))
            .unwrap(),
        InsertOngoingJobOutcome::Inserted
    );
    let mut new_identity = old_identity;
    new_identity.key_generation = 1;
    let outcome = store
        .rotate_identity_and_revoke(
            &new_identity,
            &current.device_id,
            None,
            "sha256:old",
            "sha256:new",
            "fresh",
            "fresh",
            "fresh",
            NOW + 100,
        )
        .unwrap();
    assert_eq!(outcome.revoked_relationships, 2);
    assert_eq!(outcome.cancelled_jobs.len(), 2);
    for job in &outcome.cancelled_jobs {
        assert_eq!(job.status, OngoingJobStatus::Cancelled);
        assert_eq!(job.updated_at_ms, NOW + 100);
        let stored_job = store.get_ongoing_job(&job.id).unwrap().unwrap();
        assert_eq!(stored_job.status, OngoingJobStatus::Cancelled);
        assert_eq!(stored_job.updated_at_ms, NOW + 100);
    }
}

#[test]
fn legacy_oversized_rule_remains_listable_and_usable() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .upsert_relationship(&stored_relationship(REL, PEER, true))
        .unwrap();
    // Simulate a pre-v8 row written before the 500-char write cap existed.
    let mut legacy = rule(
        "rule_legacy_big",
        REL,
        RuleEffect::Allow,
        &["message"],
        None,
    );
    legacy.text = format!("Legacy-{}", "r".repeat(600));
    assert!(legacy.text.chars().count() > 500);
    store.upsert_rule(&legacy).unwrap();
    assert_eq!(store.get_rule("rule_legacy_big").unwrap().unwrap(), legacy);
    let listed = store.list_rules(REL).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, "rule_legacy_big");
    assert!(listed[0].covers(Capability::ChatSend, &["message".to_string()], NOW));
}

#[test]
fn insert_job_rechecks_active_relationship_and_peer_in_transaction() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .upsert_relationship(&stored_relationship("rel-1", "prg_bob", true))
        .unwrap();
    store.revoke_relationships_for_peer("prg_bob", NOW).unwrap();
    assert_eq!(
        store
            .insert_ongoing_job(&job("job_revoked", "rel-1", "prg_bob", 2, NOW).clone())
            .unwrap(),
        InsertOngoingJobOutcome::RelationshipInactive
    );
    assert!(store.get_ongoing_job("job_revoked").unwrap().is_none());

    // Active relationship but mismatched peer id is also rejected.
    store
        .upsert_relationship(&stored_relationship("rel-2", "prg_bob", true))
        .unwrap();
    assert_eq!(
        store
            .insert_ongoing_job(&job("job_wrong_peer", "rel-2", "prg_other", 2, NOW))
            .unwrap(),
        InsertOngoingJobOutcome::RelationshipInactive
    );
    assert!(store.get_ongoing_job("job_wrong_peer").unwrap().is_none());

    assert_eq!(
        store
            .insert_ongoing_job(&job("job_ok", "rel-2", "prg_bob", 2, NOW))
            .unwrap(),
        InsertOngoingJobOutcome::Inserted
    );
    assert_eq!(
        store
            .insert_ongoing_job(&job("job_dup", "rel-2", "prg_bob", 2, NOW))
            .unwrap(),
        InsertOngoingJobOutcome::ActiveJobExists
    );
}
