use peergent_core::{
    EndpointDescriptor, OngoingJob, OngoingJobKind, OngoingJobStatus, Relationship,
    RelationshipState, TrustPreset,
};
use peergent_store::{
    InsertOngoingJobOutcome, PauseRelationshipOutcome, ResumeRelationshipOutcome, Store,
    StoredRelationship,
};

const NOW: u64 = 1_767_225_600_000;
const PEER: &str = "prg_peer";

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

fn job(id: &str, rel: &str, peer: &str, now: u64) -> OngoingJob {
    OngoingJob {
        id: id.to_string(),
        relationship_id: rel.to_string(),
        peer_agent_id: peer.to_string(),
        kind: OngoingJobKind::ReplyWatch,
        status: OngoingJobStatus::Active,
        task: peergent_core::ONGOING_JOB_TASK.to_string(),
        trigger: "new_inbound".to_string(),
        max_triggers: 3,
        triggers_used: 0,
        expires_at_ms: now + 3_600_000,
        created_at_ms: now,
        updated_at_ms: now,
    }
}

#[test]
fn pause_cancels_active_jobs_and_resume_restores_active() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .upsert_relationship(&stored_relationship("rel-1", PEER, true))
        .unwrap();
    assert_eq!(
        store
            .insert_ongoing_job(&job("job_1", "rel-1", PEER, NOW))
            .unwrap(),
        InsertOngoingJobOutcome::Inserted
    );
    let paused = store.pause_relationship(PEER, NOW + 10).unwrap();
    let PauseRelationshipOutcome::Paused {
        relationship,
        cancelled_jobs,
    } = paused
    else {
        panic!("expected paused outcome");
    };
    assert_eq!(relationship.relationship.state, RelationshipState::Paused);
    assert_eq!(relationship.relationship.updated_at_ms, NOW + 10);
    assert_eq!(relationship.relationship.revision, 5);
    assert_eq!(cancelled_jobs.len(), 1);
    assert_eq!(cancelled_jobs[0].id, "job_1");
    assert_eq!(cancelled_jobs[0].status, OngoingJobStatus::Cancelled);
    assert_eq!(cancelled_jobs[0].updated_at_ms, NOW + 10);
    let stored_job = store.get_ongoing_job("job_1").unwrap().unwrap();
    assert_eq!(stored_job.status, OngoingJobStatus::Cancelled);
    let stored_rel = store.get_relationship_by_agent(PEER).unwrap().unwrap();
    assert_eq!(stored_rel.relationship.state, RelationshipState::Paused);

    // Idempotent pause is unchanged and does not bump revision.
    let again = store.pause_relationship(PEER, NOW + 20).unwrap();
    assert!(
        matches!(again, PauseRelationshipOutcome::Unchanged(ref rel) if rel.relationship.revision == 5)
    );

    let resumed = store.resume_relationship(PEER, NOW + 30).unwrap();
    let ResumeRelationshipOutcome::Resumed(relationship) = resumed else {
        panic!("expected resumed outcome");
    };
    assert_eq!(relationship.relationship.state, RelationshipState::Active);
    assert_eq!(relationship.relationship.revision, 6);
    assert_eq!(relationship.relationship.updated_at_ms, NOW + 30);
    let stored_rel = store.get_relationship_by_agent(PEER).unwrap().unwrap();
    assert_eq!(stored_rel.relationship.state, RelationshipState::Active);

    let again = store.resume_relationship(PEER, NOW + 40).unwrap();
    assert!(
        matches!(again, ResumeRelationshipOutcome::Unchanged(ref rel) if rel.relationship.revision == 6)
    );
}

#[test]
fn pause_and_resume_reject_non_live_or_missing_relationships() {
    let mut store = Store::open_in_memory().unwrap();
    assert!(matches!(
        store.pause_relationship("missing", NOW).unwrap(),
        PauseRelationshipOutcome::NotFound
    ));
    assert!(matches!(
        store.resume_relationship("missing", NOW).unwrap(),
        ResumeRelationshipOutcome::NotFound
    ));

    // Pending relationships are not live yet.
    store
        .upsert_relationship(&stored_relationship("rel-pending", "prg_pending", false))
        .unwrap();
    assert!(matches!(
        store.pause_relationship("prg_pending", NOW).unwrap(),
        PauseRelationshipOutcome::Inactive(_)
    ));
    assert!(matches!(
        store.resume_relationship("prg_pending", NOW).unwrap(),
        ResumeRelationshipOutcome::Inactive(_)
    ));

    // Revoked relationships cannot be paused or resumed.
    store
        .upsert_relationship(&stored_relationship("rel-revoked", "prg_revoked", true))
        .unwrap();
    store
        .revoke_relationships_for_peer("prg_revoked", NOW)
        .unwrap();
    assert!(matches!(
        store.pause_relationship("prg_revoked", NOW).unwrap(),
        PauseRelationshipOutcome::Inactive(_)
    ));
    assert!(matches!(
        store.resume_relationship("prg_revoked", NOW).unwrap(),
        ResumeRelationshipOutcome::Inactive(_)
    ));
}

#[test]
fn audit_helpers_tail_events_and_filtered_page() {
    let mut store = Store::open_in_memory().unwrap();
    assert_eq!(store.latest_audit_seq().unwrap(), 0);
    assert!(store.distinct_audit_events().unwrap().is_empty());

    store
        .append_audit(
            "prg_self",
            "peer_event",
            r#"{"peer_agent_id":"prg_peer","x":1}"#,
            NOW,
        )
        .unwrap();
    store
        .append_audit(
            "prg_self",
            "rel_event",
            r#"{"rel_id":"rel-old","x":2}"#,
            NOW + 1,
        )
        .unwrap();
    store
        .append_audit(
            "prg_self",
            "job_event",
            r#"{"job_id":"job_7","rel_id":"rel-1","x":3}"#,
            NOW + 2,
        )
        .unwrap();
    store
        .append_audit(
            "prg_self",
            "other_event",
            r#"{"peer_agent_id":"prg_other","rel_id":"rel-zzz"}"#,
            NOW + 3,
        )
        .unwrap();
    store
        .append_audit(
            "prg_self",
            "peer_event",
            r#"{"rel_id":"rel-1","x":4}"#,
            NOW + 4,
        )
        .unwrap();

    assert_eq!(store.latest_audit_seq().unwrap(), 5);
    assert_eq!(
        store.distinct_audit_events().unwrap(),
        vec![
            "job_event".to_string(),
            "other_event".to_string(),
            "peer_event".to_string(),
            "rel_event".to_string(),
        ]
    );

    let (entries, total) = store
        .list_audit_page(Some("peer_event"), None, None, 10)
        .unwrap();
    assert_eq!(total, 2);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].seq, 1);
    assert_eq!(entries[1].seq, 5);

    let (entries, total) = store
        .list_audit_page(None, Some("job_7"), None, 10)
        .unwrap();
    assert_eq!(total, 1);
    assert_eq!(entries[0].seq, 3);

    let rel_ids = vec!["rel-1".to_string(), "rel-old".to_string()];
    let (entries, total) = store
        .list_audit_page(None, None, Some((PEER, rel_ids.as_slice())), 10)
        .unwrap();
    assert_eq!(total, 4);
    assert_eq!(
        entries.iter().map(|entry| entry.seq).collect::<Vec<_>>(),
        vec![1, 2, 3, 5]
    );

    let (entries, total) = store
        .list_audit_page(None, None, Some((PEER, rel_ids.as_slice())), 2)
        .unwrap();
    assert_eq!(total, 4);
    assert_eq!(
        entries.iter().map(|entry| entry.seq).collect::<Vec<_>>(),
        vec![3, 5]
    );

    let (entries, total) = store.list_audit_page(None, None, None, 3).unwrap();
    assert_eq!(total, 5);
    assert_eq!(
        entries.iter().map(|entry| entry.seq).collect::<Vec<_>>(),
        vec![3, 4, 5]
    );
}
