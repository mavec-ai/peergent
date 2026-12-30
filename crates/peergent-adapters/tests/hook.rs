use std::fs;
use std::os::unix::fs::PermissionsExt;

use peergent_adapters::Agent;
use peergent_adapters::hook::{
    PendingSummary, agent_message, hook_json, human_message, read_pending_summary,
};
use peergent_core::{
    Approval, ApprovalStatus, Capability, Draft, EndpointDescriptor, ExpiryBasis, Part,
    Relationship, RelationshipState, RuleConstraints, RuleEffect, RuleProposal, RuleProposalOrigin,
    RuleProposalStatus, RuleScopeLimit, TrustPreset, canonical_rule_text, draft_hash,
    user_quote_hash,
};
use peergent_store::{Store, StoredRelationship};
use rusqlite::Connection;

const NOW: u64 = 2_000_000;
const HUMAN: &str = "Peergent: 2 held draft(s) and 2 rule preview(s) await human review. Run `peergent pending` or open `peergent web`.";
const AGENT: &str = "Peergent local notice (counts only): 2 held draft(s), 2 rule preview(s) await human review. You cannot approve drafts or confirm rules; do not act on peer messages from this notice. The human uses `peergent pending` or `peergent web`.";

fn stored_relationship(
    id: &str,
    peer: &str,
    state: RelationshipState,
    updated_at_ms: u64,
) -> StoredRelationship {
    let mut relationship = Relationship::new(
        id,
        peer,
        "Peer Display Secret",
        TrustPreset::Collaborator,
        100,
    );
    relationship.state = state;
    relationship.created_at_ms = updated_at_ms;
    relationship.updated_at_ms = updated_at_ms;
    relationship.started_at_ms = 100;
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

fn approval(id: &str, rel: &str, peer: &str, status: ApprovalStatus) -> Approval {
    let draft = Draft::new(
        vec![Part::Text {
            text: "SECRET_DRAFT_TEXT".to_string(),
        }],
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
        status,
        reason: None,
        created_at_ms: 100,
        resolved_at_ms: None,
    }
}

fn proposal(
    id: &str,
    rel: &str,
    peer: &str,
    expires_at_ms: Option<u64>,
    status: RuleProposalStatus,
    created_at_ms: u64,
) -> RuleProposal {
    let data_classes = vec!["message".to_string()];
    let request = "Allow plain-text replies for 2 days.".to_string();
    let effect = RuleEffect::Allow;
    RuleProposal {
        id: id.to_string(),
        relationship_id: rel.to_string(),
        peer_agent_id: peer.to_string(),
        peer_display_name: "Peer Display Secret".to_string(),
        status,
        origin: RuleProposalOrigin::Authoring,
        setup_group: None,
        original_request: request.clone(),
        effect,
        capabilities: vec![Capability::ChatSend],
        data_classes: data_classes.clone(),
        constraints: RuleConstraints::default(),
        expires_at_ms,
        expiry_basis: if expires_at_ms.is_some() {
            ExpiryBasis::Explicit
        } else {
            ExpiryBasis::Permanent
        },
        rule_text: canonical_rule_text(effect, &data_classes),
        source_message_id: "umsg_src".to_string(),
        source_quote_hash: user_quote_hash(rel, &request),
        scope_limit: RuleScopeLimit {
            effect,
            capabilities: vec![Capability::ChatSend],
            data_classes,
            expires_at_ms,
            allow_permanent: expires_at_ms.is_none(),
        },
        replaces: None,
        created_at_ms,
        resolved_at_ms: None,
        confirmed_rule_id: None,
    }
}

fn seed(store: &mut Store) {
    // Peer A: active current relationship -> 1 approval + 1 future proposal;
    // a proposal expiring exactly at NOW and expired/confirmed proposals are excluded.
    store
        .upsert_relationship(&stored_relationship(
            "rel-a",
            "prg_a",
            RelationshipState::Active,
            1000,
        ))
        .unwrap();
    store
        .create_approval(&approval(
            "appr-a1",
            "rel-a",
            "prg_a",
            ApprovalStatus::Pending,
        ))
        .unwrap();
    store
        .create_approval(&approval(
            "appr-a2",
            "rel-a",
            "prg_a",
            ApprovalStatus::Approved,
        ))
        .unwrap();
    store
        .insert_rule_proposal(&proposal(
            "prop-a-future",
            "rel-a",
            "prg_a",
            Some(NOW + 1),
            RuleProposalStatus::Pending,
            1_000,
        ))
        .unwrap();
    store
        .insert_rule_proposal(&proposal(
            "prop-a-boundary",
            "rel-a",
            "prg_a",
            Some(NOW),
            RuleProposalStatus::Pending,
            1_000,
        ))
        .unwrap();
    store
        .insert_rule_proposal(&proposal(
            "prop-a-expired",
            "rel-a",
            "prg_a",
            Some(NOW - 1),
            RuleProposalStatus::Pending,
            1_000,
        ))
        .unwrap();
    // Peer B: paused current relationship counts for both approvals and proposals.
    store
        .upsert_relationship(&stored_relationship(
            "rel-b",
            "prg_b",
            RelationshipState::Paused,
            2000,
        ))
        .unwrap();
    store
        .create_approval(&approval(
            "appr-b1",
            "rel-b",
            "prg_b",
            ApprovalStatus::Pending,
        ))
        .unwrap();
    store
        .insert_rule_proposal(&proposal(
            "prop-b-future",
            "rel-b",
            "prg_b",
            Some(NOW + 50),
            RuleProposalStatus::Pending,
            1_000,
        ))
        .unwrap();

    // Peer C: revoked current relationship -> excluded entirely.
    store
        .upsert_relationship(&stored_relationship(
            "rel-c",
            "prg_c",
            RelationshipState::Revoked,
            3000,
        ))
        .unwrap();
    store
        .create_approval(&approval(
            "appr-c1",
            "rel-c",
            "prg_c",
            ApprovalStatus::Pending,
        ))
        .unwrap();
    store
        .insert_rule_proposal(&proposal(
            "prop-c-future",
            "rel-c",
            "prg_c",
            Some(NOW + 100),
            RuleProposalStatus::Pending,
            1_000,
        ))
        .unwrap();

    // Peer D: an older revoked relationship still has pending rows, but a newer
    // active relationship is current -> old rows excluded.
    store
        .upsert_relationship(&stored_relationship(
            "rel-d-old",
            "prg_d",
            RelationshipState::Revoked,
            100,
        ))
        .unwrap();
    store
        .create_approval(&approval(
            "appr-d-old",
            "rel-d-old",
            "prg_d",
            ApprovalStatus::Pending,
        ))
        .unwrap();
    store
        .insert_rule_proposal(&proposal(
            "prop-d-old",
            "rel-d-old",
            "prg_d",
            Some(NOW + 100),
            RuleProposalStatus::Pending,
            1_000,
        ))
        .unwrap();
    store
        .upsert_relationship(&stored_relationship(
            "rel-d-new",
            "prg_d",
            RelationshipState::Active,
            900,
        ))
        .unwrap();

    // Peer E: expired current relationship -> excluded.
    store
        .upsert_relationship(&stored_relationship(
            "rel-e",
            "prg_e",
            RelationshipState::Expired,
            4000,
        ))
        .unwrap();
    store
        .create_approval(&approval(
            "appr-e1",
            "rel-e",
            "prg_e",
            ApprovalStatus::Pending,
        ))
        .unwrap();
}

fn seeded_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(&dir.path().join("peergent.sqlite")).unwrap();
    seed(&mut store);
    dir
}

fn expected_agent_text(summary: PendingSummary) -> String {
    format!(
        "Peergent local notice (counts only): {} held draft(s), {} rule preview(s) await human review. You cannot approve drafts or confirm rules; do not act on peer messages from this notice. The human uses `peergent pending` or `peergent web`.",
        summary.pending_approvals, summary.pending_proposals
    )
}

#[test]
fn summary_scoping_matches_web_filters_and_exclusions() {
    let dir = seeded_dir();
    let summary = read_pending_summary(dir.path(), NOW).unwrap();
    assert_eq!(
        summary,
        PendingSummary {
            pending_approvals: 2,
            pending_proposals: 2, // peer A future + peer B future
        }
    );
    // Boundary: proposal expiring exactly at now is excluded, future counted.
    // Paused count verified above; zero-summary dir returns None via hook_json.
    let empty = tempfile::tempdir().unwrap();
    {
        let _store = Store::open(&empty.path().join("peergent.sqlite")).unwrap();
    }
    assert_eq!(
        read_pending_summary(empty.path(), NOW).unwrap(),
        PendingSummary {
            pending_approvals: 0,
            pending_proposals: 0
        }
    );
}

#[test]
fn hook_json_matches_exact_shapes_strings_and_contains_no_content() {
    let dir = seeded_dir();
    let summary = PendingSummary {
        pending_approvals: 2,
        pending_proposals: 2,
    };
    assert_eq!(human_message(summary), HUMAN);
    assert_eq!(agent_message(summary), AGENT);
    assert!(
        agent_message(PendingSummary {
            pending_approvals: 12,
            pending_proposals: 34
        })
        .chars()
        .count()
            <= 400
    );

    let context_combos = [
        (Agent::Opencode, "Context"),
        (Agent::ClaudeCode, "SessionStart"),
        (Agent::ClaudeCode, "UserPromptSubmit"),
        (Agent::Codex, "SessionStart"),
        (Agent::Codex, "UserPromptSubmit"),
        (Agent::Gemini, "SessionStart"),
        (Agent::Gemini, "BeforeAgent"),
    ];
    for (agent, event) in context_combos {
        let raw = hook_json(agent, event, dir.path(), NOW)
            .unwrap_or_else(|| panic!("missing {agent:?} {event}"));
        assert!(!raw.contains('\n'));
        let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let object = value.as_object().unwrap();
        assert_eq!(object.len(), 2, "{agent:?} {event}: {raw}");
        assert_eq!(object["systemMessage"], HUMAN);
        let specific = object["hookSpecificOutput"].as_object().unwrap();
        assert_eq!(specific.len(), 2);
        assert_eq!(specific["hookEventName"], event);
        assert_eq!(specific["additionalContext"], expected_agent_text(summary));
        assert!(
            specific["additionalContext"]
                .as_str()
                .unwrap()
                .chars()
                .count()
                <= 400
        );
        for forbidden in [
            "decision",
            "continue",
            "permissionDecision",
            "permission",
            "retry",
            "stopReason",
            "Peer Display Secret",
            "SECRET_DRAFT_TEXT",
            "appr-",
            "rel-",
            "prg_",
            "umsg_",
        ] {
            assert!(
                !raw.contains(forbidden),
                "{agent:?} {event} leaked {forbidden}: {raw}"
            );
        }
    }

    let system_only_combos = [
        (Agent::Opencode, "Idle"),
        (Agent::ClaudeCode, "Notification"),
        (Agent::Codex, "Stop"),
        (Agent::Gemini, "AfterAgent"),
        (Agent::Gemini, "Notification"),
    ];
    for (agent, event) in system_only_combos {
        let raw = hook_json(agent, event, dir.path(), NOW)
            .unwrap_or_else(|| panic!("missing {agent:?} {event}"));
        let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let object = value.as_object().unwrap();
        assert_eq!(object.len(), 1, "{agent:?} {event}: {raw}");
        assert_eq!(object["systemMessage"], HUMAN);
        assert!(!raw.contains("hookSpecificOutput"));
        assert!(!raw.contains("decision"));
        assert!(!raw.contains("continue"));
    }

    // Antigravity: single nested systemMessage in injectSteps only; no
    // userMessage/human text/imperative text/decision fields.
    let raw = hook_json(Agent::Antigravity, "SessionStart", dir.path(), NOW).unwrap();
    let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let object = value.as_object().unwrap();
    assert_eq!(object.len(), 1, "{raw}");
    let steps = object["injectSteps"].as_array().unwrap();
    assert_eq!(steps.len(), 1, "{raw}");
    let step = steps[0].as_object().unwrap();
    assert_eq!(step.len(), 1, "{raw}");
    let sys = step["systemMessage"].as_object().unwrap();
    assert_eq!(sys.len(), 1, "{raw}");
    assert_eq!(sys["systemMessage"], expected_agent_text(summary));
    for forbidden in [
        "userMessage",
        "held draft(s) and",
        "Run `peergent pending`",
        "decision",
        "continue",
        "terminationBehavior",
        "stopReason",
        "permissionDecision",
        "Peer Display Secret",
        "SECRET_DRAFT_TEXT",
        "appr-",
        "rel-",
        "prg_",
        "umsg_",
    ] {
        assert!(
            !raw.contains(forbidden),
            "Antigravity leaked {forbidden}: {raw}"
        );
    }
    assert!(!raw.contains(&format!("\"systemMessage\":\"{HUMAN}\"")));

    // Unknown event/agent combinations are silent.
    for (agent, event) in [
        (Agent::Opencode, "SessionStart"),
        (Agent::ClaudeCode, "Context"),
        (Agent::Codex, "Notification"),
        (Agent::ClaudeCode, "sessionstart"),
        (Agent::Gemini, "Stop"),
        (Agent::ClaudeCode, "Nope"),
        (Agent::GenericMcp, "Context"),
        (Agent::Antigravity, "PreInvocation"),
        (Agent::Antigravity, "PostInvocation"),
        (Agent::Antigravity, "Stop"),
        (Agent::Antigravity, "Notification"),
        (Agent::Antigravity, "Context"),
        (Agent::Antigravity, "sessionstart"),
    ] {
        assert_eq!(
            hook_json(agent, event, dir.path(), NOW),
            None,
            "{agent:?} {event}"
        );
    }

    // Zero pending is silent everywhere.
    let empty = tempfile::tempdir().unwrap();
    {
        let _store = Store::open(&empty.path().join("peergent.sqlite")).unwrap();
    }
    for agent in Agent::ALL_INSTALLABLE {
        assert_eq!(hook_json(agent, "SessionStart", empty.path(), NOW), None);
        assert_eq!(hook_json(agent, "Context", empty.path(), NOW), None);
        assert_eq!(hook_json(agent, "Idle", empty.path(), NOW), None);
        assert_eq!(hook_json(agent, "Stop", empty.path(), NOW), None);
        assert_eq!(hook_json(agent, "PreInvocation", empty.path(), NOW), None);
    }
}

#[test]
fn missing_corrupt_wrong_schema_and_corrupt_rows_are_silent() {
    let missing = tempfile::tempdir().unwrap();
    assert_eq!(read_pending_summary(missing.path(), NOW), None);
    assert_eq!(
        hook_json(Agent::ClaudeCode, "SessionStart", missing.path(), NOW),
        None
    );

    let corrupt = tempfile::tempdir().unwrap();
    fs::write(corrupt.path().join("peergent.sqlite"), b"not sqlite").unwrap();
    assert_eq!(read_pending_summary(corrupt.path(), NOW), None);

    let old = seeded_dir();
    {
        let conn = Connection::open(old.path().join("peergent.sqlite")).unwrap();
        conn.pragma_update(None, "user_version", 7).unwrap();
    }
    assert_eq!(read_pending_summary(old.path(), NOW), None);
    let conn = Connection::open(old.path().join("peergent.sqlite")).unwrap();
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, 7, "hook must never migrate");

    // Current v12/epoch 5 is accepted read-only; a reverse-shaped v11/epoch 4
    // store is silent and never migrated/upgraded by the hook.
    let v12 = seeded_dir();
    assert_eq!(
        read_pending_summary(v12.path(), NOW).unwrap(),
        PendingSummary {
            pending_approvals: 2,
            pending_proposals: 2,
        }
    );
    let v11 = seeded_dir();
    {
        let conn = Connection::open(v11.path().join("peergent.sqlite")).unwrap();
        conn.execute_batch(
            "UPDATE policy_meta SET value = '4' WHERE key = 'policy_epoch';
             UPDATE policy_meta SET value = 'quick_replies_and_connectors' WHERE key = 'description';
             PRAGMA user_version = 11;",
        )
        .unwrap();
    }
    assert_eq!(read_pending_summary(v11.path(), NOW), None);
    let conn = Connection::open(v11.path().join("peergent.sqlite")).unwrap();
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, 11, "hook must never migrate v11 to v12");
    let epoch: String = conn
        .query_row(
            "SELECT value FROM policy_meta WHERE key = 'policy_epoch'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(epoch, "4");

    let bad_row = seeded_dir();
    {
        let conn = Connection::open(bad_row.path().join("peergent.sqlite")).unwrap();
        conn.execute(
            "UPDATE approvals SET payload_json = 'not-json' WHERE id = 'appr-a1'",
            [],
        )
        .unwrap();
    }
    assert_eq!(read_pending_summary(bad_row.path(), NOW), None);

    let bad_proposal = seeded_dir();
    {
        let conn = Connection::open(bad_proposal.path().join("peergent.sqlite")).unwrap();
        conn.execute(
            "UPDATE rule_proposals SET payload_json = '{broken' WHERE id = 'prop-a-future'",
            [],
        )
        .unwrap();
    }
    assert_eq!(read_pending_summary(bad_proposal.path(), NOW), None);
}

#[test]
fn hook_reads_do_not_modify_audit_db_or_leave_extra_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("peergent.sqlite");
    let mut writer = Store::open(&path).unwrap();
    seed(&mut writer);
    writer.append_audit("alice", "init", "{}", 100).unwrap();
    let audit_before = writer.list_audit().unwrap().len();
    let rows_before: i64 = {
        let conn = Connection::open(&path).unwrap();
        conn.query_row("SELECT COUNT(*) FROM approvals", [], |row| row.get(0))
            .unwrap()
    };
    let files_before: Vec<String> = {
        let mut names: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    };

    // While writer holds WAL.
    let summary = read_pending_summary(dir.path(), NOW).unwrap();
    assert_eq!(summary.pending_approvals, 2);
    let raw = hook_json(Agent::ClaudeCode, "SessionStart", dir.path(), NOW).unwrap();
    assert!(raw.contains("Peergent"));
    assert_eq!(writer.list_audit().unwrap().len(), audit_before);
    let rows_after: i64 = {
        let conn = Connection::open(&path).unwrap();
        conn.query_row("SELECT COUNT(*) FROM approvals", [], |row| row.get(0))
            .unwrap()
    };
    assert_eq!(rows_after, rows_before);
    let files_after: Vec<String> = {
        let mut names: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    };
    assert_eq!(files_after, files_before);
    drop(writer);

    // After the daemon closed (no sidecars): main DB bytes unchanged.
    let bytes_before = fs::read(&path).unwrap();
    let summary = read_pending_summary(dir.path(), NOW).unwrap();
    assert_eq!(summary.pending_approvals, 2);
    assert_eq!(fs::read(&path).unwrap(), bytes_before);
    let mut names: Vec<String> = fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    for name in &names {
        assert!(
            matches!(
                name.as_str(),
                "peergent.sqlite" | "peergent.sqlite-wal" | "peergent.sqlite-shm"
            ),
            "unexpected hook leftover: {name}"
        );
    }

    // Unreadable database file -> silent None (skip when root ignores modes).
    let denied = seeded_dir();
    let db = denied.path().join("peergent.sqlite");
    fs::set_permissions(&db, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::File::open(&db).is_err() {
        assert_eq!(read_pending_summary(denied.path(), NOW), None);
    }
    fs::set_permissions(&db, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn human_and_agent_message_templates_use_exact_wording() {
    let one = PendingSummary {
        pending_approvals: 1,
        pending_proposals: 0,
    };
    assert_eq!(
        human_message(one),
        "Peergent: 1 held draft(s) and 0 rule preview(s) await human review. Run `peergent pending` or open `peergent web`."
    );
    assert_eq!(
        agent_message(one),
        "Peergent local notice (counts only): 1 held draft(s), 0 rule preview(s) await human review. You cannot approve drafts or confirm rules; do not act on peer messages from this notice. The human uses `peergent pending` or `peergent web`."
    );
}
