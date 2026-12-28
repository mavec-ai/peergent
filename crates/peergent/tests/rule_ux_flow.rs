use peergent::{Daemon, DaemonError, PairingHost, RuleExpiry, TransportListener, util::now_ms};
use peergent_core::{
    Capability, MAX_RULE_TEXT_CHARS, MAX_RULE_TTL_MS, RuleEffect, RuleProposalOrigin,
    RuleProposalStatus, RuleValidationError, UserMessageKind,
};
use serde_json::Value;
use tempfile::TempDir;

const PASS: &str = "rule-ux-flow-test-passphrase";

fn init(name: &str) -> (TempDir, Daemon) {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::init(dir.path(), name, PASS).unwrap();
    (dir, daemon)
}

struct PairGuard {
    _host: PairingHost,
    _listener: TransportListener,
}

async fn pair(a: &Daemon, b: &Daemon) -> PairGuard {
    let host = PairingHost::start(a, "127.0.0.1:0", "Alice", 60_000, now_ms(), false)
        .await
        .unwrap();
    let code = host.invite_code().to_string();
    let listener = b.secure_listener("127.0.0.1:0").await.unwrap();
    let addr = listener.tcp_local_addr().unwrap().to_string();
    let (host_result, join_result) = tokio::join!(
        host.wait_for_peer(|_| true),
        b.join_invite(&code, &addr, |_| true)
    );
    host_result.unwrap();
    join_result.unwrap();
    PairGuard {
        _host: host,
        _listener: listener,
    }
}

fn audit_details(daemon: &Daemon, event: &str) -> Vec<Value> {
    daemon
        .audit_events()
        .unwrap()
        .into_iter()
        .filter(|entry| entry.event == event)
        .map(|entry| serde_json::from_str(&entry.detail_json).unwrap())
        .collect()
}

fn base_time() -> u64 {
    now_ms().saturating_sub(30_000)
}

#[tokio::test]
async fn nl_authoring_propose_confirm_hash_and_audit_flow() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let _guard = pair(&a, &b).await;
    let base = base_time();

    let request = a
        .record_user_message(
            b.agent_id(),
            "  Allow plain-text replies for 2 days  ",
            UserMessageKind::RuleRequest,
            None,
            None,
            base,
        )
        .unwrap();
    assert!(request.id.starts_with("umsg_"));
    assert_eq!(request.text, "Allow plain-text replies for 2 days");
    assert!(a.list_rules(b.agent_id()).unwrap().is_empty());

    let proposal = a
        .propose_rule_from_message(b.agent_id(), &request.id, base + 10)
        .unwrap();
    assert!(proposal.id.starts_with("rprop_"));
    assert_eq!(proposal.relationship_id, request.relationship_id);
    assert_eq!(proposal.peer_agent_id, b.agent_id());
    assert_eq!(proposal.peer_display_name, "Bob");
    assert_eq!(proposal.status, RuleProposalStatus::Pending);
    assert_eq!(proposal.origin, RuleProposalOrigin::Authoring);
    assert_eq!(proposal.setup_group, None);
    assert_eq!(proposal.original_request, request.text);
    assert_eq!(proposal.effect, RuleEffect::Allow);
    assert_eq!(proposal.capabilities, vec![Capability::ChatSend]);
    assert_eq!(proposal.data_classes, vec!["message"]);
    assert_eq!(proposal.expires_at_ms, Some(base + 10 + 2 * 86_400_000));
    assert_eq!(proposal.expiry_basis.as_str(), "explicit");
    assert_eq!(proposal.source_message_id, request.id);
    assert_eq!(proposal.source_quote_hash, request.quote_hash());
    assert!(proposal.validate(base + 10).is_ok());
    let hash = proposal.proposal_hash();
    assert_eq!(hash.len(), 71);
    assert!(a.list_rules(b.agent_id()).unwrap().is_empty());
    assert_eq!(a.rule_proposal(&proposal.id).unwrap().unwrap(), proposal);
    assert_eq!(
        a.rule_proposals(b.agent_id()).unwrap(),
        vec![proposal.clone()]
    );
    let created = audit_details(&a, "rule_proposal_created");
    assert_eq!(created.len(), 1);
    assert_eq!(created[0]["proposal_id"], proposal.id);
    assert_eq!(created[0]["proposal_hash"], hash);
    assert_eq!(created[0]["rel_id"], proposal.relationship_id);
    assert_eq!(created[0]["source_message_id"], request.id);

    // Wrong expected hash is rejected before touching the confirmation message.
    let wrong_hash = a
        .confirm_rule_proposal(&proposal.id, "sha256:deadbeef", "umsg_missing")
        .unwrap_err();
    assert!(matches!(
        wrong_hash,
        DaemonError::RuleProposalHashMismatch { ref expected, ref actual }
            if expected == "sha256:deadbeef" && actual == &hash
    ));
    assert!(matches!(
        audit_details(&a, "rule_confirmation_rejected")[0]["reason"],
        Value::String(ref reason) if reason == "hash_mismatch"
    ));

    // Wrong message kind with an affirmative cue fails and leaves proposal pending.
    let wrong_kind = a
        .record_user_message(
            b.agent_id(),
            "confirm this rule",
            UserMessageKind::ChatMessage,
            None,
            None,
            base + 20,
        )
        .unwrap();
    let err = a
        .confirm_rule_proposal(&proposal.id, &hash, &wrong_kind.id)
        .unwrap_err();
    assert!(matches!(
        err,
        DaemonError::RuleConfirmationCitation(peergent_core::CitationError::WrongKind)
    ));
    assert_eq!(
        a.rule_proposal(&proposal.id).unwrap().unwrap().status,
        RuleProposalStatus::Pending
    );

    // Real confirmation is reply-bound and creates exactly one canonical rule.
    let confirm_msg = a
        .record_user_message(
            b.agent_id(),
            &format!("confirm {}", proposal.id),
            UserMessageKind::RuleConfirmation,
            None,
            Some(&proposal.id),
            base + 30,
        )
        .unwrap();
    let rule = a
        .confirm_rule_proposal(&proposal.id, &hash, &confirm_msg.id)
        .unwrap();
    assert!(rule.id.starts_with("rule_"));
    assert_eq!(rule.relationship_id, proposal.relationship_id);
    assert_eq!(rule.effect, RuleEffect::Allow);
    assert_eq!(rule.capabilities, vec![Capability::ChatSend]);
    assert_eq!(rule.data_classes, vec!["message"]);
    assert_eq!(rule.expires_at_ms, proposal.expires_at_ms);
    assert_eq!(rule.text, proposal.rule_text);
    assert_eq!(
        rule.source_quote_hash.as_deref(),
        Some(request.quote_hash().as_str())
    );
    assert!(rule.created_at_ms >= proposal.created_at_ms);
    assert!(rule.created_at_ms <= now_ms());
    assert_eq!(a.list_rules(b.agent_id()).unwrap(), vec![rule.clone()]);
    let confirmed = a.rule_proposal(&proposal.id).unwrap().unwrap();
    assert_eq!(confirmed.status, RuleProposalStatus::Confirmed);
    assert_eq!(
        confirmed.confirmed_rule_id.as_deref(),
        Some(rule.id.as_str())
    );
    assert!(confirmed.resolved_at_ms.is_some());

    let confirmed_audit = audit_details(&a, "rule_confirmed");
    assert_eq!(confirmed_audit.len(), 1);
    assert_eq!(confirmed_audit[0]["rule_id"], rule.id);
    assert_eq!(confirmed_audit[0]["proposal_id"], proposal.id);
    assert_eq!(confirmed_audit[0]["proposal_hash"], hash);
    assert_eq!(confirmed_audit[0]["source_message_id"], request.id);
    assert_eq!(
        confirmed_audit[0]["confirmation_message_id"],
        confirm_msg.id
    );
    assert_eq!(
        confirmed_audit[0]["confirmation_quote_hash"],
        confirm_msg.quote_hash()
    );
    assert_eq!(confirmed_audit[0]["effect"], "allow");
    assert_eq!(
        confirmed_audit[0]["expires_at_ms"],
        proposal.expires_at_ms.unwrap()
    );
    assert_eq!(confirmed_audit[0]["origin"], "authoring");
    assert!(confirmed_audit[0].get("text").is_none());
    assert!(a.audit_verify().unwrap() >= 3);

    // Second confirmation cannot create another rule.
    assert!(matches!(
        a.confirm_rule_proposal(&proposal.id, &hash, &confirm_msg.id),
        Err(DaemonError::RuleProposalAlreadyResolved(_))
    ));
    assert_eq!(a.list_rules(b.agent_id()).unwrap().len(), 1);
    // Confirmation message cannot be reused for another proposal.
    let second_request = a
        .record_user_message(
            b.agent_id(),
            "allow links for 1 day",
            UserMessageKind::RuleRequest,
            None,
            None,
            base + 40,
        )
        .unwrap();
    let second = a
        .propose_rule_from_message(b.agent_id(), &second_request.id, base + 50)
        .unwrap();
    let err = a
        .confirm_rule_proposal(&second.id, &second.proposal_hash(), &confirm_msg.id)
        .unwrap_err();
    assert!(matches!(
        err,
        DaemonError::RuleConfirmationCitation(peergent_core::CitationError::ReplyMismatch)
    ));
}

#[tokio::test]
async fn record_user_message_enforces_closed_consent_context_table() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let _guard = pair(&a, &b).await;
    let base = base_time();

    let invalid = |text: &str, kind: UserMessageKind, appr: Option<&str>, prop: Option<&str>| {
        a.record_user_message(b.agent_id(), text, kind, appr, prop, base)
            .unwrap_err()
    };
    assert!(matches!(
        invalid("approve", UserMessageKind::ApprovalReply, None, None),
        DaemonError::InvalidRequest(_)
    ));
    assert!(matches!(
        invalid("hello", UserMessageKind::ChatMessage, Some("appr_x"), None),
        DaemonError::InvalidRequest(_)
    ));
    assert!(matches!(
        invalid(
            "setup",
            UserMessageKind::SetupRequest,
            None,
            Some("rprop_x")
        ),
        DaemonError::InvalidRequest(_)
    ));
    assert!(matches!(
        invalid("edit", UserMessageKind::RuleEditRequest, None, None),
        DaemonError::InvalidRequest(_)
    ));
    assert!(matches!(
        invalid("confirm", UserMessageKind::RuleConfirmation, None, None),
        DaemonError::InvalidRequest(_)
    ));
    assert!(matches!(
        invalid(
            "x",
            UserMessageKind::ChatMessage,
            Some("appr_x"),
            Some("rprop_x")
        ),
        DaemonError::InvalidRequest(_)
    ));
    assert!(a.user_messages(b.agent_id()).unwrap().is_empty());

    // Valid plain chat message is trimmed and stored.
    let chat = a
        .record_user_message(
            b.agent_id(),
            "  Yes, go ahead and send it.  ",
            UserMessageKind::ChatMessage,
            None,
            None,
            base + 1,
        )
        .unwrap();
    assert_eq!(chat.text, "Yes, go ahead and send it.");
    assert_eq!(chat.kind, UserMessageKind::ChatMessage);
    assert_eq!(a.user_message(&chat.id).unwrap().unwrap(), chat);
    assert_eq!(a.user_messages(b.agent_id()).unwrap(), vec![chat.clone()]);

    // Text validation errors.
    assert!(matches!(
        a.record_user_message(
            b.agent_id(),
            "   ",
            UserMessageKind::ChatMessage,
            None,
            None,
            base
        ),
        Err(DaemonError::InvalidRequest(_))
    ));
    assert!(matches!(
        a.record_user_message(
            b.agent_id(),
            &"x".repeat(2001),
            UserMessageKind::ChatMessage,
            None,
            None,
            base
        ),
        Err(DaemonError::InvalidRequest(_))
    ));
    assert!(matches!(
        a.record_user_message(
            b.agent_id(),
            "bad\x1btext",
            UserMessageKind::ChatMessage,
            None,
            None,
            base
        ),
        Err(DaemonError::InvalidRequest(_))
    ));

    // approval_reply requires a real approval in this relationship.
    assert!(matches!(
        a.record_user_message(
            b.agent_id(),
            "approve",
            UserMessageKind::ApprovalReply,
            Some("appr_missing"),
            None,
            base
        ),
        Err(DaemonError::ApprovalNotFound(_))
    ));
    let held = a
        .submit_draft(
            b.agent_id(),
            vec![peergent_core::Part::Text {
                text: "Held draft".to_string(),
            }],
            "request",
            base,
        )
        .await
        .unwrap();
    let peergent::SubmitOutcome::Held { approval_id, .. } = held else {
        panic!("expected held draft");
    };
    let reply = a
        .record_user_message(
            b.agent_id(),
            "approve",
            UserMessageKind::ApprovalReply,
            Some(&approval_id),
            None,
            base + 2,
        )
        .unwrap();
    assert_eq!(
        reply.reply_to_approval_id.as_deref(),
        Some(approval_id.as_str())
    );
    assert_eq!(a.user_messages(b.agent_id()).unwrap().len(), 2);
}

#[tokio::test]
async fn edit_reject_and_parser_failure_flow() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let _guard = pair(&a, &b).await;
    let base = base_time();

    let req = a
        .record_user_message(
            b.agent_id(),
            "allow messages for 1 day",
            UserMessageKind::RuleRequest,
            None,
            None,
            base,
        )
        .unwrap();
    let first = a
        .propose_rule_from_message(b.agent_id(), &req.id, base + 1)
        .unwrap();
    let edit_msg = a
        .record_user_message(
            b.agent_id(),
            "allow links for 3 days",
            UserMessageKind::RuleEditRequest,
            None,
            Some(&first.id),
            base + 2,
        )
        .unwrap();
    let edited = a
        .edit_rule_proposal(&first.id, &edit_msg.id, base + 3)
        .unwrap();
    assert_ne!(edited.id, first.id);
    assert_eq!(
        edited.origin,
        RuleProposalOrigin::Edit {
            previous_proposal_id: first.id.clone()
        }
    );
    assert_eq!(edited.replaces.as_deref(), Some(first.id.as_str()));
    assert_eq!(edited.data_classes, vec!["message", "link"]);
    assert_eq!(edited.original_request, "allow links for 3 days");
    assert_eq!(edited.expires_at_ms, Some(base + 3 + 3 * 86_400_000));
    assert_eq!(edited.setup_group, None);
    assert_eq!(
        a.rule_proposal(&first.id).unwrap().unwrap().status,
        RuleProposalStatus::Superseded
    );
    let audit = audit_details(&a, "rule_proposal_edited");
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0]["old_proposal_id"], first.id);
    assert_eq!(audit[0]["new_proposal_id"], edited.id);
    assert_eq!(audit[0]["new_proposal_hash"], edited.proposal_hash());

    // Old proposal cannot be confirmed even with its earlier hash.
    let old_confirm = a
        .record_user_message(
            b.agent_id(),
            &format!("confirm {}", first.id),
            UserMessageKind::RuleConfirmation,
            None,
            Some(&first.id),
            base + 4,
        )
        .unwrap();
    assert!(matches!(
        a.confirm_rule_proposal(&first.id, &first.proposal_hash(), &old_confirm.id),
        Err(DaemonError::RuleProposalAlreadyResolved(_))
    ));

    // Reject works and is one-shot.
    let rejected = a.reject_rule_proposal(&edited.id, base + 5).unwrap();
    assert_eq!(rejected.status, RuleProposalStatus::Rejected);
    assert_eq!(
        audit_details(&a, "rule_proposal_rejected")[0]["proposal_id"],
        edited.id
    );
    assert!(matches!(
        a.reject_rule_proposal(&edited.id, base + 6),
        Err(DaemonError::RuleProposalAlreadyResolved(_))
    ));

    // Parser rejection leaves proposals untouched and creates no rule.
    let count_before = a.rule_proposals(b.agent_id()).unwrap().len();
    let bad_req = a
        .record_user_message(
            b.agent_id(),
            "allow calendar.freebusy.read for 1 hour",
            UserMessageKind::RuleRequest,
            None,
            None,
            base + 7,
        )
        .unwrap();
    let err = a
        .propose_rule_from_message(b.agent_id(), &bad_req.id, base + 8)
        .unwrap_err();
    assert!(matches!(
        err,
        DaemonError::RuleAuthoring(peergent_core::RuleAuthoringError::UnsupportedScope)
    ));
    assert_eq!(a.rule_proposals(b.agent_id()).unwrap().len(), count_before);
    assert!(a.list_rules(b.agent_id()).unwrap().is_empty());
    // Wrong message kind for propose is rejected.
    let chat = a
        .record_user_message(
            b.agent_id(),
            "allow messages for 1 hour",
            UserMessageKind::ChatMessage,
            None,
            None,
            base + 9,
        )
        .unwrap();
    assert!(matches!(
        a.propose_rule_from_message(b.agent_id(), &chat.id, base + 10),
        Err(DaemonError::InvalidRequest(_))
    ));
}

#[tokio::test]
async fn set_rule_explicit_expiry_validation_and_delete_audit() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let _guard = pair(&a, &b).await;
    let base = base_time();

    let temp_err = |caps: Vec<Capability>, classes: Vec<&str>, text: &str, expiry: RuleExpiry| {
        a.set_rule(
            b.agent_id(),
            RuleEffect::Allow,
            caps,
            classes.into_iter().map(str::to_string).collect(),
            text,
            None,
            expiry,
            base,
        )
        .unwrap_err()
    };
    assert!(matches!(
        temp_err(
            vec![Capability::FileShare],
            vec!["message"],
            "rule",
            RuleExpiry::Permanent
        ),
        DaemonError::RuleValidation(RuleValidationError::UnsupportedCapability(_))
    ));
    assert!(matches!(
        temp_err(
            vec![Capability::ChatSend],
            vec!["message"],
            &"x".repeat(MAX_RULE_TEXT_CHARS + 1),
            RuleExpiry::Permanent
        ),
        DaemonError::RuleValidation(RuleValidationError::TextTooLong)
    ));
    assert!(matches!(
        temp_err(
            vec![Capability::ChatSend],
            vec!["message"],
            "rule",
            RuleExpiry::Temporary(base)
        ),
        DaemonError::RuleValidation(RuleValidationError::Expired)
    ));
    assert!(matches!(
        temp_err(
            vec![Capability::ChatSend],
            vec!["message"],
            "rule",
            RuleExpiry::Temporary(base + MAX_RULE_TTL_MS + 1)
        ),
        DaemonError::RuleValidation(RuleValidationError::ExpiryTooLong)
    ));

    let permanent = a
        .set_rule(
            b.agent_id(),
            RuleEffect::Allow,
            vec![Capability::ChatSend],
            vec!["message".to_string()],
            "Allow chat.send for data classes: message on this connection.",
            None,
            RuleExpiry::Permanent,
            base + 20,
        )
        .unwrap();
    assert_eq!(permanent.expires_at_ms, None);
    let temporary = a
        .set_rule(
            b.agent_id(),
            RuleEffect::Ask,
            vec![Capability::ChatSend],
            vec!["message".to_string(), "link".to_string()],
            "Require approval (ask) for chat.send with data classes: message, link on this connection.",
            None,
            RuleExpiry::Temporary(base + 3_600_000),
            base + 21,
        )
        .unwrap();
    assert_eq!(temporary.expires_at_ms, Some(base + 3_600_000));
    let set_audit = audit_details(&a, "rule_set");
    assert_eq!(set_audit.len(), 2);
    assert!(set_audit[0]["expires_at_ms"].is_null());
    assert_eq!(set_audit[1]["expires_at_ms"], base + 3_600_000);
    assert!(set_audit[0].get("text").is_none());
    assert!(set_audit[1].get("text").is_none());

    assert!(a.delete_rule(&permanent.id).unwrap());
    assert!(!a.delete_rule(&permanent.id).unwrap());
    let deleted = audit_details(&a, "rule_deleted");
    assert_eq!(deleted.len(), 1);
    assert_eq!(deleted[0]["rule_id"], permanent.id);
    assert_eq!(deleted[0]["rel_id"], temporary.relationship_id);
    assert_eq!(a.list_rules(b.agent_id()).unwrap(), vec![temporary]);
}

#[tokio::test]
async fn setup_options_are_pending_at_most_one_and_long_edit_chain_stays_setup_rooted() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let _guard = pair(&a, &b).await;
    let base = base_time();

    let setup_msg = a
        .record_user_message(
            b.agent_id(),
            "setup",
            UserMessageKind::SetupRequest,
            None,
            None,
            base,
        )
        .unwrap();
    let view = a
        .create_setup_options(b.agent_id(), &setup_msg.id, base + 1)
        .unwrap();
    assert_eq!(view.relationship_id, setup_msg.relationship_id);
    assert_eq!(view.peer_agent_id, b.agent_id());
    assert_eq!(view.peer_display_name, "Bob");
    assert_eq!(view.existing_rule_count, 0);
    assert_eq!(view.pending_approval_count, 0);
    assert!(!view.direct_mode_warning);
    assert_eq!(view.expired_pending_count, 0);
    assert_eq!(view.options.len(), 3);
    assert!(view.options.iter().all(|o| !o.already_covered));
    let group = view.options[0].proposal.setup_group.clone().unwrap();
    assert!(group.starts_with("setup_"));
    assert!(
        view.options
            .iter()
            .all(|o| o.proposal.setup_group.as_deref() == Some(group.as_str()))
    );
    assert_eq!(
        view.options[0].proposal.origin,
        RuleProposalOrigin::Setup { option: 1 }
    );
    assert_eq!(
        view.options[1].proposal.origin,
        RuleProposalOrigin::Setup { option: 2 }
    );
    assert_eq!(
        view.options[2].proposal.origin,
        RuleProposalOrigin::Setup { option: 3 }
    );
    assert!(a.list_rules(b.agent_id()).unwrap().is_empty());
    let setup_audit = audit_details(&a, "rule_setup_options_created");
    assert_eq!(setup_audit.len(), 1);
    assert_eq!(setup_audit[0]["options"].as_array().unwrap().len(), 3);
    assert_eq!(setup_audit[0]["active_rules_created"], 0);

    // Refreshing setup supersedes the previous pending options.
    let setup_msg2 = a
        .record_user_message(
            b.agent_id(),
            "setup",
            UserMessageKind::SetupRequest,
            None,
            None,
            base + 2,
        )
        .unwrap();
    let view2 = a
        .create_setup_options(b.agent_id(), &setup_msg2.id, base + 3)
        .unwrap();
    let group2 = view2.options[0].proposal.setup_group.clone().unwrap();
    assert_ne!(group, group2);
    assert_eq!(
        audit_details(&a, "rule_proposal_superseded")
            .iter()
            .filter(|d| d["reason"] == "setup_refresh")
            .count(),
        3
    );
    for old in &view.options {
        assert_eq!(
            a.rule_proposal(&old.proposal.id).unwrap().unwrap().status,
            RuleProposalStatus::Superseded
        );
    }

    // Confirm option 1: siblings are atomically superseded; at most one rule.
    let option1 = view2.options[0].proposal.clone();
    let confirm1 = a
        .record_user_message(
            b.agent_id(),
            &format!("confirm {}", option1.id),
            UserMessageKind::RuleConfirmation,
            None,
            Some(&option1.id),
            base + 4,
        )
        .unwrap();
    let rule = a
        .confirm_rule_proposal(&option1.id, &option1.proposal_hash(), &confirm1.id)
        .unwrap();
    assert_eq!(rule.expires_at_ms, option1.expires_at_ms);
    assert_eq!(
        audit_details(&a, "rule_proposal_superseded")
            .iter()
            .filter(|d| d["reason"] == "setup_option_confirmed")
            .count(),
        2
    );
    for sibling in &view2.options[1..] {
        let stored = a.rule_proposal(&sibling.proposal.id).unwrap().unwrap();
        assert_eq!(stored.status, RuleProposalStatus::Superseded);
        let msg = a
            .record_user_message(
                b.agent_id(),
                "confirm sibling",
                UserMessageKind::RuleConfirmation,
                None,
                Some(&sibling.proposal.id),
                base + 5,
            )
            .unwrap();
        assert!(matches!(
            a.confirm_rule_proposal(
                &sibling.proposal.id,
                &sibling.proposal.proposal_hash(),
                &msg.id
            ),
            Err(DaemonError::RuleProposalAlreadyResolved(_))
        ));
    }

    // New setup, then edit one option nine times: setup_group survives, and confirming
    // the edit still supersedes the two original siblings.
    let setup_msg3 = a
        .record_user_message(
            b.agent_id(),
            "setup",
            UserMessageKind::SetupRequest,
            None,
            None,
            base + 10,
        )
        .unwrap();
    let view3 = a
        .create_setup_options(b.agent_id(), &setup_msg3.id, base + 11)
        .unwrap();
    assert!(!view3.options[0].already_covered);
    let group3 = view3.options[0].proposal.setup_group.clone().unwrap();
    let mut current = view3.options[0].proposal.clone();
    let siblings: Vec<_> = view3.options[1..]
        .iter()
        .map(|o| o.proposal.id.clone())
        .collect();
    for i in 0..9 {
        let text = format!("Allow plain-text replies and links for {} days", i + 2);
        let msg = a
            .record_user_message(
                b.agent_id(),
                &text,
                UserMessageKind::RuleEditRequest,
                None,
                Some(&current.id),
                base + 20 + i,
            )
            .unwrap();
        let next = a
            .edit_rule_proposal(&current.id, &msg.id, base + 21 + i)
            .unwrap();
        assert_eq!(next.setup_group.as_deref(), Some(group3.as_str()));
        assert_eq!(next.replaces.as_deref(), Some(current.id.as_str()));
        current = next;
    }
    let confirm_edit = a
        .record_user_message(
            b.agent_id(),
            &format!("confirm {}", current.id),
            UserMessageKind::RuleConfirmation,
            None,
            Some(&current.id),
            base + 40,
        )
        .unwrap();
    let edited_rule = a
        .confirm_rule_proposal(&current.id, &current.proposal_hash(), &confirm_edit.id)
        .unwrap();
    assert_eq!(edited_rule.data_classes, vec!["message", "link"]);
    for sibling in &siblings {
        assert_eq!(
            a.rule_proposal(sibling).unwrap().unwrap().status,
            RuleProposalStatus::Superseded
        );
    }

    // Setup refresh after a >8-edit chain supersedes the edited proposal too.
    let setup_msg4 = a
        .record_user_message(
            b.agent_id(),
            "setup",
            UserMessageKind::SetupRequest,
            None,
            None,
            base + 50,
        )
        .unwrap();
    let view4 = a
        .create_setup_options(b.agent_id(), &setup_msg4.id, base + 51)
        .unwrap();
    let mut chain = view4.options[0].proposal.clone();
    for i in 0..9 {
        let msg = a
            .record_user_message(
                b.agent_id(),
                &format!("Allow links for {} days", i + 2),
                UserMessageKind::RuleEditRequest,
                None,
                Some(&chain.id),
                base + 60 + i,
            )
            .unwrap();
        chain = a
            .edit_rule_proposal(&chain.id, &msg.id, base + 61 + i)
            .unwrap();
    }
    let setup_msg5 = a
        .record_user_message(
            b.agent_id(),
            "setup",
            UserMessageKind::SetupRequest,
            None,
            None,
            base + 80,
        )
        .unwrap();
    let _view5 = a
        .create_setup_options(b.agent_id(), &setup_msg5.id, base + 81)
        .unwrap();
    assert_eq!(
        a.rule_proposal(&chain.id).unwrap().unwrap().status,
        RuleProposalStatus::Superseded
    );
}

#[tokio::test]
async fn direct_mode_setup_warning_and_promotion_without_suggestion() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let _guard = pair(&a, &b).await;
    let base = base_time();
    a.set_mode(b.agent_id(), peergent_core::RelationshipMode::Direct, base)
        .unwrap();
    let setup_msg = a
        .record_user_message(
            b.agent_id(),
            "setup",
            UserMessageKind::SetupRequest,
            None,
            None,
            base + 1,
        )
        .unwrap();
    let view = a
        .create_setup_options(b.agent_id(), &setup_msg.id, base + 2)
        .unwrap();
    assert!(view.direct_mode_warning);
    assert!((2..=3).contains(&view.options.len()));
    assert!(
        a.standing_rule_suggestions(b.agent_id(), base + 3)
            .unwrap()
            .is_empty()
    );
    let promote_msg = a
        .record_user_message(
            b.agent_id(),
            "promote sug_missing",
            UserMessageKind::PromotionRequest,
            None,
            None,
            base + 4,
        )
        .unwrap();
    assert!(matches!(
        a.propose_promoted_rule(b.agent_id(), "sug_missing", &promote_msg.id, base + 5),
        Err(DaemonError::SuggestionNotFound(_))
    ));
    // Setup request messages are only fresh for 5 minutes.
    assert!(matches!(
        a.create_setup_options(b.agent_id(), &setup_msg.id, base + 2 + 5 * 60_000 + 1),
        Err(DaemonError::InvalidRequest(_))
    ));
}

#[tokio::test]
async fn setup_counts_only_unexpired_rules_and_tailors_from_live_state() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let _guard = pair(&a, &b).await;
    let base = base_time();
    let canonical = peergent_core::canonical_rule_text(RuleEffect::Allow, &["message".to_string()]);
    a.set_rule(
        b.agent_id(),
        RuleEffect::Allow,
        vec![Capability::ChatSend],
        vec!["message".to_string()],
        &canonical,
        None,
        RuleExpiry::Temporary(base + 1_000),
        base,
    )
    .unwrap();
    // Live rule exists at base+10, expired at base+2_000.
    let setup_msg = a
        .record_user_message(
            b.agent_id(),
            "setup",
            UserMessageKind::SetupRequest,
            None,
            None,
            base + 2_000,
        )
        .unwrap();
    let view = a
        .create_setup_options(b.agent_id(), &setup_msg.id, base + 2_000)
        .unwrap();
    assert_eq!(
        view.existing_rule_count, 0,
        "expired rule must not be counted"
    );
    assert_eq!(view.options.len(), 3);
    assert!(view.options.iter().all(|option| !option.already_covered));
    assert!(
        view.options
            .iter()
            .any(|option| option.proposal.effect == RuleEffect::Allow
                && option.proposal.data_classes == vec!["message"])
    );
}

#[tokio::test]
async fn confirm_rejects_unknown_revoked_and_nonpending_with_audit() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let _guard = pair(&a, &b).await;
    let base = base_time();

    // Unknown proposal.
    assert!(matches!(
        a.confirm_rule_proposal("rprop_missing", "sha256:missing", "umsg_missing"),
        Err(DaemonError::RuleProposalNotFound(_))
    ));

    // Inactive relationship: confirm fails closed with no rule and audit reason.
    let req = a
        .record_user_message(
            b.agent_id(),
            "allow messages for 1 day",
            UserMessageKind::RuleRequest,
            None,
            None,
            base,
        )
        .unwrap();
    let proposal = a
        .propose_rule_from_message(b.agent_id(), &req.id, base + 1)
        .unwrap();
    let confirm_msg = a
        .record_user_message(
            b.agent_id(),
            "confirm",
            UserMessageKind::RuleConfirmation,
            None,
            Some(&proposal.id),
            base + 2,
        )
        .unwrap();
    a.revoke(b.agent_id(), base + 3).unwrap();
    assert!(matches!(
        a.confirm_rule_proposal(&proposal.id, &proposal.proposal_hash(), &confirm_msg.id),
        Err(DaemonError::RelationshipNotActive)
    ));
    assert!(a.list_rules(b.agent_id()).unwrap().is_empty());
    let rejected = audit_details(&a, "rule_confirmation_rejected");
    let last = rejected.last().unwrap();
    assert_eq!(last["proposal_id"], proposal.id);
    assert_eq!(last["rel_id"], proposal.relationship_id);
    assert_eq!(last["reason"], "relationship_inactive");

    // Non-pending (already confirmed) proposal: second confirm audits
    // proposal_not_pending and never creates a second rule.
    let (_dra, ra) = init("SecondAlice");
    let (_drb, rb) = init("SecondBob");
    let _rguard = pair(&ra, &rb).await;
    let rreq = ra
        .record_user_message(
            rb.agent_id(),
            "allow messages for 1 day",
            UserMessageKind::RuleRequest,
            None,
            None,
            base,
        )
        .unwrap();
    let rproposal = ra
        .propose_rule_from_message(rb.agent_id(), &rreq.id, base + 1)
        .unwrap();
    let rconfirm = ra
        .record_user_message(
            rb.agent_id(),
            "confirm",
            UserMessageKind::RuleConfirmation,
            None,
            Some(&rproposal.id),
            base + 2,
        )
        .unwrap();
    ra.confirm_rule_proposal(&rproposal.id, &rproposal.proposal_hash(), &rconfirm.id)
        .unwrap();
    assert!(matches!(
        ra.confirm_rule_proposal(&rproposal.id, &rproposal.proposal_hash(), &rconfirm.id),
        Err(DaemonError::RuleProposalAlreadyResolved(_))
    ));
    assert_eq!(ra.list_rules(rb.agent_id()).unwrap().len(), 1);
    let rejected = audit_details(&ra, "rule_confirmation_rejected");
    let last = rejected.last().unwrap();
    assert_eq!(last["proposal_id"], rproposal.id);
    assert_eq!(last["reason"], "proposal_not_pending");
}
