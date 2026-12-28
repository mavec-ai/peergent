use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use peergent::{
    ApprovalDecision, Daemon, DaemonError, DaemonOptions, DepositResult, InboundMessage,
    PairingHost, PostboxApi, PostboxError, PostboxRecord, ResolveOutcome, SubmitOutcome,
    TransportListener, util::now_ms,
};
use peergent_core::{
    Capability, CitationError, MAX_CITATION_AGE_MS, Part, RuleEffect, RuleProposalOrigin,
    RuleProposalStatus, UserMessageKind,
};
use peergent_llm::{ChatModel, ChatRequest, LlmError};
use serde_json::Value;
use tempfile::TempDir;

const PASS: &str = "approval-citation-flow-passphrase";

fn init(name: &str) -> (TempDir, Daemon) {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::init(dir.path(), name, PASS).unwrap();
    (dir, daemon)
}

fn init_with_options(name: &str, options: DaemonOptions) -> (TempDir, Daemon) {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::init_with_options(dir.path(), name, PASS, options).unwrap();
    (dir, daemon)
}

struct PairGuard {
    _host: PairingHost,
    listener: TransportListener,
}

async fn pair(a: &Daemon, b: &Daemon) -> PairGuard {
    let host = PairingHost::start(a, "127.0.0.1:0", "Alice", 60_000, now_ms(), false)
        .await
        .unwrap();
    let code = host.invite_code().to_string();
    let listener = b.secure_listener("127.0.0.1:0").await.unwrap();
    let addr = listener.tcp_local_addr().unwrap().to_string();
    let (h, j) = tokio::join!(
        host.wait_for_peer(|_| true),
        b.join_invite(&code, &addr, |_| true)
    );
    h.unwrap();
    j.unwrap();
    PairGuard {
        _host: host,
        listener,
    }
}

fn base_time() -> u64 {
    now_ms().saturating_sub(30_000)
}

async fn hold(a: &Daemon, b: &Daemon, text: &str, now: u64) -> String {
    match a
        .submit_draft(
            b.agent_id(),
            vec![Part::Text {
                text: text.to_string(),
            }],
            "request",
            now,
        )
        .await
        .unwrap()
    {
        SubmitOutcome::Held { approval_id, .. } => approval_id,
        other => panic!("expected held, got {other:?}"),
    }
}

async fn approve_and_accept(
    a: &Daemon,
    b: &Daemon,
    guard: &PairGuard,
    approval_id: &str,
    citations: &[String],
    now: u64,
) -> (ResolveOutcome, InboundMessage) {
    let (resolved, inbound) = tokio::join!(
        a.resolve_approval(approval_id, ApprovalDecision::Approve, citations, None, now),
        async {
            tokio::time::timeout(
                Duration::from_secs(5),
                b.accept_inbound(&guard.listener, Duration::from_secs(5)),
            )
            .await
            .expect("timed out waiting for approved inbound")
            .unwrap()
        }
    );
    (resolved.unwrap(), inbound)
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

fn last_citation_rejection(daemon: &Daemon) -> Value {
    audit_details(daemon, "approval_citation_rejected")
        .pop()
        .expect("expected approval_citation_rejected audit")
}

async fn assert_citation_rejected(
    daemon: &Daemon,
    approval_id: &str,
    rel_id: &str,
    citations: &[String],
    now: u64,
    expected: CitationError,
) {
    let err = daemon
        .resolve_approval(approval_id, ApprovalDecision::Approve, citations, None, now)
        .await
        .unwrap_err();
    match err {
        DaemonError::ApprovalCitation(actual) => assert_eq!(actual, expected),
        other => panic!("expected ApprovalCitation({expected:?}), got {other:?}"),
    }
    let audit = last_citation_rejection(daemon);
    assert_eq!(audit["approval_id"], approval_id);
    assert_eq!(audit["rel_id"], rel_id);
    assert_eq!(audit["reason"], expected.code());
    assert_eq!(
        daemon.approval(approval_id).unwrap().unwrap().status,
        peergent_core::ApprovalStatus::Pending
    );
}

#[tokio::test]
async fn approval_citations_fail_closed_for_every_invalid_context() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let (_dc, c) = init("Carol");
    let guard = pair(&a, &b).await;
    let _guard_ac = pair(&a, &c).await;
    let base = base_time();

    let approval1 = hold(&a, &b, "Draft one", base).await;
    let approval2 = hold(&a, &b, "Draft two", base).await;
    let rel_id = a
        .pending_approvals()
        .unwrap()
        .into_iter()
        .find(|ap| ap.id == approval1)
        .unwrap()
        .relationship_id;
    let now = base + 100;

    let record = |text: &str, kind: UserMessageKind, created: u64| {
        a.record_user_message(
            b.agent_id(),
            text,
            kind,
            if kind == UserMessageKind::ApprovalReply {
                Some(approval2.as_str())
            } else {
                None
            },
            None,
            created,
        )
        .unwrap()
    };

    // Empty and unknown citations.
    assert_citation_rejected(
        &a,
        &approval1,
        &rel_id,
        &[],
        now,
        CitationError::MissingCitations,
    )
    .await;
    assert_citation_rejected(
        &a,
        &approval1,
        &rel_id,
        &["umsg_missing".to_string()],
        now,
        CitationError::UnknownCitation,
    )
    .await;

    // A peer-envelope-shaped ID is still not a user message.
    assert_citation_rejected(
        &a,
        &approval1,
        &rel_id,
        &["m_peer_envelope".to_string()],
        now,
        CitationError::UnknownCitation,
    )
    .await;

    // Wrong relationship: a real Carol-side human message.
    let other_rel = a
        .record_user_message(
            c.agent_id(),
            "yes, go ahead",
            UserMessageKind::ChatMessage,
            None,
            None,
            base,
        )
        .unwrap();
    assert_citation_rejected(
        &a,
        &approval1,
        &rel_id,
        std::slice::from_ref(&other_rel.id),
        now,
        CitationError::WrongRelationship,
    )
    .await;

    // Rule/setup/promotion/confirmation contexts never approve a draft.
    let rule_request = record(
        "allow messages for 1 day",
        UserMessageKind::RuleRequest,
        base + 1,
    );
    assert_citation_rejected(
        &a,
        &approval1,
        &rel_id,
        std::slice::from_ref(&rule_request.id),
        now,
        CitationError::WrongKind,
    )
    .await;
    let proposal = a
        .propose_rule_from_message(b.agent_id(), &rule_request.id, base + 2)
        .unwrap();
    let rule_confirm = a
        .record_user_message(
            b.agent_id(),
            "confirm yes",
            UserMessageKind::RuleConfirmation,
            None,
            Some(&proposal.id),
            base + 3,
        )
        .unwrap();
    assert_citation_rejected(
        &a,
        &approval1,
        &rel_id,
        std::slice::from_ref(&rule_confirm.id),
        now,
        CitationError::WrongKind,
    )
    .await;
    let setup = record("setup", UserMessageKind::SetupRequest, base + 4);
    assert_citation_rejected(
        &a,
        &approval1,
        &rel_id,
        std::slice::from_ref(&setup.id),
        now,
        CitationError::WrongKind,
    )
    .await;
    let promotion = record("promote sug_x", UserMessageKind::PromotionRequest, base + 5);
    assert_citation_rejected(
        &a,
        &approval1,
        &rel_id,
        std::slice::from_ref(&promotion.id),
        now,
        CitationError::WrongKind,
    )
    .await;
    let wrong_proposal_kind = a
        .record_user_message(
            b.agent_id(),
            "allow links for 1 day",
            UserMessageKind::RuleEditRequest,
            None,
            Some(&proposal.id),
            base + 6,
        )
        .unwrap();
    assert_citation_rejected(
        &a,
        &approval1,
        &rel_id,
        std::slice::from_ref(&wrong_proposal_kind.id),
        now,
        CitationError::WrongKind,
    )
    .await;

    // approval_reply bound to a different approval.
    let other_reply = record(
        "yes, approve and send it",
        UserMessageKind::ApprovalReply,
        base + 7,
    );
    assert_eq!(
        other_reply.reply_to_approval_id.as_deref(),
        Some(approval2.as_str())
    );
    assert_citation_rejected(
        &a,
        &approval1,
        &rel_id,
        std::slice::from_ref(&other_reply.id),
        now,
        CitationError::ReplyMismatch,
    )
    .await;

    // Semantic text checks.
    let negative = record(
        "No, do not send it.",
        UserMessageKind::ChatMessage,
        base + 8,
    );
    assert_citation_rejected(
        &a,
        &approval1,
        &rel_id,
        std::slice::from_ref(&negative.id),
        now,
        CitationError::NegativeIntent,
    )
    .await;
    let neutral = record("I hate this draft.", UserMessageKind::ChatMessage, base + 9);
    assert_citation_rejected(
        &a,
        &approval1,
        &rel_id,
        std::slice::from_ref(&neutral.id),
        now,
        CitationError::MissingAffirmativeCue,
    )
    .await;

    // Timestamp bounds.
    let future = record("yes, approve", UserMessageKind::ChatMessage, now + 1);
    assert_citation_rejected(
        &a,
        &approval1,
        &rel_id,
        std::slice::from_ref(&future.id),
        now,
        CitationError::FutureTimestamp,
    )
    .await;
    let stale = record(
        "yes, approve",
        UserMessageKind::ChatMessage,
        base + 100 - MAX_CITATION_AGE_MS - 1,
    );
    assert_citation_rejected(
        &a,
        &approval1,
        &rel_id,
        std::slice::from_ref(&stale.id),
        now,
        CitationError::StaleCitation,
    )
    .await;
    // Duplicate and too many citations.
    let yes_a = record("yes", UserMessageKind::ChatMessage, base + 10);
    let yes_b = record("go ahead", UserMessageKind::ChatMessage, base + 11);
    let yes_c = record("ok, send it", UserMessageKind::ChatMessage, base + 12);
    let yes_d = record("approve", UserMessageKind::ChatMessage, base + 13);
    assert_citation_rejected(
        &a,
        &approval1,
        &rel_id,
        &[yes_a.id.clone(), yes_a.id.clone()],
        now,
        CitationError::DuplicateCitation,
    )
    .await;
    assert_citation_rejected(
        &a,
        &approval1,
        &rel_id,
        &[
            yes_a.id.clone(),
            yes_b.id.clone(),
            yes_c.id.clone(),
            yes_d.id.clone(),
        ],
        now,
        CitationError::TooManyCitations,
    )
    .await;

    // Nothing was delivered while citations were invalid.
    assert!(
        a.audit_events()
            .unwrap()
            .iter()
            .all(|e| e.event != "approval_approved")
    );
    assert!(matches!(
        tokio::time::timeout(
            Duration::from_millis(150),
            b.accept_inbound(&guard.listener, Duration::from_millis(150)),
        )
        .await,
        Err(_) | Ok(Err(_))
    ));
}

#[tokio::test]
async fn valid_citations_deliver_reuse_generic_chat_and_report_audit() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let guard = pair(&a, &b).await;
    let base = base_time();

    let approval1 = hold(&a, &b, "Draft one", base).await;
    let approval2 = hold(&a, &b, "Draft two", base + 1).await;
    let approval3 = hold(&a, &b, "Draft three", base + 2).await;

    // One generic human statement supports two separate approvals ("recent message").
    let generic = a
        .record_user_message(
            b.agent_id(),
            "Yes, go ahead and send it.",
            UserMessageKind::ChatMessage,
            None,
            None,
            base + 10,
        )
        .unwrap();
    let (resolved1, inbound1) = approve_and_accept(
        &a,
        &b,
        &guard,
        &approval1,
        std::slice::from_ref(&generic.id),
        base + 20,
    )
    .await;
    assert!(matches!(resolved1, ResolveOutcome::Sent { .. }));
    assert_eq!(
        inbound1.envelope.parts,
        vec![Part::Text {
            text: "Draft one".to_string()
        }]
    );
    let (resolved2, inbound2) = approve_and_accept(
        &a,
        &b,
        &guard,
        &approval2,
        std::slice::from_ref(&generic.id),
        base + 30,
    )
    .await;
    assert!(matches!(resolved2, ResolveOutcome::Sent { .. }));
    assert_eq!(
        inbound2.envelope.parts,
        vec![Part::Text {
            text: "Draft two".to_string()
        }]
    );

    // A reply-bound approval message works for its own approval and is cited.
    let reply = a
        .record_user_message(
            b.agent_id(),
            "Yes, approve and send it.",
            UserMessageKind::ApprovalReply,
            Some(&approval3),
            None,
            base + 35,
        )
        .unwrap();
    // Multiple valid citations (reply + generic) are accepted.
    let citations = vec![reply.id.clone(), generic.id.clone()];
    let (resolved3, inbound3) =
        approve_and_accept(&a, &b, &guard, &approval3, &citations, base + 40).await;
    assert!(matches!(resolved3, ResolveOutcome::Sent { .. }));
    assert_eq!(
        inbound3.envelope.parts,
        vec![Part::Text {
            text: "Draft three".to_string()
        }]
    );

    let approved = audit_details(&a, "approval_approved");
    assert_eq!(approved.len(), 3);
    let first_citations = approved[0]["citations"].as_array().unwrap();
    assert_eq!(first_citations.len(), 1);
    assert_eq!(first_citations[0]["message_id"], generic.id);
    assert_eq!(first_citations[0]["quote_hash"], generic.quote_hash());
    let third_citations = approved[2]["citations"].as_array().unwrap();
    assert_eq!(third_citations.len(), 2);
    assert_eq!(third_citations[0]["message_id"], reply.id);
    assert_eq!(third_citations[0]["quote_hash"], reply.quote_hash());
    assert_eq!(third_citations[1]["message_id"], generic.id);
    assert_eq!(approved[0]["draft_hash"].as_str().unwrap().len(), 71);
    assert!(a.audit_verify().unwrap() > 0);
    assert!(a.pending_approvals().unwrap().is_empty());
    let sent = audit_details(&a, "draft_sent");
    assert!(sent.iter().all(|detail| detail["trigger"] == "approval"));
}

#[tokio::test]
async fn deny_and_drop_are_terminal_citation_free_and_audited() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let _guard = pair(&a, &b).await;
    let base = base_time();
    let approval1 = hold(&a, &b, "Draft one", base).await;
    let approval2 = hold(&a, &b, "Draft two", base + 1).await;
    let approval3 = hold(&a, &b, "Draft three", base + 2).await;

    let chat = a
        .record_user_message(
            b.agent_id(),
            "yes",
            UserMessageKind::ChatMessage,
            None,
            None,
            base + 10,
        )
        .unwrap();
    for decision in [ApprovalDecision::Deny, ApprovalDecision::Drop] {
        let err = a
            .resolve_approval(
                &approval1,
                decision,
                std::slice::from_ref(&chat.id),
                Some("unexpected"),
                base + 20,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            DaemonError::ApprovalCitation(CitationError::UnexpectedCitations)
        ));
        let audit = last_citation_rejection(&a);
        assert_eq!(audit["reason"], "unexpected_citations");
        assert_eq!(
            a.approval(&approval1).unwrap().unwrap().status,
            peergent_core::ApprovalStatus::Pending
        );
    }

    // Approve without citations is rejected too.
    let err = a
        .resolve_approval(&approval1, ApprovalDecision::Approve, &[], None, base + 21)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        DaemonError::ApprovalCitation(CitationError::MissingCitations)
    ));

    let denied = a
        .resolve_approval(
            &approval1,
            ApprovalDecision::Deny,
            &[],
            Some("not comfortable"),
            base + 30,
        )
        .await
        .unwrap();
    assert_eq!(denied, ResolveOutcome::Denied);
    let stored = a.approval(&approval1).unwrap().unwrap();
    assert_eq!(stored.status, peergent_core::ApprovalStatus::Denied);
    assert_eq!(stored.reason.as_deref(), Some("not comfortable"));
    assert_eq!(stored.resolved_at_ms, Some(base + 30));
    assert_eq!(audit_details(&a, "approval_denied").len(), 1);
    assert!(
        a.audit_events()
            .unwrap()
            .iter()
            .all(|e| e.event != "approval_dropped")
    );
    assert!(matches!(
        a.resolve_approval(&approval1, ApprovalDecision::Deny, &[], None, base + 31)
            .await,
        Err(DaemonError::ApprovalAlreadyResolved(_))
    ));

    let dropped = a
        .resolve_approval(
            &approval2,
            ApprovalDecision::Drop,
            &[],
            Some("stale"),
            base + 40,
        )
        .await
        .unwrap();
    assert_eq!(dropped, ResolveOutcome::Dropped);
    let stored = a.approval(&approval2).unwrap().unwrap();
    assert_eq!(stored.status, peergent_core::ApprovalStatus::Dropped);
    assert_eq!(stored.reason.as_deref(), Some("stale"));
    let drop_audit = audit_details(&a, "approval_dropped");
    assert_eq!(drop_audit.len(), 1);
    assert_eq!(drop_audit[0]["approval_id"], approval2);
    assert_eq!(drop_audit[0]["reason"], "stale");
    assert!(audit_details(&a, "draft_sent").is_empty());
    assert!(matches!(
        a.resolve_approval(&approval2, ApprovalDecision::Drop, &[], None, base + 41)
            .await,
        Err(DaemonError::ApprovalAlreadyResolved(_))
    ));
    assert!(matches!(
        a.resolve_approval(&approval2, ApprovalDecision::Approve, &[], None, base + 42)
            .await,
        Err(DaemonError::ApprovalAlreadyResolved(_))
    ));

    // Pending list now contains only approval3; dropped/denied are terminal.
    let pending: Vec<String> = a
        .pending_approvals()
        .unwrap()
        .into_iter()
        .map(|ap| ap.id)
        .collect();
    assert_eq!(pending, vec![approval3]);
    assert!(
        a.audit_events()
            .unwrap()
            .iter()
            .all(|e| e.event != "approval_approved")
    );
}

struct AcceptingPostbox;

#[async_trait]
impl PostboxApi for AcceptingPostbox {
    async fn deposit(&self, _record: &PostboxRecord) -> Result<DepositResult, PostboxError> {
        Ok(DepositResult { duplicate: false })
    }

    async fn fetch(&self, _routing_ids: &[String]) -> Result<Vec<PostboxRecord>, PostboxError> {
        Ok(Vec::new())
    }

    async fn ack(&self, _routing_id: &str, _deposit_ids: &[String]) -> Result<u64, PostboxError> {
        Ok(0)
    }
}

#[tokio::test]
async fn queued_postbox_approval_audits_verified_citations() {
    let (_da, a) = init_with_options(
        "Alice",
        DaemonOptions::tcp_only().with_postbox(Arc::new(AcceptingPostbox)),
    );
    let (_db, b) = init("Bob");
    let guard = pair(&a, &b).await;
    let base = base_time();
    let approval = hold(&a, &b, "Queued draft", base).await;
    // Make the peer unreachable so approval delivery queues through Postbox.
    drop(guard);
    let citation = a
        .record_user_message(
            b.agent_id(),
            "Yes, send it.",
            UserMessageKind::ChatMessage,
            None,
            None,
            base + 10,
        )
        .unwrap();
    let resolved = a
        .resolve_approval(
            &approval,
            ApprovalDecision::Approve,
            std::slice::from_ref(&citation.id),
            None,
            base + 20,
        )
        .await
        .unwrap();
    assert!(matches!(resolved, ResolveOutcome::Queued { .. }));
    let approved = audit_details(&a, "approval_approved");
    assert_eq!(approved.len(), 1);
    let citations = approved[0]["citations"].as_array().unwrap();
    assert_eq!(citations.len(), 1);
    assert_eq!(citations[0]["message_id"], citation.id);
    assert_eq!(citations[0]["quote_hash"], citation.quote_hash());
    assert_eq!(
        a.approval(&approval).unwrap().unwrap().status,
        peergent_core::ApprovalStatus::Approved
    );
    assert_eq!(audit_details(&a, "draft_queued").len(), 1);
}

#[tokio::test]
async fn repeated_approvals_suggest_then_require_explicit_bounded_promotion() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let guard = pair(&a, &b).await;
    let base = base_time();
    let now = now_ms();

    let approval1 = hold(&a, &b, "First", base).await;
    let approval2 = hold(&a, &b, "Second", base + 1).await;
    let cite1 = a
        .record_user_message(
            b.agent_id(),
            "yes, send it",
            UserMessageKind::ChatMessage,
            None,
            None,
            base + 10,
        )
        .unwrap();
    let _ = approve_and_accept(
        &a,
        &b,
        &guard,
        &approval1,
        std::slice::from_ref(&cite1.id),
        base + 20,
    )
    .await;
    assert!(
        a.standing_rule_suggestions(b.agent_id(), now)
            .unwrap()
            .is_empty()
    );

    let cite2 = a
        .record_user_message(
            b.agent_id(),
            "yes, send it",
            UserMessageKind::ChatMessage,
            None,
            None,
            base + 30,
        )
        .unwrap();
    let _ = approve_and_accept(
        &a,
        &b,
        &guard,
        &approval2,
        std::slice::from_ref(&cite2.id),
        base + 40,
    )
    .await;
    let suggestions = a.standing_rule_suggestions(b.agent_id(), now).unwrap();
    assert_eq!(suggestions.len(), 1);
    let suggestion = &suggestions[0];
    assert_eq!(suggestion.effect, RuleEffect::Allow);
    assert_eq!(suggestion.data_classes, vec!["message"]);
    assert_eq!(suggestion.approved_count, 2);
    assert_eq!(
        suggestion.max_expiry_ms,
        now + peergent_core::PROMOTION_RULE_TTL_MS
    );
    assert_eq!(suggestion.approval_ids.len(), 2);
    // Suggestion is read-only: no rule exists yet.
    assert!(a.list_rules(b.agent_id()).unwrap().is_empty());

    let promo_msg = a
        .record_user_message(
            b.agent_id(),
            &format!("promote {}", suggestion.id),
            UserMessageKind::PromotionRequest,
            None,
            None,
            now,
        )
        .unwrap();
    let proposal = a
        .propose_promoted_rule(b.agent_id(), &suggestion.id, &promo_msg.id, now)
        .unwrap();
    assert_eq!(proposal.status, RuleProposalStatus::Pending);
    assert_eq!(
        proposal.origin,
        RuleProposalOrigin::Promotion {
            approval_ids: suggestion.approval_ids.clone()
        }
    );
    assert_eq!(proposal.effect, RuleEffect::Allow);
    assert_eq!(proposal.capabilities, vec![Capability::ChatSend]);
    assert_eq!(proposal.data_classes, vec!["message"]);
    assert_eq!(
        proposal.expires_at_ms,
        Some(now + peergent_core::PROMOTION_RULE_TTL_MS)
    );
    assert_eq!(proposal.scope_limit.expires_at_ms, proposal.expires_at_ms);
    assert!(!proposal.scope_limit.allow_permanent);
    assert!(a.list_rules(b.agent_id()).unwrap().is_empty());

    let confirm_msg = a
        .record_user_message(
            b.agent_id(),
            &format!("confirm {}", proposal.id),
            UserMessageKind::RuleConfirmation,
            None,
            Some(&proposal.id),
            now,
        )
        .unwrap();
    let rule = a
        .confirm_rule_proposal(&proposal.id, &proposal.proposal_hash(), &confirm_msg.id)
        .unwrap();
    assert_eq!(rule.effect, RuleEffect::Allow);
    assert_eq!(rule.data_classes, vec!["message"]);
    assert_eq!(rule.expires_at_ms, proposal.expires_at_ms);
    assert_eq!(a.list_rules(b.agent_id()).unwrap().len(), 1);
    assert!(
        a.standing_rule_suggestions(b.agent_id(), now_ms())
            .unwrap()
            .is_empty()
    );

    // A third approval does not auto-create anything beyond the existing rule.
    let approval3 = hold(&a, &b, "Third", now_ms()).await;
    let cite3 = a
        .record_user_message(
            b.agent_id(),
            "yes, send it",
            UserMessageKind::ChatMessage,
            None,
            None,
            now_ms(),
        )
        .unwrap();
    let _ = approve_and_accept(
        &a,
        &b,
        &guard,
        &approval3,
        std::slice::from_ref(&cite3.id),
        now_ms(),
    )
    .await;
    assert_eq!(a.list_rules(b.agent_id()).unwrap().len(), 1);
    assert!(
        a.standing_rule_suggestions(b.agent_id(), now_ms())
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn deny_rule_suppresses_suggestions_and_reviewer_error_holds_do_not_suggest() {
    // Deny rule suppresses a suggestion that would otherwise exist.
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let guard = pair(&a, &b).await;
    let base = base_time();
    let approval1 = hold(&a, &b, "First", base).await;
    let approval2 = hold(&a, &b, "Second", base + 1).await;
    let cite1 = a
        .record_user_message(
            b.agent_id(),
            "yes",
            UserMessageKind::ChatMessage,
            None,
            None,
            base + 10,
        )
        .unwrap();
    let _ = approve_and_accept(
        &a,
        &b,
        &guard,
        &approval1,
        std::slice::from_ref(&cite1.id),
        base + 20,
    )
    .await;
    let cite2 = a
        .record_user_message(
            b.agent_id(),
            "yes",
            UserMessageKind::ChatMessage,
            None,
            None,
            base + 30,
        )
        .unwrap();
    let _ = approve_and_accept(
        &a,
        &b,
        &guard,
        &approval2,
        std::slice::from_ref(&cite2.id),
        base + 40,
    )
    .await;
    assert_eq!(
        a.standing_rule_suggestions(b.agent_id(), now_ms())
            .unwrap()
            .len(),
        1
    );
    a.set_rule(
        b.agent_id(),
        RuleEffect::Deny,
        vec![Capability::ChatSend],
        vec!["message".to_string()],
        "Deny chat.send for data classes: message on this connection.",
        None,
        peergent::RuleExpiry::Permanent,
        base + 50,
    )
    .unwrap();
    assert!(
        a.standing_rule_suggestions(b.agent_id(), now_ms())
            .unwrap()
            .is_empty()
    );

    // Reviewer-error holds are safety holds, not repeated consent patterns.
    struct FailingReviewer;
    impl ChatModel for FailingReviewer {
        fn complete(&self, _request: &ChatRequest) -> Result<String, LlmError> {
            Err(LlmError::Model("reviewer unavailable".to_string()))
        }
    }
    let (_dra, ra) = init_with_options(
        "ReviewerAlice",
        DaemonOptions::tcp_only().with_reviewer(Arc::new(FailingReviewer)),
    );
    let (_drb, rb) = init("ReviewerBob");
    let guard_r = pair(&ra, &rb).await;
    let rbase = base_time();
    let h1 = hold(&ra, &rb, "First", rbase).await;
    let h2 = hold(&ra, &rb, "Second", rbase + 1).await;
    let c1 = ra
        .record_user_message(
            rb.agent_id(),
            "yes",
            UserMessageKind::ChatMessage,
            None,
            None,
            rbase + 10,
        )
        .unwrap();
    let _ = approve_and_accept(
        &ra,
        &rb,
        &guard_r,
        &h1,
        std::slice::from_ref(&c1.id),
        rbase + 20,
    )
    .await;
    let c2 = ra
        .record_user_message(
            rb.agent_id(),
            "yes",
            UserMessageKind::ChatMessage,
            None,
            None,
            rbase + 30,
        )
        .unwrap();
    let _ = approve_and_accept(
        &ra,
        &rb,
        &guard_r,
        &h2,
        std::slice::from_ref(&c2.id),
        rbase + 40,
    )
    .await;
    assert!(
        ra.standing_rule_suggestions(rb.agent_id(), now_ms())
            .unwrap()
            .is_empty()
    );
}
