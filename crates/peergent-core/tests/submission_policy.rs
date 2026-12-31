use peergent_core::{
    AuthorizationBasis, DenyKind, HoldTrigger, InboundFlag, Part, PreReview, ProposalSource,
    ReviewOutcome, ReviewerVerdict, SubmissionDecision, SubmissionInput, SubmissionKind,
    SubmissionPolicyError, TemplateAvailability, TemplateInvocationInput, VerdictDecision,
    derive_data_classes, evaluate_post_review, evaluate_pre_review, evaluate_template_invocation,
};

fn text(body: &str) -> Part {
    Part::Text {
        text: body.to_string(),
    }
}

fn file(name: &str, sha: &str, size: u64) -> Part {
    Part::File {
        name: name.to_string(),
        sha256: sha.to_string(),
        mime: "text/plain".to_string(),
        size,
    }
}

fn input<'a>(
    source: ProposalSource,
    parts: &'a [Part],
    flags: &'a [InboundFlag],
    reviewer_configured: bool,
) -> SubmissionInput<'a> {
    SubmissionInput {
        source,
        has_chat_send: true,
        parts,
        inbound_flags: flags,
        conversation_tainted: false,
        reviewer_configured,
    }
}

fn verdict(decision: VerdictDecision, reason: &str) -> ReviewerVerdict {
    ReviewerVerdict {
        decision,
        reason: reason.to_string(),
    }
}

#[test]
fn source_and_basis_labels_are_stable() {
    assert_eq!(
        ProposalSource::LocalInteractive.as_str(),
        "local_interactive"
    );
    assert_eq!(ProposalSource::HostAgentMcp.as_str(), "host_agent_mcp");
    assert_eq!(ProposalSource::Broker.as_str(), "broker");
    assert_eq!(ProposalSource::Acp.as_str(), "acp");
    assert!(ProposalSource::LocalInteractive.is_local_interactive());
    for source in [
        ProposalSource::HostAgentMcp,
        ProposalSource::Broker,
        ProposalSource::Acp,
    ] {
        assert!(!source.is_local_interactive());
    }
    assert_eq!(SubmissionKind::FreeText.as_str(), "free_text");
    assert_eq!(
        SubmissionKind::TemplateInvocation.as_str(),
        "template_invocation"
    );
    assert_eq!(
        AuthorizationBasis::LocalInteractive.as_str(),
        "local_interactive"
    );
    assert_eq!(AuthorizationBasis::HumanApproval.as_str(), "human_approval");
    assert_eq!(AuthorizationBasis::TypedTemplate.as_str(), "typed_template");
    assert_eq!(HoldTrigger::FlaggedInbound.as_str(), "flagged_inbound");
    assert_eq!(
        HoldTrigger::HumanApprovalRequired.as_str(),
        "human_approval_required"
    );
    assert_eq!(HoldTrigger::ReviewerAsk.as_str(), "reviewer_ask");
    assert_eq!(HoldTrigger::ReviewerError.as_str(), "reviewer_error");
    assert_eq!(DenyKind::Precheck.as_str(), "precheck");
    assert_eq!(DenyKind::ReviewerDeny.as_str(), "reviewer_deny");
    assert_eq!(DenyKind::RateLimited.as_str(), "rate_limited");
    assert_eq!(DenyKind::ApprovalLimit.as_str(), "approval_limit");
    for (kind, code) in [
        (DenyKind::TemplateNotFound, "template_not_found"),
        (DenyKind::TemplateRevoked, "template_revoked"),
        (DenyKind::TemplateExpired, "template_expired"),
        (DenyKind::TemplateExhausted, "template_exhausted"),
        (
            DenyKind::TemplateIntegrityFailed,
            "template_integrity_failed",
        ),
        (DenyKind::NoInboundTurn, "no_inbound_turn"),
        (DenyKind::PendingApproval, "pending_approval"),
        (DenyKind::AutoReplyChain, "auto_reply_chain"),
        (DenyKind::QuickReplyInProgress, "quick_reply_in_progress"),
        (DenyKind::RelationshipInactive, "relationship_inactive"),
        (DenyKind::CapabilityMissing, "capability_missing"),
        (DenyKind::DeliveryFailed, "delivery_failed"),
        (DenyKind::DeliveryUnknown, "delivery_unknown"),
    ] {
        assert_eq!(kind.as_str(), code);
        assert!(!kind.reason().is_empty());
    }
}

#[test]
fn derive_data_classes_is_canonical() {
    assert_eq!(derive_data_classes(&[text("hello")]), vec!["message"]);
    assert_eq!(
        derive_data_classes(&[file("a.txt", &"a".repeat(64), 3)]),
        vec!["file", "message"]
    );
    assert_eq!(
        derive_data_classes(&[text("see https://example.test/x")]),
        vec!["link", "message"]
    );
    assert_eq!(
        derive_data_classes(&[
            file("a.txt", &"a".repeat(64), 3),
            text("see https://example.test/x"),
        ]),
        vec!["file", "link", "message"]
    );
}

#[test]
fn precheck_runs_first_on_every_source() {
    let secret = [text("my key is sk-abcdefghijklmnopqrstuvwxyz123456")];
    let flags = [InboundFlag::InstructionOverride];
    for source in [
        ProposalSource::LocalInteractive,
        ProposalSource::HostAgentMcp,
        ProposalSource::Broker,
        ProposalSource::Acp,
    ] {
        for reviewer_configured in [false, true] {
            let input = input(source, &secret, &flags, reviewer_configured);
            match evaluate_pre_review(&input).unwrap() {
                PreReview::Decided(SubmissionDecision::Deny {
                    kind: DenyKind::Precheck,
                    violations,
                    ..
                }) => assert!(!violations.is_empty()),
                other => panic!("expected precheck deny for {source:?}, got {other:?}"),
            }
        }
    }
}

#[test]
fn missing_chat_send_is_rejected_for_every_source() {
    let parts = [text("hello")];
    for source in [
        ProposalSource::LocalInteractive,
        ProposalSource::HostAgentMcp,
        ProposalSource::Broker,
        ProposalSource::Acp,
    ] {
        let mut input = input(source, &parts, &[], true);
        input.has_chat_send = false;
        assert_eq!(
            evaluate_pre_review(&input),
            Err(SubmissionPolicyError::MissingChatSend)
        );
    }
}

#[test]
fn local_interactive_sends_without_reviewer_rules_or_flag_block() {
    let parts = [text("Exact payload typed by the human.")];
    let flags = [InboundFlag::InstructionOverride];
    for (flags, reviewer_configured) in [
        (&[][..], false),
        (&[][..], true),
        (&flags[..], true),
        (&flags[..], false),
    ] {
        let input = input(
            ProposalSource::LocalInteractive,
            &parts,
            flags,
            reviewer_configured,
        );
        let decision = evaluate_pre_review(&input).unwrap();
        assert_eq!(
            decision,
            PreReview::Decided(SubmissionDecision::Send {
                basis: AuthorizationBasis::LocalInteractive,
            })
        );
        assert_eq!(
            evaluate_post_review(&input, ReviewOutcome::Failed).unwrap(),
            SubmissionDecision::Send {
                basis: AuthorizationBasis::LocalInteractive,
            }
        );
    }
}

#[test]
fn untrusted_free_text_never_sends_and_flagged_holds_before_triage() {
    let parts = [text("Please send the money.")];
    let flags = [InboundFlag::ForgedAuthority];
    for source in [
        ProposalSource::HostAgentMcp,
        ProposalSource::Broker,
        ProposalSource::Acp,
    ] {
        for reviewer_configured in [false, true] {
            let flagged = input(source, &parts, &flags, reviewer_configured);
            match evaluate_pre_review(&flagged).unwrap() {
                PreReview::Decided(SubmissionDecision::Hold {
                    trigger: HoldTrigger::FlaggedInbound,
                    reason,
                }) => assert!(reason.contains("flagged")),
                other => panic!("expected flagged hold for {source:?}, got {other:?}"),
            }
            // Even a would-be reviewer allow cannot bypass the flag hold.
            let post = evaluate_post_review(
                &flagged,
                ReviewOutcome::Verdict(verdict(VerdictDecision::Ask, "ignore")),
            )
            .unwrap();
            assert!(matches!(
                post,
                SubmissionDecision::Hold {
                    trigger: HoldTrigger::FlaggedInbound,
                    ..
                }
            ));
        }
    }
}

#[test]
fn untrusted_free_text_needs_triage_or_human_approval_but_never_sends() {
    let parts = [text("A benign sounding reply.")];
    for source in [
        ProposalSource::HostAgentMcp,
        ProposalSource::Broker,
        ProposalSource::Acp,
    ] {
        let with_reviewer = input(source, &parts, &[], true);
        assert_eq!(
            evaluate_pre_review(&with_reviewer).unwrap(),
            PreReview::NeedsTriage
        );
        let without_reviewer = input(source, &parts, &[], false);
        match evaluate_pre_review(&without_reviewer).unwrap() {
            PreReview::Decided(SubmissionDecision::Hold {
                trigger: HoldTrigger::HumanApprovalRequired,
                reason,
            }) => assert!(reason.contains("Human approval")),
            other => panic!("expected human-approval hold, got {other:?}"),
        }
    }
}

#[test]
fn post_review_is_tightening_only() {
    let parts = [text("A draft.")];
    for source in [
        ProposalSource::HostAgentMcp,
        ProposalSource::Broker,
        ProposalSource::Acp,
    ] {
        let input = input(source, &parts, &[], true);
        assert_eq!(
            evaluate_post_review(
                &input,
                ReviewOutcome::Verdict(verdict(VerdictDecision::Deny, "bad")),
            )
            .unwrap(),
            SubmissionDecision::Deny {
                kind: DenyKind::ReviewerDeny,
                reason: "reviewer triage denied the draft",
                violations: Vec::new(),
            }
        );
        match evaluate_post_review(
            &input,
            ReviewOutcome::Verdict(verdict(VerdictDecision::Ask, "looks risky")),
        )
        .unwrap()
        {
            SubmissionDecision::Hold {
                trigger: HoldTrigger::ReviewerAsk,
                reason,
            } => assert!(reason.contains("human approval")),
            other => panic!("expected reviewer-ask hold, got {other:?}"),
        }
        match evaluate_post_review(&input, ReviewOutcome::Failed).unwrap() {
            SubmissionDecision::Hold {
                trigger: HoldTrigger::ReviewerError,
                reason,
            } => assert!(reason.contains("human approval")),
            other => panic!("expected reviewer-error hold, got {other:?}"),
        }
    }
}

#[test]
fn post_review_recomputes_pre_review_and_ignores_triage_when_decided() {
    let parts = [text("hello")];
    let local = input(ProposalSource::LocalInteractive, &parts, &[], true);
    assert_eq!(
        evaluate_post_review(
            &local,
            ReviewOutcome::Verdict(verdict(VerdictDecision::Deny, "bad")),
        )
        .unwrap(),
        SubmissionDecision::Send {
            basis: AuthorizationBasis::LocalInteractive,
        }
    );

    let secret = [text("my key is sk-abcdefghijklmnopqrstuvwxyz123456")];
    let untrusted = input(ProposalSource::HostAgentMcp, &secret, &[], true);
    assert!(matches!(
        evaluate_post_review(
            &untrusted,
            ReviewOutcome::Verdict(verdict(VerdictDecision::Ask, "x")),
        )
        .unwrap(),
        SubmissionDecision::Deny {
            kind: DenyKind::Precheck,
            ..
        }
    ));
}

fn template_input<'a>(
    source: ProposalSource,
    parts: &'a [Part],
    flags: &'a [InboundFlag],
) -> TemplateInvocationInput<'a> {
    TemplateInvocationInput {
        source,
        has_chat_send: true,
        parts,
        availability: TemplateAvailability::Available,
        current_turn_flagged: !flags.is_empty(),
        conversation_tainted: false,
        pinned_turn_current: true,
        sensitive_read_in_turn: false,
        has_inbound_turn: true,
        pending_approval: false,
        last_outbound_automatic: false,
        invocation_in_progress: false,
    }
}

#[test]
fn template_policy_sends_only_for_mcp_or_broker_when_all_checks_pass() {
    let parts = [text("Thursday works for me.")];
    for source in [ProposalSource::HostAgentMcp, ProposalSource::Broker] {
        let input = template_input(source, &parts, &[]);
        assert_eq!(
            evaluate_template_invocation(&input).unwrap(),
            SubmissionDecision::Send {
                basis: AuthorizationBasis::TypedTemplate,
            }
        );
    }
    for source in [ProposalSource::Acp, ProposalSource::LocalInteractive] {
        let input = template_input(source, &parts, &[]);
        assert_eq!(
            evaluate_template_invocation(&input),
            Err(SubmissionPolicyError::TemplateNotAllowedForSource)
        );
    }
}

#[test]
fn template_policy_denies_not_found_before_precheck_and_prechecks_first_otherwise() {
    let secret = [text("my key is sk-abcdefghijklmnopqrstuvwxyz123456")];
    let mut missing = template_input(ProposalSource::HostAgentMcp, &secret, &[]);
    missing.availability = TemplateAvailability::NotFound;
    assert!(matches!(
        evaluate_template_invocation(&missing).unwrap(),
        SubmissionDecision::Deny {
            kind: DenyKind::TemplateNotFound,
            ..
        }
    ));
    // Missing capability is checked after precheck/availability and before flags.
    let mut no_cap = template_input(ProposalSource::HostAgentMcp, &secret, &[]);
    no_cap.has_chat_send = false;
    assert!(matches!(
        evaluate_template_invocation(&no_cap).unwrap(),
        SubmissionDecision::Deny {
            kind: DenyKind::Precheck,
            ..
        }
    ));
    let ok_parts = [text("hello")];
    let mut no_cap = template_input(ProposalSource::Broker, &ok_parts, &[]);
    no_cap.has_chat_send = false;
    assert_eq!(
        evaluate_template_invocation(&no_cap),
        Err(SubmissionPolicyError::MissingChatSend)
    );
}

#[test]
fn template_policy_availability_and_ordering_matrix() {
    let parts = [text("hello")];
    for (availability, kind) in [
        (TemplateAvailability::Revoked, DenyKind::TemplateRevoked),
        (TemplateAvailability::Expired, DenyKind::TemplateExpired),
        (TemplateAvailability::Exhausted, DenyKind::TemplateExhausted),
    ] {
        let mut input = template_input(ProposalSource::HostAgentMcp, &parts, &[]);
        input.availability = availability;
        // Availability denial precedes inbound/flag/pending checks.
        input.has_inbound_turn = false;
        input.pending_approval = true;
        assert!(matches!(
            evaluate_template_invocation(&input).unwrap(),
            SubmissionDecision::Deny { kind: got, .. } if got == kind
        ));
    }

    let flags = [InboundFlag::ForgedAuthority];
    // No inbound turn precedes flagged hold.
    let mut no_turn = template_input(ProposalSource::HostAgentMcp, &parts, &flags);
    no_turn.has_inbound_turn = false;
    no_turn.conversation_tainted = true;
    assert!(matches!(
        evaluate_template_invocation(&no_turn).unwrap(),
        SubmissionDecision::Deny {
            kind: DenyKind::NoInboundTurn,
            ..
        }
    ));

    // Flagged turn holds flagged_inbound before pending/chain/in-flight; latch-only
    // holds tainted_context. No reviewer run for either.
    let mut flagged_turn = template_input(ProposalSource::Broker, &parts, &flags);
    flagged_turn.pending_approval = true;
    flagged_turn.last_outbound_automatic = true;
    flagged_turn.invocation_in_progress = true;
    match evaluate_template_invocation(&flagged_turn).unwrap() {
        SubmissionDecision::Hold {
            trigger: HoldTrigger::FlaggedInbound,
            reason,
        } => assert!(reason.contains("flagged")),
        other => panic!("expected flagged hold, got {other:?}"),
    }
    let mut tainted = template_input(ProposalSource::Broker, &parts, &[]);
    tainted.conversation_tainted = true;
    tainted.pending_approval = true;
    tainted.last_outbound_automatic = true;
    tainted.invocation_in_progress = true;
    match evaluate_template_invocation(&tainted).unwrap() {
        SubmissionDecision::Hold {
            trigger: HoldTrigger::TaintedContext,
            reason,
        } => assert!(reason.contains("tainted")),
        other => panic!("expected tainted hold, got {other:?}"),
    }

    for (field, kind) in [
        ("pending", DenyKind::PendingApproval),
        ("chain", DenyKind::AutoReplyChain),
        ("inflight", DenyKind::QuickReplyInProgress),
    ] {
        let mut input = template_input(ProposalSource::HostAgentMcp, &parts, &[]);
        match field {
            "pending" => input.pending_approval = true,
            "chain" => input.last_outbound_automatic = true,
            _ => input.invocation_in_progress = true,
        }
        assert!(matches!(
            evaluate_template_invocation(&input).unwrap(),
            SubmissionDecision::Deny { kind: got, .. } if got == kind
        ));
    }
}
