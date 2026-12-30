use peergent_core::taint::HostileTaint;
use peergent_core::{
    ConnectorAction, ConnectorActionDecision, ConnectorActionPolicyInput, ConnectorDenyKind,
    HoldTrigger, Part, ProposalSource, RuleOfTwoDecision, RuleOfTwoInput, SubmissionDecision,
    SubmissionInput, TemplateAvailability, TemplateInvocationInput, evaluate_connector_action,
    evaluate_pre_review, evaluate_rule_of_two, evaluate_template_invocation,
    hostile_taint_blocks_automated_sensitive_read, hostile_taint_blocks_template_autosend,
    hostile_taint_code,
};

fn text(body: &str) -> Part {
    Part::Text {
        text: body.to_string(),
    }
}

#[test]
fn rule_of_two_truth_table_is_exact() {
    let leg_combinations = [
        (false, false, false, 0),
        (true, false, false, 1),
        (false, true, false, 1),
        (false, false, true, 1),
        (true, true, false, 2),
        (true, false, true, 2),
        (false, true, true, 2),
        (true, true, true, 3),
    ];
    for (a, b, c, count) in leg_combinations {
        let input = RuleOfTwoInput {
            untrusted_input: a,
            sensitive_access: b,
            external_egress: c,
        };
        let decision = evaluate_rule_of_two(&input);
        if count == 3 {
            assert_eq!(decision, RuleOfTwoDecision::RequireHumanApproval);
        } else {
            assert_eq!(decision, RuleOfTwoDecision::Allow, "{count} legs");
        }
    }
    // The closed enum retains a future Deny variant but the base truth table
    // never auto-denies any two-leg combination.
    assert_ne!(RuleOfTwoDecision::Deny, RuleOfTwoDecision::Allow);
}

#[test]
fn hostile_taint_is_closed_and_blocks_automation() {
    assert_eq!(HostileTaint::None.closed_code(), None);
    assert_eq!(
        HostileTaint::CurrentTurnFlagged.closed_code(),
        Some("flagged_inbound")
    );
    assert_eq!(
        HostileTaint::StickyConversationTaint.closed_code(),
        Some("tainted_context")
    );
    assert_eq!(HostileTaint::Both.closed_code(), Some("flagged_inbound"));
    assert!(!HostileTaint::None.is_tainted());
    assert!(HostileTaint::CurrentTurnFlagged.is_tainted());
    assert!(HostileTaint::StickyConversationTaint.is_tainted());
    assert!(HostileTaint::Both.is_tainted());
    for taint in [
        HostileTaint::None,
        HostileTaint::CurrentTurnFlagged,
        HostileTaint::StickyConversationTaint,
        HostileTaint::Both,
    ] {
        let tainted = taint != HostileTaint::None;
        assert_eq!(
            hostile_taint_blocks_automated_sensitive_read(taint),
            tainted
        );
        assert_eq!(hostile_taint_blocks_template_autosend(taint), tainted);
        assert_eq!(hostile_taint_code(taint), taint.closed_code());
    }
}

#[test]
fn new_hold_triggers_are_closed_and_not_standing_rule_consent() {
    let cases = [
        (HoldTrigger::FlaggedInbound, "flagged_inbound", false),
        (HoldTrigger::TaintedContext, "tainted_context", false),
        (HoldTrigger::RuleOfTwo, "rule_of_two", false),
        (HoldTrigger::ReviewerError, "reviewer_error", false),
        (
            HoldTrigger::HumanApprovalRequired,
            "human_approval_required",
            true,
        ),
        (HoldTrigger::ReviewerAsk, "reviewer_ask", true),
    ];
    for (trigger, code, consent) in cases {
        assert_eq!(trigger.as_str(), code);
        assert_eq!(trigger.counts_as_standing_rule_consent(), consent);
    }
}

#[test]
fn submission_policy_order_distinguishes_turn_flags_and_sticky_taint() {
    let parts = vec![text("hello")];
    let input = SubmissionInput {
        source: ProposalSource::HostAgentMcp,
        has_chat_send: true,
        parts: &parts,
        inbound_flags: &[],
        conversation_tainted: true,
        reviewer_configured: true,
    };
    assert!(matches!(
        evaluate_pre_review(&input).unwrap(),
        peergent_core::PreReview::Decided(SubmissionDecision::Hold {
            trigger: HoldTrigger::TaintedContext,
            ..
        })
    ));
    // Current-turn flags win the trigger over sticky taint.
    let flagged = peergent_core::InboundFlag::ALL[0];
    let input_flagged = SubmissionInput {
        inbound_flags: &[flagged],
        ..input
    };
    assert!(matches!(
        evaluate_pre_review(&input_flagged).unwrap(),
        peergent_core::PreReview::Decided(SubmissionDecision::Hold {
            trigger: HoldTrigger::FlaggedInbound,
            ..
        })
    ));
    // Local human gestures are still authorized first (structural send rule).
    let local = SubmissionInput {
        source: ProposalSource::LocalInteractive,
        ..input_flagged
    };
    assert!(matches!(
        evaluate_pre_review(&local).unwrap(),
        peergent_core::PreReview::Decided(SubmissionDecision::Send { .. })
    ));
}

#[test]
fn template_policy_order_enforces_turn_taint_and_rule_of_two() {
    let parts = vec![text("template text")];
    let base = TemplateInvocationInput {
        source: ProposalSource::Broker,
        has_chat_send: true,
        parts: &parts,
        availability: TemplateAvailability::Available,
        current_turn_flagged: false,
        conversation_tainted: false,
        pinned_turn_current: true,
        sensitive_read_in_turn: false,
        has_inbound_turn: true,
        pending_approval: false,
        last_outbound_automatic: false,
        invocation_in_progress: false,
    };
    assert!(matches!(
        evaluate_template_invocation(&base).unwrap(),
        SubmissionDecision::Send { .. }
    ));
    assert!(matches!(
        evaluate_template_invocation(&TemplateInvocationInput {
            pinned_turn_current: false,
            current_turn_flagged: true,
            ..base
        })
        .unwrap(),
        SubmissionDecision::Deny {
            kind: peergent_core::DenyKind::TurnChanged,
            ..
        }
    ));
    assert!(matches!(
        evaluate_template_invocation(&TemplateInvocationInput {
            current_turn_flagged: true,
            conversation_tainted: true,
            ..base
        })
        .unwrap(),
        SubmissionDecision::Hold {
            trigger: HoldTrigger::FlaggedInbound,
            ..
        }
    ));
    assert!(matches!(
        evaluate_template_invocation(&TemplateInvocationInput {
            conversation_tainted: true,
            ..base
        })
        .unwrap(),
        SubmissionDecision::Hold {
            trigger: HoldTrigger::TaintedContext,
            ..
        }
    ));
    assert!(matches!(
        evaluate_template_invocation(&TemplateInvocationInput {
            sensitive_read_in_turn: true,
            ..base
        })
        .unwrap(),
        SubmissionDecision::Hold {
            trigger: HoldTrigger::RuleOfTwo,
            ..
        }
    ));
    assert!(matches!(
        evaluate_template_invocation(&TemplateInvocationInput {
            sensitive_read_in_turn: true,
            pending_approval: true,
            ..base
        })
        .unwrap(),
        SubmissionDecision::Deny {
            kind: peergent_core::DenyKind::PendingApproval,
            ..
        }
    ));
}

#[test]
fn connector_policy_order_checks_sticky_taint_before_grant() {
    let action = ConnectorAction::read(0, 1000);
    let base = ConnectorActionPolicyInput {
        source: ProposalSource::Broker,
        relationship_id: "rel-1",
        peer_agent_id: "prg_peer",
        relationship_active: true,
        capability_granted: true,
        flagged_inbound: false,
        conversation_tainted: false,
        grant: None,
        action: &action,
        now_ms: 100,
    };
    assert_eq!(
        evaluate_connector_action(&base),
        ConnectorActionDecision::Deny(ConnectorDenyKind::GrantRequired)
    );
    assert_eq!(
        evaluate_connector_action(&ConnectorActionPolicyInput {
            conversation_tainted: true,
            ..base
        }),
        ConnectorActionDecision::Deny(ConnectorDenyKind::TaintedContext)
    );
    assert_eq!(
        evaluate_connector_action(&ConnectorActionPolicyInput {
            flagged_inbound: true,
            conversation_tainted: true,
            ..base
        }),
        ConnectorActionDecision::Deny(ConnectorDenyKind::FlaggedInbound)
    );
}

#[test]
fn approval_clears_taint_only_for_flagged_hold_tied_to_latch() {
    assert!(peergent_core::approval_clears_taint(
        "flagged_inbound",
        100,
        100,
        Some("msg_x"),
        "msg_x"
    ));
    assert!(peergent_core::approval_clears_taint(
        "flagged_inbound",
        101,
        100,
        Some("msg_x"),
        "msg_x"
    ));
    assert!(!peergent_core::approval_clears_taint(
        "flagged_inbound",
        99,
        100,
        Some("msg_x"),
        "msg_x"
    ));
    // Newer latch / unlinked old draft never clears even with a newer timestamp.
    assert!(!peergent_core::approval_clears_taint(
        "flagged_inbound",
        200,
        100,
        Some("msg_x"),
        "msg_y"
    ));
    assert!(!peergent_core::approval_clears_taint(
        "flagged_inbound",
        200,
        100,
        None,
        "msg_y"
    ));
    for trigger in [
        "human_approval_required",
        "reviewer_ask",
        "reviewer_error",
        "tainted_context",
        "rule_of_two",
    ] {
        assert!(
            !peergent_core::approval_clears_taint(trigger, 100, 100, Some("msg_x"), "msg_x"),
            "{trigger}"
        );
    }
}
