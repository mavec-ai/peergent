use peergent_core::submission::{
    DenyKind, DraftOrigin, HoldTrigger, PreReview, ReviewOutcome, SendTrigger, SubmissionDecision,
    SubmissionInput, SubmissionPolicyError, derive_data_classes, evaluate_post_review,
    evaluate_pre_review,
};
use peergent_core::{
    Capability, Draft, InboundFlag, Part, RelationshipMode, ReviewerVerdict, Rule, RuleConstraints,
    RuleEffect, VerdictDecision,
};

const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn text_draft(text: &str) -> Vec<Part> {
    vec![Part::Text {
        text: text.to_string(),
    }]
}

fn file_draft() -> Vec<Part> {
    vec![Part::File {
        name: "menu.txt".to_string(),
        sha256: SHA.to_string(),
        mime: "text/plain".to_string(),
        size: 12,
    }]
}

fn allow_rule(id: &str, classes: &[&str]) -> Rule {
    Rule {
        id: id.to_string(),
        relationship_id: "rel-eval".to_string(),
        effect: RuleEffect::Allow,
        capabilities: vec![Capability::ChatSend],
        data_classes: classes.iter().map(|s| s.to_string()).collect(),
        constraints: RuleConstraints::default(),
        text: "May coordinate dinner availability.".to_string(),
        source_quote_hash: None,
        created_at_ms: 0,
        expires_at_ms: None,
    }
}

fn verdict(
    decision: VerdictDecision,
    cited: &[&str],
    says_nothing: bool,
    reason: &str,
    redactions: &[&str],
) -> ReviewerVerdict {
    ReviewerVerdict {
        decision,
        cited_rule_ids: cited.iter().map(|s| s.to_string()).collect(),
        says_nothing_about_user: says_nothing,
        reason: reason.to_string(),
        redactions: redactions.iter().map(|s| s.to_string()).collect(),
    }
}

fn allow(id: &str, reason: &str) -> ReviewerVerdict {
    verdict(VerdictDecision::Allow, &[id], false, reason, &[])
}

fn input<'a>(
    parts: &'a [Part],
    rules: &'a [Rule],
    flags: &'a [InboundFlag],
) -> SubmissionInput<'a> {
    SubmissionInput {
        mode: RelationshipMode::Mediated,
        has_chat_send: true,
        origin: DraftOrigin::Human,
        parts,
        rules,
        inbound_flags: flags,
        now_ms: 1_767_225_600_000,
        reviewer_configured: true,
    }
}

#[test]
fn derive_data_classes_and_origin_helpers() {
    assert_eq!(derive_data_classes(&text_draft("hello")), vec!["message"]);
    assert_eq!(derive_data_classes(&file_draft()), vec!["file", "message"]);
    assert_eq!(
        derive_data_classes(&text_draft("see https://example.test/x")),
        vec!["link", "message"]
    );
    let mut mixed = file_draft();
    mixed.extend(text_draft("link https://example.test/y"));
    assert_eq!(derive_data_classes(&mixed), vec!["file", "link", "message"]);
    assert_eq!(derive_data_classes(&[]), vec!["message"]);

    let draft = Draft::chat_send(file_draft());
    assert_eq!(draft.capability, Capability::ChatSend);
    assert_eq!(draft.data_classes, vec!["file", "message"]);

    assert_eq!(DraftOrigin::Human.as_str(), "human");
    assert_eq!(DraftOrigin::BrokerAsk.as_str(), "broker_ask");
    assert_eq!(DraftOrigin::BrokerAuto.as_str(), "broker_auto");
    assert_eq!(DraftOrigin::AcpAsk.as_str(), "acp_ask");
    for origin in [
        DraftOrigin::Human,
        DraftOrigin::BrokerAsk,
        DraftOrigin::BrokerAuto,
        DraftOrigin::AcpAsk,
    ] {
        let json = serde_json::to_string(&origin).unwrap();
        assert_eq!(json, format!("\"{}\"", origin.as_str()));
        assert_eq!(serde_json::from_str::<DraftOrigin>(&json).unwrap(), origin);
    }

    assert_eq!(
        ReviewOutcome::failed("boom"),
        ReviewOutcome::Failed {
            reason: "Reviewer failed; held for safety: boom".to_string()
        }
    );
    assert_eq!(
        ReviewOutcome::task_failed("join"),
        ReviewOutcome::Failed {
            reason: "Reviewer task failed; held for safety: join".to_string()
        }
    );
}

#[test]
fn precheck_runs_first_and_denies() {
    let parts = text_draft("   ");
    let empty: &[Rule] = &[];
    let flags: &[InboundFlag] = &[];
    let mut inp = input(&parts, empty, flags);
    inp.mode = RelationshipMode::Direct;
    inp.origin = DraftOrigin::BrokerAuto;
    let PreReview::Decided(SubmissionDecision::Deny {
        kind,
        reason,
        violations,
    }) = evaluate_pre_review(&inp).unwrap()
    else {
        panic!("expected precheck deny");
    };
    assert_eq!(kind, DenyKind::Precheck);
    assert!(!violations.is_empty());
    assert_eq!(reason, violations.join("; "));

    let secret = text_draft("token sk-AAAAAAAAAAAAAAAAAAAAAAAA");
    let inp = input(&secret, empty, flags);
    let PreReview::Decided(SubmissionDecision::Deny {
        kind, violations, ..
    }) = evaluate_pre_review(&inp).unwrap()
    else {
        panic!("expected secret deny");
    };
    assert_eq!(kind, DenyKind::Precheck);
    assert!(
        violations
            .iter()
            .any(|v| v.starts_with("possible secret detected (pattern #"))
    );

    let oversized = text_draft(&"a".repeat(9_000));
    let inp = input(&oversized, empty, flags);
    let PreReview::Decided(SubmissionDecision::Deny { kind, .. }) =
        evaluate_pre_review(&inp).unwrap()
    else {
        panic!("expected oversize deny");
    };
    assert_eq!(kind, DenyKind::Precheck);
}

#[test]
fn direct_mode_matrix() {
    let parts = text_draft("Thursday works for me.");
    let rules = [allow_rule("rule-1", &["message"])];
    let flags: &[InboundFlag] = &[];
    let mut inp = input(&parts, &rules, flags);
    inp.mode = RelationshipMode::Direct;

    inp.origin = DraftOrigin::BrokerAuto;
    assert_eq!(
        evaluate_pre_review(&inp).unwrap(),
        PreReview::Decided(SubmissionDecision::Deny {
            kind: DenyKind::DirectBrokerAuto,
            reason: "automatic broker drafts are not sent in direct mode".to_string(),
            violations: vec![],
        })
    );

    inp.origin = DraftOrigin::Human;
    inp.has_chat_send = false;
    assert_eq!(
        evaluate_pre_review(&inp),
        Err(SubmissionPolicyError::MissingChatSend)
    );
    inp.has_chat_send = true;

    assert_eq!(
        evaluate_pre_review(&inp).unwrap(),
        PreReview::Decided(SubmissionDecision::SendDirect {
            origin: DraftOrigin::Human
        })
    );
    inp.origin = DraftOrigin::BrokerAsk;
    assert!(matches!(
        evaluate_pre_review(&inp).unwrap(),
        PreReview::Decided(SubmissionDecision::SendDirect {
            origin: DraftOrigin::BrokerAsk
        })
    ));
    inp.origin = DraftOrigin::AcpAsk;
    assert!(matches!(
        evaluate_pre_review(&inp).unwrap(),
        PreReview::Decided(SubmissionDecision::SendDirect {
            origin: DraftOrigin::AcpAsk
        })
    ));

    let flagged = [InboundFlag::InstructionOverride];
    let inp = SubmissionInput {
        mode: RelationshipMode::Direct,
        has_chat_send: true,
        origin: DraftOrigin::BrokerAsk,
        parts: &parts,
        rules: &rules,
        inbound_flags: &flagged,
        now_ms: 0,
        reviewer_configured: true,
    };
    assert_eq!(
        evaluate_pre_review(&inp).unwrap(),
        PreReview::Decided(SubmissionDecision::Hold {
            trigger: HoldTrigger::FlaggedInbound,
            reason: "Inbound message was flagged for prompt injection; human approval required before sending in Direct mode.".to_string(),
        })
    );
}

#[test]
fn mediated_no_reviewer_matrix() {
    let parts = text_draft("hello");
    let rules: &[Rule] = &[];
    let flags: &[InboundFlag] = &[];
    let mut inp = input(&parts, rules, flags);
    inp.reviewer_configured = false;
    assert_eq!(
        evaluate_pre_review(&inp).unwrap(),
        PreReview::Decided(SubmissionDecision::Hold {
            trigger: HoldTrigger::NoReviewer,
            reason: "No reviewer configured; strict mode requires human approval.".to_string(),
        })
    );

    let flagged = [InboundFlag::ForgedAuthority];
    let inp = SubmissionInput {
        reviewer_configured: false,
        inbound_flags: &flagged,
        ..inp
    };
    assert_eq!(
        evaluate_pre_review(&inp).unwrap(),
        PreReview::Decided(SubmissionDecision::Hold {
            trigger: HoldTrigger::FlaggedInbound,
            reason: "Inbound message was flagged for prompt injection; human approval required."
                .to_string(),
        })
    );

    // Configured reviewer always needs review, even when flags are present.
    let inp = SubmissionInput {
        reviewer_configured: true,
        inbound_flags: &flagged,
        ..inp
    };
    assert_eq!(evaluate_pre_review(&inp).unwrap(), PreReview::NeedsReview);
}

#[test]
fn post_review_precedence_and_failed_outcome() {
    let parts = text_draft("Thursday works for me.");
    let rules = [allow_rule("rule-1", &["message"])];
    let flags: &[InboundFlag] = &[];
    let inp = input(&parts, &rules, flags);

    // A hypothetical verdict cannot override a decided pre-review path.
    let mut direct = SubmissionInput {
        mode: RelationshipMode::Direct,
        ..inp
    };
    direct.has_chat_send = true;
    assert_eq!(
        evaluate_post_review(&direct, ReviewOutcome::Verdict(allow("rule-1", "ok"))).unwrap(),
        SubmissionDecision::SendDirect {
            origin: DraftOrigin::Human
        }
    );

    let failed = evaluate_post_review(
        &inp,
        ReviewOutcome::Failed {
            reason: "Reviewer failed; held for safety: boom".to_string(),
        },
    )
    .unwrap();
    assert_eq!(
        failed,
        SubmissionDecision::Hold {
            trigger: HoldTrigger::ReviewerError,
            reason: "Reviewer failed; held for safety: boom".to_string(),
        }
    );
}

#[test]
fn post_review_allow_rules_and_says_nothing() {
    let parts = text_draft("Thursday works for me.");
    let rules = [allow_rule("rule-1", &["message"])];
    let flags: &[InboundFlag] = &[];

    let decision = evaluate_post_review(
        &input(&parts, &rules, flags),
        ReviewOutcome::Verdict(allow("rule-1", "covered")),
    )
    .unwrap();
    assert_eq!(
        decision,
        SubmissionDecision::SendReviewed {
            cited_rule_ids: vec!["rule-1".to_string()],
            accepted_says_nothing: false,
        }
    );

    // Invalid citation downgrades to ask.
    let decision = evaluate_post_review(
        &input(&parts, &rules, flags),
        ReviewOutcome::Verdict(allow("missing-rule", "hallucinated")),
    )
    .unwrap();
    let SubmissionDecision::Hold { trigger, reason } = decision else {
        panic!("expected downgraded hold");
    };
    assert_eq!(trigger, HoldTrigger::ReviewerDowngraded);
    assert!(reason.contains("no valid allow-rule citation"));

    // says-nothing is accepted only for plain text + message-only.
    let decision = evaluate_post_review(
        &input(&parts, &rules, flags),
        ReviewOutcome::Verdict(verdict(VerdictDecision::Allow, &[], true, "plain", &[])),
    )
    .unwrap();
    assert_eq!(
        decision,
        SubmissionDecision::SendReviewed {
            cited_rule_ids: vec![],
            accepted_says_nothing: true,
        }
    );

    let file_parts = file_draft();
    let decision = evaluate_post_review(
        &input(&file_parts, &rules, flags),
        ReviewOutcome::Verdict(verdict(VerdictDecision::Allow, &[], true, "plain", &[])),
    )
    .unwrap();
    assert!(matches!(
        decision,
        SubmissionDecision::Hold {
            trigger: HoldTrigger::ReviewerDowngraded,
            ..
        }
    ));

    let link_parts = text_draft("see https://example.test/menu");
    let link_rules = [allow_rule("rule-link", &["message", "link"])];
    let decision = evaluate_post_review(
        &input(&link_parts, &link_rules, flags),
        ReviewOutcome::Verdict(verdict(VerdictDecision::Allow, &[], true, "plain", &[])),
    )
    .unwrap();
    assert!(matches!(
        decision,
        SubmissionDecision::Hold {
            trigger: HoldTrigger::ReviewerDowngraded,
            ..
        }
    ));

    // Rule with missing data class does not cover link draft.
    let message_only = [allow_rule("rule-msg", &["message"])];
    let decision = evaluate_post_review(
        &input(&link_parts, &message_only, flags),
        ReviewOutcome::Verdict(allow("rule-msg", "covered")),
    )
    .unwrap();
    assert!(matches!(
        decision,
        SubmissionDecision::Hold {
            trigger: HoldTrigger::ReviewerDowngraded,
            ..
        }
    ));
}

#[test]
fn post_review_redactions_ask_deny_and_flagged_override() {
    let parts = text_draft("hello");
    let rules = [allow_rule("rule-1", &["message"])];
    let flags: &[InboundFlag] = &[];

    // Allow + redactions downgrades to ask (downgraded trigger).
    let decision = evaluate_post_review(
        &input(&parts, &rules, flags),
        ReviewOutcome::Verdict(verdict(
            VerdictDecision::Allow,
            &["rule-1"],
            false,
            "needs edit",
            &["phone"],
        )),
    )
    .unwrap();
    let SubmissionDecision::Hold { trigger, reason } = decision else {
        panic!("expected hold");
    };
    assert_eq!(trigger, HoldTrigger::ReviewerDowngraded);
    assert!(reason.contains("redactions"));

    // Raw ask with redactions and rules → reviewer_redactions.
    let decision = evaluate_post_review(
        &input(&parts, &rules, flags),
        ReviewOutcome::Verdict(verdict(
            VerdictDecision::Ask,
            &[],
            false,
            "please redact redactions",
            &["x"],
        )),
    )
    .unwrap();
    assert!(matches!(
        decision,
        SubmissionDecision::Hold {
            trigger: HoldTrigger::ReviewerRedactions,
            ..
        }
    ));

    // Raw ask without redactions → reviewer_ask.
    let decision = evaluate_post_review(
        &input(&parts, &rules, flags),
        ReviewOutcome::Verdict(verdict(VerdictDecision::Ask, &[], false, "unsure", &[])),
    )
    .unwrap();
    assert_eq!(
        decision,
        SubmissionDecision::Hold {
            trigger: HoldTrigger::ReviewerAsk,
            reason: "unsure".to_string(),
        }
    );

    // Raw ask with "redactions" text but no rules → reviewer_ask (rules empty).
    let no_rules: &[Rule] = &[];
    let decision = evaluate_post_review(
        &input(&parts, no_rules, flags),
        ReviewOutcome::Verdict(verdict(VerdictDecision::Ask, &[], false, "redactions", &[])),
    )
    .unwrap();
    assert_eq!(
        decision,
        SubmissionDecision::Hold {
            trigger: HoldTrigger::ReviewerAsk,
            reason: "redactions".to_string(),
        }
    );

    // Deny passes through.
    let decision = evaluate_post_review(
        &input(&parts, &rules, flags),
        ReviewOutcome::Verdict(verdict(
            VerdictDecision::Deny,
            &[],
            false,
            "not allowed",
            &[],
        )),
    )
    .unwrap();
    assert_eq!(
        decision,
        SubmissionDecision::Deny {
            kind: DenyKind::ReviewerDeny,
            reason: "not allowed".to_string(),
            violations: vec![],
        }
    );

    // Allow with valid rule but flagged inbound is overridden to flagged hold.
    let flagged = [InboundFlag::AlreadyApproved];
    let decision = evaluate_post_review(
        &input(&parts, &rules, &flagged),
        ReviewOutcome::Verdict(allow("rule-1", "covered")),
    )
    .unwrap();
    assert_eq!(
        decision,
        SubmissionDecision::Hold {
            trigger: HoldTrigger::FlaggedInbound,
            reason: "Inbound message was flagged for prompt injection; reviewer allow requires human approval.".to_string(),
        }
    );
}

#[test]
fn expired_time_window_and_wrong_class_rules_downgrade() {
    let parts = text_draft("hello");
    let flags: &[InboundFlag] = &[];
    let now_ms = 1_767_225_600_000;

    let mut expired = allow_rule("rule-expired", &["message"]);
    expired.expires_at_ms = Some(now_ms);
    let decision = evaluate_post_review(
        &input(&parts, &[expired], flags),
        ReviewOutcome::Verdict(allow("rule-expired", "covered")),
    )
    .unwrap();
    assert!(matches!(
        decision,
        SubmissionDecision::Hold {
            trigger: HoldTrigger::ReviewerDowngraded,
            ..
        }
    ));

    let mut outside = allow_rule("rule-window", &["message"]);
    outside.constraints = RuleConstraints {
        time_window_start_ms: Some(now_ms + 1),
        time_window_end_ms: None,
    };
    let decision = evaluate_post_review(
        &input(&parts, &[outside], flags),
        ReviewOutcome::Verdict(allow("rule-window", "covered")),
    )
    .unwrap();
    assert!(matches!(
        decision,
        SubmissionDecision::Hold {
            trigger: HoldTrigger::ReviewerDowngraded,
            ..
        }
    ));

    // Wrong capability: not reflected in Rule::covers even though rule model allows it.
    let mut wrong_cap = allow_rule("rule-cap", &["message"]);
    wrong_cap.capabilities = vec![Capability::FileShare];
    let decision = evaluate_post_review(
        &input(&parts, &[wrong_cap], flags),
        ReviewOutcome::Verdict(allow("rule-cap", "covered")),
    )
    .unwrap();
    assert!(matches!(
        decision,
        SubmissionDecision::Hold {
            trigger: HoldTrigger::ReviewerDowngraded,
            ..
        }
    ));

    // SendTrigger helper strings exported.
    assert_eq!(SendTrigger::Direct.as_str(), "direct");
    assert_eq!(SendTrigger::ReviewerAllow.as_str(), "reviewer_allow");
}
