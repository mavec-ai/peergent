use peergent_core::{
    Approval, ApprovalStatus, Capability, DEFAULT_RULE_TTL_MS, Draft, JobPreview,
    JobValidationError, MAX_JOB_TRIGGERS, MAX_JOB_TTL_MS, MAX_RULE_TTL_MS, MIN_JOB_TTL_MS,
    ONGOING_JOB_TASK, OngoingJob, OngoingJobKind, OngoingJobStatus, PROMOTION_RULE_TTL_MS, Part,
    RelationshipMode, Rule, RuleConstraints, RuleEffect, RuleProposal, RuleProposalOrigin,
    RuleProposalStatus, RuleScopeLimit, RuleValidationError, StandingRuleSuggestion,
    canonical_rule_text, existing_rule_covers, setup_rule_candidates, standing_rule_suggestions,
    user_quote_hash, validate_job_creation, validate_rule_proposal,
    validate_rule_scope_against_limit,
};

const NOW: u64 = 1_767_225_600_000;
const REL: &str = "rel-1";
const PEER: &str = "prg_peer";
const DAY: u64 = 86_400_000;

fn classes(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

fn limit(
    effect: RuleEffect,
    data_classes: &[&str],
    expires: Option<u64>,
    allow_permanent: bool,
) -> RuleScopeLimit {
    RuleScopeLimit {
        effect,
        capabilities: vec![Capability::ChatSend],
        data_classes: classes(data_classes),
        expires_at_ms: expires,
        allow_permanent,
    }
}

#[allow(clippy::too_many_arguments)]
fn proposal(
    id: &str,
    origin: RuleProposalOrigin,
    setup_group: Option<&str>,
    request: &str,
    effect: RuleEffect,
    data_classes: &[&str],
    expires: Option<u64>,
    basis: &str,
    source_message_id: &str,
    source_quote_hash: &str,
    replaces: Option<&str>,
) -> RuleProposal {
    let data_classes = classes(data_classes);
    RuleProposal {
        id: id.to_string(),
        relationship_id: REL.to_string(),
        peer_agent_id: PEER.to_string(),
        peer_display_name: "Bob".to_string(),
        status: RuleProposalStatus::Pending,
        origin,
        setup_group: setup_group.map(str::to_string),
        original_request: request.to_string(),
        effect,
        capabilities: vec![Capability::ChatSend],
        data_classes: data_classes.clone(),
        constraints: RuleConstraints::default(),
        expires_at_ms: expires,
        expiry_basis: match basis {
            "explicit" => peergent_core::ExpiryBasis::Explicit,
            "default_24h" => peergent_core::ExpiryBasis::Default24h,
            "permanent" => peergent_core::ExpiryBasis::Permanent,
            other => panic!("unknown basis {other}"),
        },
        rule_text: canonical_rule_text(effect, &data_classes),
        source_message_id: source_message_id.to_string(),
        source_quote_hash: source_quote_hash.to_string(),
        scope_limit: limit(
            effect,
            data_classes
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .as_slice(),
            expires,
            expires.is_none(),
        ),
        replaces: replaces.map(str::to_string),
        created_at_ms: NOW,
        resolved_at_ms: None,
        confirmed_rule_id: None,
    }
}

fn authoring_base() -> RuleProposal {
    proposal(
        "rprop_authoring",
        RuleProposalOrigin::Authoring,
        None,
        "Allow plain-text replies for 2 days.",
        RuleEffect::Allow,
        &["message"],
        Some(NOW + 2 * DAY),
        "explicit",
        "umsg_src",
        &user_quote_hash(REL, "Allow plain-text replies for 2 days."),
        None,
    )
}

#[test]
fn golden_proposal_hashes_are_pinned_for_every_origin() {
    let authoring = authoring_base();
    assert_eq!(
        authoring.proposal_hash(),
        "sha256:30d539324082d9189466ea32e9eb6cfdc9c300a3fd66a3195473fc10f1789160"
    );
    let defaulted = proposal(
        "rprop_default",
        RuleProposalOrigin::Authoring,
        None,
        "Allow plain-text replies",
        RuleEffect::Allow,
        &["message"],
        Some(NOW + DEFAULT_RULE_TTL_MS),
        "default_24h",
        "umsg_src",
        &user_quote_hash(REL, "Allow plain-text replies"),
        None,
    );
    assert_eq!(
        defaulted.proposal_hash(),
        "sha256:f14a4eebb2f8664edc7f7d593e09fa30f199b440777706a416ab7ea89813f31c"
    );
    let setup = proposal(
        "rprop_setup",
        RuleProposalOrigin::Setup { option: 1 },
        Some("setup_group1"),
        "Allow plain-text replies only for 7 days.",
        RuleEffect::Allow,
        &["message"],
        Some(NOW + 7 * DAY),
        "explicit",
        "umsg_setup",
        &user_quote_hash(REL, "setup"),
        None,
    );
    assert_eq!(
        setup.proposal_hash(),
        "sha256:0f054be99f58d653726f9491a7cd366cf15a00cbf9c110e0fa32c3e60b6eaf72"
    );
    let promotion = proposal(
        "rprop_promo",
        RuleProposalOrigin::Promotion {
            approval_ids: vec!["appr_1".to_string(), "appr_2".to_string()],
        },
        None,
        "Promote repeated approvals to a bounded standing rule.",
        RuleEffect::Allow,
        &["message"],
        Some(NOW + 7 * DAY),
        "explicit",
        "umsg_promo",
        &user_quote_hash(REL, "promote"),
        None,
    );
    assert_eq!(
        promotion.proposal_hash(),
        "sha256:26b6de3df033e05a0f3858f8f86e265d8d617ebfbed46956a397ee83f9b70a11"
    );
    let edit = proposal(
        "rprop_edit",
        RuleProposalOrigin::Edit {
            previous_proposal_id: "rprop_setup".to_string(),
        },
        Some("setup_group1"),
        "Allow sharing links for 2 days.",
        RuleEffect::Allow,
        &["message", "link"],
        Some(NOW + 2 * DAY),
        "explicit",
        "umsg_edit",
        &user_quote_hash(REL, "Allow sharing links for 2 days."),
        Some("rprop_setup"),
    );
    assert_eq!(
        edit.proposal_hash(),
        "sha256:28394a3412b7477612d35bcafd4a0ad33b5135beefcb5a6c7907c639e968f51c"
    );

    // Status/resolution fields are excluded from the hash.
    let mut confirmed = authoring.clone();
    confirmed.status = RuleProposalStatus::Confirmed;
    confirmed.resolved_at_ms = Some(NOW + 100);
    confirmed.confirmed_rule_id = Some("rule_1".to_string());
    assert_eq!(authoring.proposal_hash(), confirmed.proposal_hash());

    // Every authority-bearing field changes the hash.
    let mut mutated = authoring.clone();
    mutated.setup_group = Some("setup_group1".to_string());
    assert_ne!(authoring.proposal_hash(), mutated.proposal_hash());
    let mut mutated = authoring.clone();
    mutated.expires_at_ms = Some(NOW + 3 * DAY);
    assert_ne!(authoring.proposal_hash(), mutated.proposal_hash());
    let mut mutated = authoring.clone();
    mutated.original_request.push('!');
    assert_ne!(authoring.proposal_hash(), mutated.proposal_hash());
    let mut mutated = authoring.clone();
    mutated.scope_limit.allow_permanent = true;
    assert_ne!(authoring.proposal_hash(), mutated.proposal_hash());
    let mut mutated = authoring.clone();
    mutated.created_at_ms += 1;
    assert_ne!(authoring.proposal_hash(), mutated.proposal_hash());
    let mut mutated = authoring.clone();
    mutated.source_quote_hash = user_quote_hash(REL, "different");
    assert_ne!(authoring.proposal_hash(), mutated.proposal_hash());
}

#[test]
fn proposal_validation_accepts_valid_scopes_and_rejects_widening() {
    let authoring = authoring_base();
    validate_rule_proposal(&authoring, NOW).unwrap();
    for proposal in [
        authoring,
        proposal(
            "rprop_setup",
            RuleProposalOrigin::Setup { option: 3 },
            Some("setup_group1"),
            "Ask me before sending messages, links, or files for 30 days.",
            RuleEffect::Ask,
            &["message", "link", "file"],
            Some(NOW + 30 * DAY),
            "explicit",
            "umsg_setup",
            &user_quote_hash(REL, "setup"),
            None,
        ),
        proposal(
            "rprop_permanent",
            RuleProposalOrigin::Authoring,
            None,
            "Allow messages permanently",
            RuleEffect::Allow,
            &["message"],
            None,
            "permanent",
            "umsg_perm",
            &user_quote_hash(REL, "Allow messages permanently"),
            None,
        ),
        proposal(
            "rprop_edit",
            RuleProposalOrigin::Edit {
                previous_proposal_id: "rprop_parent".to_string(),
            },
            Some("setup_group1"),
            "Deny links permanently",
            RuleEffect::Deny,
            &["message", "link"],
            None,
            "permanent",
            "umsg_edit",
            &user_quote_hash(REL, "Deny links permanently"),
            Some("rprop_parent"),
        ),
    ] {
        validate_rule_proposal(&proposal, NOW)
            .unwrap_or_else(|err| panic!("valid proposal rejected: {err}"));
    }

    // Effect widening: setup option 3 (ask) mutated to allow with canonical allow text.
    let mut widened = proposal(
        "rprop_setup",
        RuleProposalOrigin::Setup { option: 3 },
        Some("setup_group1"),
        "Ask me before sending messages, links, or files for 30 days.",
        RuleEffect::Ask,
        &["message", "link", "file"],
        Some(NOW + 30 * DAY),
        "explicit",
        "umsg_setup",
        &user_quote_hash(REL, "setup"),
        None,
    );
    widened.effect = RuleEffect::Allow;
    widened.rule_text = canonical_rule_text(RuleEffect::Allow, &widened.data_classes);
    match validate_rule_proposal(&widened, NOW).unwrap_err() {
        RuleValidationError::ScopeWidened { field, .. } => assert_eq!(field, "effect"),
        other => panic!("expected effect scope_widened, got {other:?}"),
    }

    let mut extra_cap = authoring_base();
    extra_cap.capabilities.push(Capability::FileShare);
    assert!(matches!(
        validate_rule_proposal(&extra_cap, NOW),
        Err(RuleValidationError::UnsupportedCapability(_))
    ));

    let mut wider_class = authoring_base();
    wider_class.data_classes = classes(&["message", "link"]);
    wider_class.rule_text = canonical_rule_text(RuleEffect::Allow, &wider_class.data_classes);
    match validate_rule_proposal(&wider_class, NOW).unwrap_err() {
        RuleValidationError::ScopeWidened { field, .. } => assert_eq!(field, "data_classes"),
        other => panic!("expected data_classes scope_widened, got {other:?}"),
    }

    let mut longer = authoring_base();
    longer.expires_at_ms = Some(NOW + 3 * DAY);
    assert!(matches!(
        validate_rule_proposal(&longer, NOW).unwrap_err(),
        RuleValidationError::ScopeWidened {
            field: "expiry",
            ..
        }
    ));

    // Far-future temporary expiry is rejected by the global 365-day cap.
    let mut far_future = authoring_base();
    far_future.expires_at_ms = Some(NOW + MAX_RULE_TTL_MS + 1);
    far_future.scope_limit.expires_at_ms = Some(NOW + MAX_RULE_TTL_MS + 1);
    assert_eq!(
        validate_rule_proposal(&far_future, NOW).unwrap_err().code(),
        "expiry_too_long"
    );

    // Finite expiry under a permanent-only limit is widening.
    let mut permanent_only = authoring_base();
    permanent_only.expires_at_ms = None;
    permanent_only.expiry_basis = peergent_core::ExpiryBasis::Permanent;
    permanent_only.scope_limit = limit(RuleEffect::Allow, &["message"], None, true);
    permanent_only.rule_text = canonical_rule_text(RuleEffect::Allow, &permanent_only.data_classes);
    validate_rule_proposal(&permanent_only, NOW).unwrap();
    let mut finite_under_permanent = permanent_only.clone();
    finite_under_permanent.expires_at_ms = Some(NOW + DAY);
    finite_under_permanent.expiry_basis = peergent_core::ExpiryBasis::Explicit;
    assert!(matches!(
        validate_rule_proposal(&finite_under_permanent, NOW).unwrap_err(),
        RuleValidationError::ScopeWidened {
            field: "expiry",
            ..
        }
    ));
    // Permanent when the limit disallows it is rejected.
    let mut permanent_disallowed = authoring_base();
    permanent_disallowed.expires_at_ms = None;
    permanent_disallowed.expiry_basis = peergent_core::ExpiryBasis::Permanent;
    assert!(matches!(
        validate_rule_proposal(&permanent_disallowed, NOW),
        Err(RuleValidationError::ScopeWidened {
            field: "expiry",
            ..
        }) | Err(RuleValidationError::PermanentNotAllowed)
    ));
    // Unsatisfiable limit (no expiry, permanent disallowed) rejects everything.
    let mut unsatisfiable = authoring_base();
    unsatisfiable.scope_limit = limit(RuleEffect::Allow, &["message"], None, false);
    match validate_rule_scope_against_limit(&unsatisfiable, &unsatisfiable.scope_limit.clone(), NOW)
        .unwrap_err()
    {
        RuleValidationError::ScopeWidened { field, .. } => assert_eq!(field, "expiry"),
        other => panic!("expected expiry scope_widened, got {other:?}"),
    }
    // Narrower temporary expiry under a temporary limit is allowed.
    let mut narrower = authoring_base();
    narrower.expires_at_ms = Some(NOW + DAY);
    validate_rule_proposal(&narrower, NOW).unwrap();
    // Missing expiry without permanent basis.
    let mut missing = authoring_base();
    missing.expires_at_ms = None;
    assert!(matches!(
        validate_rule_proposal(&missing, NOW).unwrap_err(),
        RuleValidationError::MissingExpiry | RuleValidationError::PermanentNotAllowed
    ));
    // Canonical text mismatch.
    let mut bad_text = authoring_base();
    bad_text.rule_text = "Allow whatever".to_string();
    assert_eq!(
        validate_rule_proposal(&bad_text, NOW).unwrap_err().code(),
        "invalid_rule_text"
    );
    // Expired at validation time.
    assert_eq!(
        validate_rule_proposal(&authoring_base(), NOW + 2 * DAY)
            .unwrap_err()
            .code(),
        "expired"
    );
    // Origin/setup-group invariants.
    let mut bad_origin = authoring_base();
    bad_origin.setup_group = Some("setup_x".to_string());
    assert_eq!(
        validate_rule_proposal(&bad_origin, NOW).unwrap_err().code(),
        "invalid_origin"
    );
    let mut setup_no_group = proposal(
        "rprop_setup",
        RuleProposalOrigin::Setup { option: 1 },
        None,
        "Allow plain-text replies only for 7 days.",
        RuleEffect::Allow,
        &["message"],
        Some(NOW + 7 * DAY),
        "explicit",
        "umsg_setup",
        &user_quote_hash(REL, "setup"),
        None,
    );
    setup_no_group.setup_group = None;
    assert_eq!(
        validate_rule_proposal(&setup_no_group, NOW)
            .unwrap_err()
            .code(),
        "invalid_setup_group"
    );
    let mut bad_option = setup_no_group.clone();
    bad_option.origin = RuleProposalOrigin::Setup { option: 4 };
    bad_option.setup_group = Some("setup_x".to_string());
    assert_eq!(
        validate_rule_proposal(&bad_option, NOW).unwrap_err().code(),
        "invalid_setup_group"
    );
    let mut bad_edit = proposal(
        "rprop_edit",
        RuleProposalOrigin::Edit {
            previous_proposal_id: "rprop_a".to_string(),
        },
        None,
        "Allow links for 1 day",
        RuleEffect::Allow,
        &["message", "link"],
        Some(NOW + DAY),
        "explicit",
        "umsg_edit",
        &user_quote_hash(REL, "Allow links for 1 day"),
        Some("rprop_b"),
    );
    bad_edit.replaces = Some("rprop_b".to_string());
    assert_eq!(
        validate_rule_proposal(&bad_edit, NOW).unwrap_err().code(),
        "invalid_origin"
    );
}

#[test]
fn to_rule_converts_only_validated_proposals() {
    let proposal = authoring_base();
    let rule = proposal.to_rule("rule_1", NOW + 100).unwrap();
    assert_eq!(rule.id, "rule_1");
    assert_eq!(rule.relationship_id, REL);
    assert_eq!(rule.effect, RuleEffect::Allow);
    assert_eq!(rule.capabilities, vec![Capability::ChatSend]);
    assert_eq!(rule.data_classes, vec!["message"]);
    assert_eq!(
        rule.text,
        canonical_rule_text(RuleEffect::Allow, &rule.data_classes)
    );
    assert_eq!(
        rule.source_quote_hash.as_deref(),
        Some(proposal.source_quote_hash.as_str())
    );
    assert_eq!(rule.created_at_ms, NOW + 100);
    assert_eq!(rule.expires_at_ms, Some(NOW + 2 * DAY));
    let mut invalid = proposal;
    invalid.rule_text = "wrong".to_string();
    assert!(invalid.to_rule("rule_2", NOW).is_err());
}

fn rule(
    id: &str,
    effect: RuleEffect,
    capabilities: Vec<Capability>,
    data_classes: &[&str],
    expires_at_ms: Option<u64>,
    now: u64,
) -> Rule {
    let data_classes = classes(data_classes);
    Rule {
        id: id.to_string(),
        relationship_id: REL.to_string(),
        effect,
        capabilities,
        text: canonical_rule_text(effect, &data_classes),
        data_classes,
        constraints: RuleConstraints::default(),
        source_quote_hash: None,
        created_at_ms: now,
        expires_at_ms,
    }
}

#[test]
fn setup_candidates_are_bounded_tailored_and_two_to_three_options() {
    let fresh = setup_rule_candidates(&[], 0, NOW);
    assert_eq!(fresh.len(), 3);
    assert_eq!(
        fresh.iter().map(|c| c.option).collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    assert_eq!(fresh[0].effect, RuleEffect::Allow);
    assert_eq!(fresh[0].data_classes, vec!["message"]);
    assert_eq!(fresh[0].expires_at_ms, NOW + 7 * DAY);
    assert_eq!(
        fresh[0].description,
        "Allow plain-text replies only for 7 days."
    );
    assert_eq!(
        fresh[0].rule_text,
        canonical_rule_text(RuleEffect::Allow, &fresh[0].data_classes)
    );
    assert!(!fresh[0].already_covered);
    assert_eq!(fresh[1].data_classes, vec!["message", "link"]);
    assert_eq!(fresh[1].expires_at_ms, NOW + 7 * DAY);
    assert_eq!(
        fresh[1].description,
        "Allow plain-text replies and links for 7 days."
    );
    assert_eq!(fresh[2].effect, RuleEffect::Ask);
    assert_eq!(fresh[2].data_classes, vec!["message", "link", "file"]);
    assert_eq!(fresh[2].expires_at_ms, NOW + 30 * DAY);
    assert_eq!(
        fresh[2].description,
        "Ask me before sending messages, links, or files for 30 days."
    );
    for candidate in &fresh {
        assert_eq!(candidate.expiry_basis, peergent_core::ExpiryBasis::Explicit);
        assert_eq!(candidate.capabilities, vec![Capability::ChatSend]);
    }

    // Existing active allow-message rule removes option A and pulls in D.
    let active_allow_message = rule(
        "rule_a",
        RuleEffect::Allow,
        vec![Capability::ChatSend],
        &["message"],
        Some(NOW + DAY),
        NOW,
    );
    let tailored = setup_rule_candidates(std::slice::from_ref(&active_allow_message), 0, NOW);
    assert_eq!(tailored.len(), 3);
    assert_eq!(
        tailored
            .iter()
            .map(|c| (c.effect, c.data_classes.clone(), c.already_covered))
            .collect::<Vec<_>>(),
        vec![
            (RuleEffect::Allow, classes(&["message", "link"]), false),
            (
                RuleEffect::Ask,
                classes(&["message", "link", "file"]),
                false
            ),
            (RuleEffect::Ask, classes(&["message"]), false),
        ]
    );
    assert_eq!(tailored[2].expires_at_ms, NOW + 14 * DAY);
    assert_eq!(
        tailored[2].description,
        "Ask me before plain-text replies for 14 days."
    );

    // Pending approval moves ask options before allow options.
    let pending_tailored =
        setup_rule_candidates(std::slice::from_ref(&active_allow_message), 1, NOW);
    assert!(pending_tailored.iter().all(|c| c.effect == RuleEffect::Ask));
    assert_eq!(
        pending_tailored
            .iter()
            .map(|c| c.data_classes.clone())
            .collect::<Vec<_>>(),
        vec![
            classes(&["message", "link", "file"]),
            classes(&["message"]),
            classes(&["message", "link"]),
        ]
    );

    // A, B, D, E covered; only C (ask all) uncovered. Tailored covered order is
    // ask-first D, E then allow A, B, so the filler is covered ask D rather than allow A.
    let covered = vec![
        rule(
            "r_a",
            RuleEffect::Allow,
            vec![Capability::ChatSend],
            &["message"],
            Some(NOW + DAY),
            NOW,
        ),
        rule(
            "r_b",
            RuleEffect::Allow,
            vec![Capability::ChatSend],
            &["message", "link"],
            Some(NOW + DAY),
            NOW,
        ),
        rule(
            "r_d",
            RuleEffect::Ask,
            vec![Capability::ChatSend],
            &["message"],
            Some(NOW + DAY),
            NOW,
        ),
        rule(
            "r_e",
            RuleEffect::Ask,
            vec![Capability::ChatSend],
            &["message", "link"],
            Some(NOW + DAY),
            NOW,
        ),
    ];
    let filler = setup_rule_candidates(&covered, 1, NOW);
    assert_eq!(filler.len(), 2);
    assert_eq!(filler[0].data_classes, vec!["message", "link", "file"]); // C uncovered
    assert!(!filler[0].already_covered);
    assert_eq!(filler[1].data_classes, vec!["message"]); // D covered ask
    assert!(filler[1].already_covered);
    let filler_no_pending = setup_rule_candidates(&covered, 0, NOW);
    assert_eq!(filler_no_pending.len(), 2);
    assert_eq!(filler_no_pending[1].data_classes, vec!["message"]); // A covered allow
    assert!(filler_no_pending[1].already_covered);

    // All five covered still yields two options (minimum 2, maximum 3).
    let all_covered = vec![
        covered[0].clone(),
        covered[1].clone(),
        covered[2].clone(),
        covered[3].clone(),
        rule(
            "r_c",
            RuleEffect::Ask,
            vec![Capability::ChatSend],
            &["message", "link", "file"],
            Some(NOW + DAY),
            NOW,
        ),
    ];
    let fallback = setup_rule_candidates(&all_covered, 0, NOW);
    assert_eq!(fallback.len(), 2);
    assert!(fallback.iter().all(|c| c.already_covered));

    // Expired rules, other effects, and capabilities without chat.send do not cover.
    let expired = rule(
        "r_exp",
        RuleEffect::Allow,
        vec![Capability::ChatSend],
        &["message"],
        Some(NOW),
        NOW,
    );
    let other_effect = rule(
        "r_deny",
        RuleEffect::Deny,
        vec![Capability::ChatSend],
        &["message"],
        Some(NOW + DAY),
        NOW,
    );
    let other_cap = rule(
        "r_cal",
        RuleEffect::Allow,
        vec![Capability::CalendarFreebusyRead],
        &["message"],
        Some(NOW + DAY),
        NOW,
    );
    assert!(!existing_rule_covers(
        std::slice::from_ref(&expired),
        RuleEffect::Allow,
        &classes(&["message"]),
        NOW
    ));
    assert!(!existing_rule_covers(
        std::slice::from_ref(&other_effect),
        RuleEffect::Allow,
        &classes(&["message"]),
        NOW
    ));
    assert!(existing_rule_covers(
        std::slice::from_ref(&other_effect),
        RuleEffect::Deny,
        &classes(&["message"]),
        NOW
    ));
    assert!(!existing_rule_covers(
        std::slice::from_ref(&other_cap),
        RuleEffect::Allow,
        &classes(&["message"]),
        NOW
    ));
}

fn approval(id: &str, trigger: &str, data_classes: &[&str], status: ApprovalStatus) -> Approval {
    let classes = classes(data_classes);
    let draft = Draft::new(
        vec![Part::Text {
            text: "draft".to_string(),
        }],
        Capability::ChatSend,
        classes,
    );
    Approval {
        id: id.to_string(),
        relationship_id: REL.to_string(),
        peer_agent_id: PEER.to_string(),
        draft_hash: "sha256:test".to_string(),
        draft,
        trigger: trigger.to_string(),
        status,
        reason: None,
        created_at_ms: NOW,
        resolved_at_ms: None,
    }
}

#[test]
fn standing_rule_suggestions_require_repeated_approved_scope_without_blockers() {
    let approvals = vec![
        approval(
            "appr_2",
            "no_reviewer",
            &["message"],
            ApprovalStatus::Approved,
        ),
        approval(
            "appr_1",
            "no_reviewer",
            &["message"],
            ApprovalStatus::Approved,
        ),
    ];
    let suggestions = standing_rule_suggestions(
        REL,
        PEER,
        "Bob",
        RelationshipMode::Mediated,
        &approvals,
        &[],
        NOW,
    );
    assert_eq!(suggestions.len(), 1);
    let suggestion = &suggestions[0];
    assert!(suggestion.id.starts_with("sug_"));
    assert_eq!(suggestion.id.len(), 20);
    assert_eq!(suggestion.relationship_id, REL);
    assert_eq!(suggestion.peer_agent_id, PEER);
    assert_eq!(suggestion.peer_display_name, "Bob");
    assert_eq!(suggestion.effect, RuleEffect::Allow);
    assert_eq!(suggestion.capabilities, vec![Capability::ChatSend]);
    assert_eq!(suggestion.data_classes, vec!["message"]);
    assert_eq!(suggestion.approved_count, 2);
    assert_eq!(suggestion.approval_ids, vec!["appr_1", "appr_2"]);
    assert_eq!(suggestion.max_expiry_ms, NOW + PROMOTION_RULE_TTL_MS);
    assert_eq!(suggestion.max_expiry_ms, NOW + 7 * DAY);
    let again = standing_rule_suggestions(
        REL,
        PEER,
        "Bob",
        RelationshipMode::Mediated,
        &approvals,
        &[],
        NOW,
    );
    assert_eq!(suggestion.id, again[0].id);

    // Only approved status counts; one approval is not enough; duplicate IDs count once.
    let pending = vec![
        approval(
            "appr_1",
            "no_reviewer",
            &["message"],
            ApprovalStatus::Pending,
        ),
        approval(
            "appr_2",
            "no_reviewer",
            &["message"],
            ApprovalStatus::Approved,
        ),
    ];
    assert!(
        standing_rule_suggestions(
            REL,
            PEER,
            "Bob",
            RelationshipMode::Mediated,
            &pending,
            &[],
            NOW
        )
        .is_empty()
    );
    assert!(
        standing_rule_suggestions(
            REL,
            PEER,
            "Bob",
            RelationshipMode::Mediated,
            &approvals[..1],
            &[],
            NOW
        )
        .is_empty()
    );
    let duplicated = vec![approvals[0].clone(), approvals[0].clone()];
    assert!(
        standing_rule_suggestions(
            REL,
            PEER,
            "Bob",
            RelationshipMode::Mediated,
            &duplicated,
            &[],
            NOW
        )
        .is_empty()
    );

    // Safety holds are not consent patterns.
    for trigger in ["flagged_inbound", "reviewer_error"] {
        let safety = vec![
            approval("appr_1", trigger, &["message"], ApprovalStatus::Approved),
            approval("appr_2", trigger, &["message"], ApprovalStatus::Approved),
        ];
        assert!(
            standing_rule_suggestions(
                REL,
                PEER,
                "Bob",
                RelationshipMode::Mediated,
                &safety,
                &[],
                NOW
            )
            .is_empty()
        );
    }
    // Direct mode never suggests.
    assert!(
        standing_rule_suggestions(
            REL,
            PEER,
            "Bob",
            RelationshipMode::Direct,
            &approvals,
            &[],
            NOW
        )
        .is_empty()
    );

    // Existing covering allow or deny rule suppresses; expired rules do not.
    let allow_rule = rule(
        "r_allow",
        RuleEffect::Allow,
        vec![Capability::ChatSend],
        &["message"],
        Some(NOW + DAY),
        NOW,
    );
    assert!(
        standing_rule_suggestions(
            REL,
            PEER,
            "Bob",
            RelationshipMode::Mediated,
            &approvals,
            &[allow_rule],
            NOW
        )
        .is_empty()
    );
    let deny_rule = rule(
        "r_deny",
        RuleEffect::Deny,
        vec![Capability::ChatSend],
        &["message"],
        Some(NOW + DAY),
        NOW,
    );
    assert!(
        standing_rule_suggestions(
            REL,
            PEER,
            "Bob",
            RelationshipMode::Mediated,
            &approvals,
            std::slice::from_ref(&deny_rule),
            NOW
        )
        .is_empty()
    );
    let expired_deny = rule(
        "r_exp",
        RuleEffect::Deny,
        vec![Capability::ChatSend],
        &["message"],
        Some(NOW),
        NOW,
    );
    assert_eq!(
        standing_rule_suggestions(
            REL,
            PEER,
            "Bob",
            RelationshipMode::Mediated,
            &approvals,
            &[expired_deny],
            NOW
        )
        .len(),
        1
    );

    // Group order: more approvals first, then classes ascending; classes canonicalized.
    let mixed = vec![
        approval(
            "a1",
            "no_reviewer",
            &["link", "message"],
            ApprovalStatus::Approved,
        ),
        approval(
            "a2",
            "no_reviewer",
            &["message", "link"],
            ApprovalStatus::Approved,
        ),
        approval(
            "a3",
            "no_reviewer",
            &["link", "message"],
            ApprovalStatus::Approved,
        ),
        approval("b1", "no_reviewer", &["message"], ApprovalStatus::Approved),
        approval("b2", "no_reviewer", &["message"], ApprovalStatus::Approved),
    ];
    let mixed_suggestions = standing_rule_suggestions(
        REL,
        PEER,
        "Bob",
        RelationshipMode::Mediated,
        &mixed,
        &[],
        NOW,
    );
    assert_eq!(mixed_suggestions.len(), 2);
    assert_eq!(mixed_suggestions[0].data_classes, vec!["message", "link"]);
    assert_eq!(mixed_suggestions[0].approved_count, 3);
    assert_eq!(mixed_suggestions[0].approval_ids, vec!["a1", "a2", "a3"]);
    assert_eq!(mixed_suggestions[1].data_classes, vec!["message"]);
    // Same counts sort by classes ascending.
    let equal_input = vec![
        approval(
            "c1",
            "no_reviewer",
            &["link", "message"],
            ApprovalStatus::Approved,
        ),
        approval(
            "c2",
            "no_reviewer",
            &["message", "link"],
            ApprovalStatus::Approved,
        ),
        approval("d1", "no_reviewer", &["message"], ApprovalStatus::Approved),
        approval("d2", "no_reviewer", &["message"], ApprovalStatus::Approved),
    ];
    let equal_counts = standing_rule_suggestions(
        REL,
        PEER,
        "Bob",
        RelationshipMode::Mediated,
        &equal_input,
        &[],
        NOW,
    );
    assert_eq!(equal_counts.len(), 2);
    assert_eq!(equal_counts[0].data_classes, vec!["message"]);
    assert_eq!(equal_counts[1].data_classes, vec!["message", "link"]);
}

fn job(status: OngoingJobStatus, max_triggers: u32, triggers_used: u32) -> OngoingJob {
    OngoingJob {
        id: "job_1".to_string(),
        relationship_id: REL.to_string(),
        peer_agent_id: PEER.to_string(),
        kind: OngoingJobKind::ReplyWatch,
        status,
        task: ONGOING_JOB_TASK.to_string(),
        trigger: "new_inbound".to_string(),
        max_triggers,
        triggers_used,
        expires_at_ms: NOW + MIN_JOB_TTL_MS,
        created_at_ms: NOW,
        updated_at_ms: NOW,
    }
}

#[test]
fn job_bounds_task_and_state_validation_are_pinned() {
    assert_eq!(MAX_JOB_TRIGGERS, 10);
    assert_eq!(MIN_JOB_TTL_MS, 60_000);
    assert_eq!(MAX_JOB_TTL_MS, 7 * DAY);
    assert_eq!(
        ONGOING_JOB_TASK,
        "Draft a concise, helpful reply to the peer's latest message. Do not claim anything is approved. If no useful reply is possible, choose no_reply."
    );
    assert_eq!(OngoingJobKind::ReplyWatch.as_str(), "reply_watch");
    assert_eq!(OngoingJobStatus::Active.as_str(), "active");
    assert_eq!(OngoingJobStatus::Cancelled.as_str(), "cancelled");
    assert_eq!(OngoingJobStatus::Exhausted.as_str(), "exhausted");
    assert_eq!(OngoingJobStatus::Expired.as_str(), "expired");

    validate_job_creation(OngoingJobKind::ReplyWatch, 1, MIN_JOB_TTL_MS).unwrap();
    validate_job_creation(OngoingJobKind::ReplyWatch, 10, MAX_JOB_TTL_MS).unwrap();
    for (max, ttl, code) in [
        (0, MIN_JOB_TTL_MS, "invalid_triggers"),
        (11, MIN_JOB_TTL_MS, "invalid_triggers"),
        (1, MIN_JOB_TTL_MS - 1, "invalid_ttl"),
        (1, MAX_JOB_TTL_MS + 1, "invalid_ttl"),
    ] {
        assert_eq!(
            validate_job_creation(OngoingJobKind::ReplyWatch, max, ttl)
                .unwrap_err()
                .code(),
            code
        );
    }

    let valid = job(OngoingJobStatus::Active, 2, 0);
    valid.validate().unwrap();
    let preview = JobPreview {
        kind: OngoingJobKind::ReplyWatch,
        max_triggers: 2,
        expires_at_ms: NOW + MIN_JOB_TTL_MS,
        task: ONGOING_JOB_TASK.to_string(),
        trigger: "new_inbound".to_string(),
    };
    let json = serde_json::to_string(&preview).unwrap();
    assert_eq!(serde_json::from_str::<JobPreview>(&json).unwrap(), preview);
    let json = serde_json::to_string(&valid).unwrap();
    assert_eq!(serde_json::from_str::<OngoingJob>(&json).unwrap(), valid);

    let mut bad = valid.clone();
    bad.trigger = "timer".to_string();
    assert_eq!(bad.validate().unwrap_err().code(), "invalid_trigger");
    let mut bad = valid.clone();
    bad.task = "do anything".to_string();
    assert_eq!(bad.validate().unwrap_err().code(), "invalid_task");
    let mut bad = valid.clone();
    bad.max_triggers = 11;
    assert_eq!(bad.validate().unwrap_err().code(), "invalid_triggers");
    let mut bad = valid.clone();
    bad.triggers_used = 3;
    assert_eq!(bad.validate().unwrap_err().code(), "invalid_triggers");
    let mut bad = valid.clone();
    bad.expires_at_ms = NOW + MIN_JOB_TTL_MS - 1;
    assert_eq!(bad.validate().unwrap_err().code(), "invalid_ttl");
    let mut bad = valid.clone();
    bad.expires_at_ms = NOW + MAX_JOB_TTL_MS + 1;
    assert_eq!(bad.validate().unwrap_err().code(), "invalid_ttl");

    assert!(valid.is_expired(NOW + MIN_JOB_TTL_MS));
    assert!(valid.is_expired(NOW + MIN_JOB_TTL_MS + 1));
    assert!(!valid.is_expired(NOW + MIN_JOB_TTL_MS - 1));
    assert_eq!(valid.effective_status(NOW), OngoingJobStatus::Active);
    assert_eq!(
        valid.effective_status(NOW + MIN_JOB_TTL_MS),
        OngoingJobStatus::Expired
    );
    let cancelled = job(OngoingJobStatus::Cancelled, 2, 0);
    assert_eq!(
        cancelled.effective_status(NOW + MIN_JOB_TTL_MS),
        OngoingJobStatus::Cancelled
    );
    assert!(JobValidationError::InvalidTriggers.to_string().len() > 3);
}

#[test]
fn suggestion_serde_round_trips() {
    let suggestion: StandingRuleSuggestion = StandingRuleSuggestion {
        id: "sug_0123456789abcdef".to_string(),
        relationship_id: REL.to_string(),
        peer_agent_id: PEER.to_string(),
        peer_display_name: "Bob".to_string(),
        effect: RuleEffect::Allow,
        capabilities: vec![Capability::ChatSend],
        data_classes: vec!["message".to_string()],
        approved_count: 2,
        approval_ids: vec!["appr_1".to_string(), "appr_2".to_string()],
        max_expiry_ms: NOW + PROMOTION_RULE_TTL_MS,
    };
    let json = serde_json::to_string(&suggestion).unwrap();
    assert_eq!(
        serde_json::from_str::<StandingRuleSuggestion>(&json).unwrap(),
        suggestion
    );
}
