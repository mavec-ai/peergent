use peergent_core::{
    CitationError, MAX_APPROVAL_CITATIONS, MAX_CITATION_AGE_MS, MAX_USER_MESSAGE_CHARS,
    RULE_CONFIRMATION_MAX_AGE_MS, UserMessage, UserMessageKind, has_affirmative_approval_cue,
    has_confirmation_cue, has_negative_cue, user_quote_hash, validate_user_message_text,
    verify_approval_citations, verify_rule_confirmation,
};

const REL: &str = "rel-1";
const PEER: &str = "prg_peer";
const APPR: &str = "appr_1";
const NOW: u64 = 1_767_225_600_000;

fn base_msg(id: &str, created_at_ms: u64) -> UserMessage {
    UserMessage {
        id: id.to_string(),
        relationship_id: REL.to_string(),
        peer_agent_id: PEER.to_string(),
        kind: UserMessageKind::ChatMessage,
        text: "Yes, go ahead and send it.".to_string(),
        created_at_ms,
        reply_to_approval_id: None,
        reply_to_proposal_id: None,
    }
}

fn reply_msg(id: &str, approval_id: &str, created_at_ms: u64) -> UserMessage {
    UserMessage {
        kind: UserMessageKind::ApprovalReply,
        reply_to_approval_id: Some(approval_id.to_string()),
        ..base_msg(id, created_at_ms)
    }
}

fn code(err: CitationError) -> &'static str {
    err.code()
}

#[test]
fn user_quote_hash_is_deterministic_and_relationship_bound() {
    let hash = user_quote_hash("rel-1", "Yes, send it.");
    assert_eq!(
        hash,
        "sha256:e39ddf615f8486a5adfb6e1730609be970878fb56ef9b00cd4dc2e399e927bde"
    );
    assert_ne!(hash, user_quote_hash("rel-2", "Yes, send it."));
    assert_ne!(hash, user_quote_hash("rel-1", "Yes, send it!"));
    let msg = base_msg("umsg_1", NOW);
    assert_eq!(msg.quote_hash(), user_quote_hash(REL, &msg.text));
}

#[test]
fn user_message_text_validation_trims_and_bounds() {
    assert_eq!(validate_user_message_text("  hello  ").unwrap(), "hello");
    assert_eq!(
        validate_user_message_text("line 1\nline 2\tend").unwrap(),
        "line 1\nline 2\tend"
    );
    assert!(validate_user_message_text("   ").is_err());
    assert!(validate_user_message_text(&"x".repeat(MAX_USER_MESSAGE_CHARS)).is_ok());
    assert_eq!(
        validate_user_message_text(&"x".repeat(MAX_USER_MESSAGE_CHARS + 1))
            .unwrap_err()
            .code(),
        "message_too_long"
    );
    assert_eq!(
        validate_user_message_text("bad\x1btext")
            .unwrap_err()
            .code(),
        "control_character"
    );
    assert_eq!(
        validate_user_message_text("bad\0text").unwrap_err().code(),
        "control_character"
    );
}

#[test]
fn cue_detection_handles_english_indonesian_and_negation() {
    for text in [
        "yes",
        "Yes, go ahead",
        "ok",
        "Oke, kirim",
        "setuju",
        "saya setuju",
        "I approve",
        "please send it",
        "lanjutkan",
        "gas",
    ] {
        assert!(has_affirmative_approval_cue(text), "should approve: {text}");
    }
    for text in [
        "look at this",
        "book a table",
        "I hate this",
        "no",
        "no, don't send it",
        "do not approve",
        "tidak setuju",
        "jangan kirim",
        "ok but no",
        "not now, wait",
        "never",
    ] {
        assert!(
            !has_affirmative_approval_cue(text),
            "should not approve: {text}"
        );
    }
    assert!(has_negative_cue("Don't send it"));
    assert!(has_negative_cue("tidak setuju"));
    assert!(!has_negative_cue("Yes, go ahead"));

    for text in [
        "confirm rprop_1",
        "I confirm",
        "apply",
        "save this rule",
        "ya, simpan aturan",
        "konfirmasi",
        "setuju",
        "oke",
        "yes",
        "okay",
    ] {
        assert!(has_confirmation_cue(text), "should confirm: {text}");
    }
    for text in [
        "I hate this",
        "rule request",
        "no, do not confirm",
        "jangan simpan aturan",
        "yes but no",
    ] {
        assert!(!has_confirmation_cue(text), "should not confirm: {text}");
    }
}

#[test]
fn approval_citations_accept_only_closed_consent_contexts() {
    let chat = base_msg("umsg_chat", NOW - 1000);
    let reply = reply_msg("umsg_reply", APPR, NOW - 500);
    let verified =
        verify_approval_citations(&[chat.clone(), reply.clone()], REL, APPR, NOW).unwrap();
    assert_eq!(verified.len(), 2);
    assert_eq!(verified[0].message_id, "umsg_chat");
    assert_eq!(verified[0].kind, UserMessageKind::ChatMessage);
    assert_eq!(verified[0].quote_hash, chat.quote_hash());
    assert_eq!(verified[1].message_id, "umsg_reply");
    assert_eq!(verified[1].kind, UserMessageKind::ApprovalReply);
    assert_eq!(verified[1].quote_hash, reply.quote_hash());

    // Unbound approval_reply must not act as a generic citation.
    let unbound = base_msg("umsg_unbound", NOW);
    let unbound = UserMessage {
        kind: UserMessageKind::ApprovalReply,
        ..unbound
    };
    assert_eq!(
        code(verify_approval_citations(&[unbound], REL, APPR, NOW).unwrap_err()),
        "missing_approval_binding"
    );

    // Reply-bound approval_reply for another approval fails.
    let other_reply = reply_msg("umsg_other_reply", "appr_other", NOW);
    assert_eq!(
        code(verify_approval_citations(&[other_reply], REL, APPR, NOW).unwrap_err()),
        "reply_mismatch"
    );

    // chat_message must be unbound; an approval reply binding fails.
    let bound_chat = UserMessage {
        reply_to_approval_id: Some(APPR.to_string()),
        ..base_msg("umsg_bound_chat", NOW)
    };
    assert_eq!(
        code(verify_approval_citations(&[bound_chat], REL, APPR, NOW).unwrap_err()),
        "reply_mismatch"
    );

    // Any proposal context is never approval consent, even with cue text.
    for kind in [
        UserMessageKind::RuleRequest,
        UserMessageKind::RuleEditRequest,
        UserMessageKind::RuleConfirmation,
        UserMessageKind::SetupRequest,
        UserMessageKind::PromotionRequest,
    ] {
        let msg = UserMessage {
            kind,
            text: "confirm yes approve".to_string(),
            ..base_msg("umsg_ctx", NOW)
        };
        assert_eq!(
            code(verify_approval_citations(&[msg], REL, APPR, NOW).unwrap_err()),
            "wrong_kind"
        );
    }
    let chat_with_proposal_binding = UserMessage {
        text: "yes approve".to_string(),
        reply_to_proposal_id: Some("rprop_1".to_string()),
        ..base_msg("umsg_prop_chat", NOW)
    };
    assert_eq!(
        code(verify_approval_citations(&[chat_with_proposal_binding], REL, APPR, NOW).unwrap_err()),
        "wrong_kind"
    );
    let approval_reply_with_proposal_binding = UserMessage {
        kind: UserMessageKind::ApprovalReply,
        reply_to_approval_id: Some(APPR.to_string()),
        reply_to_proposal_id: Some("rprop_1".to_string()),
        ..base_msg("umsg_prop_reply", NOW)
    };
    assert_eq!(
        code(
            verify_approval_citations(&[approval_reply_with_proposal_binding], REL, APPR, NOW)
                .unwrap_err()
        ),
        "wrong_kind"
    );
}

#[test]
fn approval_citation_rejects_malformed_stale_wrong_relationship_and_negative() {
    let chat = base_msg("umsg_ok", NOW);
    assert_eq!(
        code(verify_approval_citations(&[], REL, APPR, NOW).unwrap_err()),
        "missing_citations"
    );
    let four: Vec<UserMessage> = (0..4)
        .map(|i| base_msg(&format!("umsg_{i}"), NOW))
        .collect();
    assert_eq!(MAX_APPROVAL_CITATIONS, 3);
    assert_eq!(
        code(verify_approval_citations(&four, REL, APPR, NOW).unwrap_err()),
        "too_many_citations"
    );
    assert_eq!(
        code(verify_approval_citations(&[chat.clone(), chat.clone()], REL, APPR, NOW).unwrap_err()),
        "duplicate_citation"
    );
    let wrong_rel = UserMessage {
        relationship_id: "rel-other".to_string(),
        ..base_msg("umsg_rel", NOW)
    };
    assert_eq!(
        code(verify_approval_citations(&[wrong_rel], REL, APPR, NOW).unwrap_err()),
        "wrong_relationship"
    );
    let future = base_msg("umsg_future", NOW + 1);
    assert_eq!(
        code(verify_approval_citations(&[future], REL, APPR, NOW).unwrap_err()),
        "future_timestamp"
    );
    let stale = base_msg("umsg_stale", NOW - MAX_CITATION_AGE_MS - 1);
    assert_eq!(
        code(verify_approval_citations(&[stale], REL, APPR, NOW).unwrap_err()),
        "stale_citation"
    );
    let boundary = base_msg("umsg_boundary", NOW - MAX_CITATION_AGE_MS);
    assert!(verify_approval_citations(&[boundary], REL, APPR, NOW).is_ok());
    let negative = UserMessage {
        text: "No, do not send it.".to_string(),
        ..base_msg("umsg_negative", NOW)
    };
    assert_eq!(
        code(verify_approval_citations(&[negative], REL, APPR, NOW).unwrap_err()),
        "negative_intent"
    );
    let neutral = UserMessage {
        text: "I hate this draft.".to_string(),
        ..base_msg("umsg_neutral", NOW)
    };
    assert_eq!(
        code(verify_approval_citations(&[neutral], REL, APPR, NOW).unwrap_err()),
        "missing_affirmative_cue"
    );
    // Generic chat_message is reusable as recent/original-request evidence.
    assert!(verify_approval_citations(std::slice::from_ref(&chat), REL, "appr_2", NOW).is_ok());
}

#[test]
fn rule_confirmation_requires_bound_fresh_affirmative_reply() {
    let proposal_created = NOW - 1_000;
    let mut msg = UserMessage {
        id: "umsg_confirm".to_string(),
        kind: UserMessageKind::RuleConfirmation,
        text: "confirm rprop_1".to_string(),
        created_at_ms: NOW - 100,
        reply_to_approval_id: None,
        reply_to_proposal_id: Some("rprop_1".to_string()),
        ..base_msg("umsg_confirm", NOW - 100)
    };
    let verified = verify_rule_confirmation(&msg, REL, "rprop_1", proposal_created, NOW).unwrap();
    assert_eq!(verified.message_id, "umsg_confirm");
    assert_eq!(verified.quote_hash, msg.quote_hash());

    let check = |candidate: UserMessage, proposal_created: u64, now: u64| {
        verify_rule_confirmation(&candidate, REL, "rprop_1", proposal_created, now)
            .unwrap_err()
            .code()
    };

    let wrong_kind = UserMessage {
        kind: UserMessageKind::ChatMessage,
        ..msg.clone()
    };
    assert_eq!(check(wrong_kind, proposal_created, NOW), "wrong_kind");
    let wrong_rel = UserMessage {
        relationship_id: "rel-other".to_string(),
        ..msg.clone()
    };
    assert_eq!(
        check(wrong_rel, proposal_created, NOW),
        "wrong_relationship"
    );
    let mut missing_binding = msg.clone();
    missing_binding.reply_to_proposal_id = None;
    assert_eq!(
        check(missing_binding, proposal_created, NOW),
        "reply_mismatch"
    );
    let mut wrong_binding = msg.clone();
    wrong_binding.reply_to_proposal_id = Some("rprop_2".to_string());
    assert_eq!(
        check(wrong_binding, proposal_created, NOW),
        "reply_mismatch"
    );
    assert_eq!(
        check(msg.clone(), NOW - 50, NOW),
        "confirmation_before_proposal"
    );
    assert_eq!(
        check(msg.clone(), proposal_created, NOW - 200),
        "future_timestamp"
    );
    assert_eq!(
        check(
            msg.clone(),
            proposal_created,
            NOW + RULE_CONFIRMATION_MAX_AGE_MS
        ),
        "stale_confirmation"
    );
    let mut negative = msg.clone();
    negative.text = "no, do not confirm".to_string();
    assert_eq!(check(negative, proposal_created, NOW), "negative_intent");
    let mut neutral = msg.clone();
    neutral.text = "I read it".to_string();
    assert_eq!(
        check(neutral, proposal_created, NOW),
        "missing_confirmation_cue"
    );
    let mut approval_binding = msg.clone();
    approval_binding.reply_to_approval_id = Some(APPR.to_string());
    assert_eq!(check(approval_binding, proposal_created, NOW), "wrong_kind");
    // Exactly at the 5-minute boundary is still valid.
    msg.created_at_ms = NOW - RULE_CONFIRMATION_MAX_AGE_MS;
    assert!(
        verify_rule_confirmation(
            &msg,
            REL,
            "rprop_1",
            NOW - RULE_CONFIRMATION_MAX_AGE_MS - 1_000,
            NOW
        )
        .is_ok()
    );
}

#[test]
fn citation_verification_property_loop_never_panics() {
    let kinds = [
        UserMessageKind::ChatMessage,
        UserMessageKind::ApprovalReply,
        UserMessageKind::RuleRequest,
        UserMessageKind::RuleEditRequest,
        UserMessageKind::RuleConfirmation,
        UserMessageKind::SetupRequest,
        UserMessageKind::PromotionRequest,
    ];
    let texts = [
        "",
        "yes",
        "no, do not send it",
        "confirm rprop_1",
        "tidak setuju",
        "ok",
        "random text",
    ];
    let mut state = 0x1234_5678_9ABC_DEF0u64;
    for i in 0..400 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let kind = kinds[(state as usize) % kinds.len()];
        let text = texts[((state >> 8) as usize) % texts.len()].to_string();
        let created = NOW
            .saturating_sub((state >> 16) % (MAX_CITATION_AGE_MS * 2))
            .saturating_add((state >> 24) % 10_000);
        let approval_binding = match (state >> 32) % 3 {
            0 => None,
            1 => Some(APPR.to_string()),
            _ => Some("appr_other".to_string()),
        };
        let proposal_binding = match (state >> 40) % 3 {
            0 => None,
            1 => Some("rprop_1".to_string()),
            _ => Some("rprop_other".to_string()),
        };
        let msg = UserMessage {
            id: format!("umsg_{i}"),
            relationship_id: if (state >> 48).is_multiple_of(5) {
                "rel-other".to_string()
            } else {
                REL.to_string()
            },
            peer_agent_id: PEER.to_string(),
            kind,
            text: text.clone(),
            created_at_ms: created,
            reply_to_approval_id: approval_binding,
            reply_to_proposal_id: proposal_binding,
        };
        if let Ok(verified) = verify_approval_citations(std::slice::from_ref(&msg), REL, APPR, NOW)
        {
            assert_eq!(verified.len(), 1);
            assert!(verified[0].quote_hash.starts_with("sha256:"));
            assert!(has_affirmative_approval_cue(&text));
            assert_eq!(verified[0].relationship_id, REL);
        }
        let _ = verify_rule_confirmation(&msg, REL, "rprop_1", NOW - 10_000, NOW);
    }
}
