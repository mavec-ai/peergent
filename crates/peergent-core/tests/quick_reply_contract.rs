use peergent_core::{
    DEFAULT_QUICK_REPLY_MAX_USES, MAX_QUICK_REPLY_TEXT_CHARS, QuickReplyRevokeReason,
    QuickReplyStatus, QuickReplyTemplate, QuickReplyValidationError, TemplateAvailability,
    is_valid_choice_id, new_choice_id, normalize_template_label, preview_quick_reply,
    template_content_hash, template_request_fingerprint, validate_template_text,
};

const BASE: u64 = 1_800_000_000_000;
const HOUR: u64 = 3_600_000;

fn valid_preview() -> peergent_core::QuickReplyPreview {
    preview_quick_reply(
        "rel-1",
        "prg_peer",
        "  Running late  ",
        "Running a few minutes late.\nSee you soon.",
        3,
        BASE + 24 * HOUR,
        BASE,
    )
    .unwrap()
}

fn valid_template() -> QuickReplyTemplate {
    valid_preview()
        .into_template(new_choice_id(), BASE)
        .unwrap()
}

#[test]
fn preview_normalizes_label_and_preserves_exact_text() {
    let p = valid_preview();
    assert_eq!(p.label, "Running late");
    assert_eq!(p.text, "Running a few minutes late.\nSee you soon.");
    assert_eq!(p.label_chars, "Running late".len());
    assert_eq!(p.text_chars, p.text.chars().count());
    assert_eq!(p.data_classes, vec!["message"]);
    assert_eq!(p.max_uses, 3);
    assert_eq!(p.expires_at_ms, BASE + 24 * HOUR);
    assert_eq!(
        p.draft_hash,
        p.clone()
            .into_template(new_choice_id(), BASE)
            .unwrap()
            .draft_hash
    );
}

#[test]
fn preview_rejects_invalid_fields_and_precheck() {
    let link = preview_quick_reply(
        "rel-1",
        "prg_peer",
        "Link",
        "See https://example.test/x",
        1,
        BASE + HOUR,
        BASE,
    )
    .unwrap();
    assert_eq!(link.data_classes, vec!["link", "message"]);

    for (label, text, uses, expires, expected) in [
        (
            "",
            "hello",
            1,
            BASE + HOUR,
            QuickReplyValidationError::InvalidLabel,
        ),
        (
            "   ",
            "hello",
            1,
            BASE + HOUR,
            QuickReplyValidationError::InvalidLabel,
        ),
        (
            "a".repeat(65).as_str(),
            "hello",
            1,
            BASE + HOUR,
            QuickReplyValidationError::InvalidLabel,
        ),
        (
            "bad\nlabel",
            "hello",
            1,
            BASE + HOUR,
            QuickReplyValidationError::InvalidLabel,
        ),
        (
            "bidi\u{202E}",
            "hello",
            1,
            BASE + HOUR,
            QuickReplyValidationError::InvalidLabel,
        ),
        (
            "ok",
            "",
            1,
            BASE + HOUR,
            QuickReplyValidationError::InvalidText,
        ),
        (
            "ok",
            "   \n\t",
            1,
            BASE + HOUR,
            QuickReplyValidationError::InvalidText,
        ),
        (
            "ok",
            "bad\rbreak",
            1,
            BASE + HOUR,
            QuickReplyValidationError::InvalidText,
        ),
        (
            "ok",
            "zero\u{200B}width",
            1,
            BASE + HOUR,
            QuickReplyValidationError::InvalidText,
        ),
        (
            "ok",
            &"x".repeat(MAX_QUICK_REPLY_TEXT_CHARS + 1),
            1,
            BASE + HOUR,
            QuickReplyValidationError::InvalidText,
        ),
        (
            "ok",
            "hello",
            0,
            BASE + HOUR,
            QuickReplyValidationError::InvalidMaxUses,
        ),
        (
            "ok",
            "hello",
            11,
            BASE + HOUR,
            QuickReplyValidationError::InvalidMaxUses,
        ),
        (
            "ok",
            "hello",
            1,
            BASE,
            QuickReplyValidationError::InvalidTtl,
        ),
        (
            "ok",
            "hello",
            1,
            BASE + 1_000,
            QuickReplyValidationError::InvalidTtl,
        ),
        (
            "ok",
            "hello",
            1,
            BASE + 169 * HOUR,
            QuickReplyValidationError::InvalidTtl,
        ),
        (
            "ok",
            "my key sk-abcdefghijklmnopqrstuvwxyz123456",
            1,
            BASE + HOUR,
            QuickReplyValidationError::PrecheckFailed,
        ),
    ] {
        let err =
            preview_quick_reply("rel-1", "prg_peer", label, text, uses, expires, BASE).unwrap_err();
        assert_eq!(
            err, expected,
            "label={label:?} text={text:?} uses={uses} expires={expires}"
        );
        assert!(!err.code().is_empty());
    }
}

#[test]
fn choice_ids_and_defaults_are_strict() {
    let id = new_choice_id();
    assert!(is_valid_choice_id(&id));
    assert_eq!(id.len(), 36);
    for bad in [
        "",
        "tpl_",
        "tpl_short",
        "qr_00000000000000000000000000000000",
        "tpl_0000000000000000000000000000000G",
        "tpl_000000000000000000000000000000000",
        "tpl_ABCDEFABCDEFABCDEFABCDEFABCDEFAB",
    ] {
        assert!(!is_valid_choice_id(bad), "{bad}");
    }
    assert_eq!(DEFAULT_QUICK_REPLY_MAX_USES, 1);
    assert_eq!(peergent_core::DEFAULT_QUICK_REPLY_TTL_HOURS, 24);
}

#[test]
fn template_hash_excludes_mutable_or_preview_unknown_fields() {
    let p = valid_preview();
    let mut t = p.clone().into_template(new_choice_id(), BASE).unwrap();
    t.verify_integrity().unwrap();
    let hash = t.template_hash.clone();
    // Mutable counters/revocation do not affect content hash; choice id/created_at do not.
    t.uses_count = 2;
    t.revoked_at_ms = Some(BASE + 5);
    t.revoke_reason = Some(QuickReplyRevokeReason::HumanRevoked);
    t.verify_integrity().unwrap();
    assert_eq!(t.template_hash, hash);
    assert_eq!(t.uses_remaining(), 1);
    assert_eq!(t.status(BASE + 1), QuickReplyStatus::Revoked);

    let other_choice = p.clone().into_template(new_choice_id(), BASE + 9).unwrap();
    assert_eq!(other_choice.template_hash, hash);
    assert_eq!(other_choice.draft_hash, t.computed_draft_hash());
    assert_ne!(
        template_request_fingerprint("rel-1", &t.choice_id),
        template_request_fingerprint("rel-1", &other_choice.choice_id)
    );
    assert!(template_request_fingerprint("rel-1", &t.choice_id).starts_with("tinv:"));
}

#[test]
fn every_immutable_field_is_integrity_bound() {
    let original = valid_template();
    original.verify_integrity().unwrap();
    let hash = template_content_hash(
        &original.relationship_id,
        &original.peer_agent_id,
        &original.label,
        &original.text,
        original.max_uses,
        original.expires_at_ms,
    );
    assert_eq!(hash, original.template_hash);

    type TemplateMutation = Box<dyn Fn(&mut QuickReplyTemplate)>;
    let mutations: Vec<TemplateMutation> = vec![
        Box::new(|t| t.text.push('!')),
        Box::new(|t| t.label = "Other".to_string()),
        Box::new(|t| t.relationship_id = "rel-2".to_string()),
        Box::new(|t| t.peer_agent_id = "prg_other".to_string()),
        Box::new(|t| t.max_uses += 1),
        Box::new(|t| t.expires_at_ms += 1),
        Box::new(|t| t.template_hash = format!("sha256:{}", "0".repeat(64))),
        Box::new(|t| t.draft_hash = format!("sha256:{}", "0".repeat(64))),
        Box::new(|t| t.choice_id = "invalid".to_string()),
        Box::new(|t| t.uses_count = t.max_uses + 1),
        Box::new(|t| t.revoked_at_ms = Some(BASE)),
    ];
    for mutate in mutations {
        let mut t = original.clone();
        mutate(&mut t);
        assert!(t.verify_integrity().is_err(), "tamper accepted: {t:?}");
        assert!(!t.is_usable(BASE + 1));
    }
}

#[test]
fn status_and_availability_boundaries() {
    let t = valid_template();
    assert_eq!(t.status(BASE), QuickReplyStatus::Active);
    assert_eq!(t.availability(BASE), TemplateAvailability::Available);
    assert_eq!(t.status(t.expires_at_ms), QuickReplyStatus::Expired);
    assert_eq!(
        t.availability(t.expires_at_ms),
        TemplateAvailability::Expired
    );
    assert!(!t.is_usable(t.expires_at_ms));

    let mut exhausted = t.clone();
    exhausted.uses_count = exhausted.max_uses;
    assert_eq!(exhausted.status(BASE + 1), QuickReplyStatus::Exhausted);
    assert_eq!(
        exhausted.availability(BASE + 1),
        TemplateAvailability::Exhausted
    );

    let mut revoked = exhausted.clone();
    revoked.revoked_at_ms = Some(BASE + 2);
    revoked.revoke_reason = Some(QuickReplyRevokeReason::HumanRevoked);
    revoked.verify_integrity().unwrap();
    // Precedence: revoked > expired/exhausted.
    assert_eq!(
        revoked.status(t.expires_at_ms + 1),
        QuickReplyStatus::Revoked
    );
    assert_eq!(
        revoked.availability(t.expires_at_ms + 1),
        TemplateAvailability::Revoked
    );

    let mut inconsistent = t.clone();
    inconsistent.revoked_at_ms = Some(BASE + 1);
    assert!(inconsistent.verify_integrity().is_err());
    inconsistent.revoke_reason = Some(QuickReplyRevokeReason::HumanRevoked);
    inconsistent.verify_integrity().unwrap();
}

#[test]
fn template_validation_rejects_default_ignorable_and_filler_chars() {
    for ch in [
        '\u{0600}',
        '\u{2061}',
        '\u{13440}',
        '\u{17B4}',
        '\u{115F}',
        '\u{3164}',
        '\u{FFA0}',
        '\u{FFF0}',
        '\u{2800}',
    ] {
        assert_eq!(
            normalize_template_label(&format!("label{ch}")),
            Err(QuickReplyValidationError::InvalidLabel),
            "label must reject U+{:04X}",
            ch as u32
        );
        assert!(
            validate_template_text(&format!("text{ch}")).is_err(),
            "text must reject U+{:04X}",
            ch as u32
        );
    }
}
