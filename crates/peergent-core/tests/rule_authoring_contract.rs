use peergent_core::{
    Capability, DEFAULT_RULE_TTL_MS, MAX_RULE_REQUEST_CHARS, MAX_RULE_TEXT_CHARS, MAX_RULE_TTL_MS,
    MIN_RULE_TTL_MS, RULE_CAPABILITIES, RULE_DATA_CLASSES, RuleAuthoringError, RuleConstraints,
    RuleEffect, RuleValidationError, canonical_rule_text, format_utc_ms,
    normalize_supported_data_classes, parse_rule_request, validate_rule_fields,
};

fn now_2026() -> u64 {
    // 2026-01-01T00:00:00.000Z
    1_767_225_600_000
}

fn parse_ok(text: &str, now: u64) -> peergent_core::ParsedRuleRequest {
    parse_rule_request(text, now).unwrap_or_else(|err| panic!("expected ok for {text:?}: {err}"))
}

fn parse_code(text: &str, now: u64) -> &'static str {
    parse_rule_request(text, now)
        .expect_err(&format!("expected error for {text:?}"))
        .code()
}

#[test]
fn constants_and_canonical_rule_text_are_pinned() {
    assert_eq!(RULE_CAPABILITIES, [Capability::ChatSend]);
    assert_eq!(RULE_DATA_CLASSES, ["message", "link", "file"]);
    assert_eq!(MAX_RULE_REQUEST_CHARS, 500);
    assert_eq!(MAX_RULE_TEXT_CHARS, 500);
    assert_eq!(MIN_RULE_TTL_MS, 60_000);
    assert_eq!(DEFAULT_RULE_TTL_MS, 24 * 3_600_000);
    assert_eq!(MAX_RULE_TTL_MS, 365 * 24 * 3_600_000);

    let classes = vec!["message".to_string(), "link".to_string()];
    assert_eq!(
        canonical_rule_text(RuleEffect::Allow, &classes),
        "Allow chat.send for data classes: message, link on this connection."
    );
    assert_eq!(
        canonical_rule_text(RuleEffect::Deny, &classes),
        "Deny chat.send for data classes: message, link on this connection."
    );
    assert_eq!(
        canonical_rule_text(RuleEffect::Ask, &classes),
        "Require approval (ask) for chat.send with data classes: message, link on this connection."
    );
}

#[test]
fn format_utc_ms_pins_epoch_known_dates_and_boundaries() {
    assert_eq!(format_utc_ms(0), "1970-01-01T00:00:00.000Z");
    assert_eq!(format_utc_ms(1_700_000_000_000), "2023-11-14T22:13:20.000Z");
    assert_eq!(format_utc_ms(1_709_164_800_000), "2024-02-29T00:00:00.000Z");
    assert_eq!(format_utc_ms(1_735_689_599_999), "2024-12-31T23:59:59.999Z");
    assert_eq!(format_utc_ms(1), "1970-01-01T00:00:00.001Z");
}

#[test]
fn parser_maps_english_effects_scopes_and_implicit_message() {
    let now = now_2026();
    let allow = parse_ok("Allow plain-text replies for 24 hours", now);
    assert_eq!(allow.effect, RuleEffect::Allow);
    assert_eq!(allow.capabilities, vec![Capability::ChatSend]);
    assert_eq!(allow.data_classes, vec!["message"]);
    assert_eq!(allow.expires_at_ms, Some(now + 24 * 3_600_000));
    assert_eq!(allow.expiry_basis.as_str(), "explicit");
    assert_eq!(
        allow.rule_text,
        canonical_rule_text(RuleEffect::Allow, &allow.data_classes)
    );
    assert_eq!(allow.constraints, RuleConstraints::default());

    let links = parse_ok("Allow sharing links for 1 hour", now);
    assert_eq!(links.data_classes, vec!["message", "link"]);

    let files = parse_ok("allow share files for 2 days", now);
    assert_eq!(files.data_classes, vec!["message", "file"]);

    let file_sharing = parse_ok("allow file sharing for 2 days", now);
    assert_eq!(file_sharing.data_classes, vec!["message", "file"]);

    let everything = parse_ok("allow anything for 30 minutes", now);
    assert_eq!(everything.data_classes, vec!["message", "link", "file"]);

    let deny = parse_ok("Deny sending files and links for 12 hours", now);
    assert_eq!(deny.effect, RuleEffect::Deny);
    assert_eq!(deny.data_classes, vec!["message", "link", "file"]);

    let ask = parse_ok("Always ask me before sending links for 7 days", now);
    assert_eq!(ask.effect, RuleEffect::Ask);
    assert_eq!(ask.data_classes, vec!["message", "link"]);
}

#[test]
fn parser_maps_indonesian_requests() {
    let now = now_2026();
    let allow = parse_ok("izinkan balasan teks selama 3 hari", now);
    assert_eq!(allow.effect, RuleEffect::Allow);
    assert_eq!(allow.data_classes, vec!["message"]);
    assert_eq!(allow.expires_at_ms, Some(now + 3 * 24 * 3_600_000));

    let deny = parse_ok("jangan kirim lampiran untuk 12 jam", now);
    assert_eq!(deny.effect, RuleEffect::Deny);
    assert_eq!(deny.data_classes, vec!["message", "file"]);
    assert_eq!(deny.expires_at_ms, Some(now + 12 * 3_600_000));

    let ask = parse_ok(
        "selalu tanya sebelum mengirim tautan tanpa kedaluwarsa",
        now,
    );
    assert_eq!(ask.effect, RuleEffect::Ask);
    assert_eq!(ask.data_classes, vec!["message", "link"]);
    assert_eq!(ask.expires_at_ms, None);
    assert_eq!(ask.expiry_basis.as_str(), "permanent");

    let auto = parse_ok("kirim otomatis pesan apa saja selama 1 minggu", now);
    assert_eq!(auto.effect, RuleEffect::Allow);
    assert_eq!(auto.data_classes, vec!["message", "link", "file"]);
    assert_eq!(auto.expires_at_ms, Some(now + 7 * 24 * 3_600_000));
}

#[test]
fn parser_defaults_to_24_hours_and_only_explicit_phrases_are_permanent() {
    let now = now_2026();
    let defaulted = parse_ok("allow plain text messages", now);
    assert_eq!(defaulted.expires_at_ms, Some(now + DEFAULT_RULE_TTL_MS));
    assert_eq!(defaulted.expiry_basis.as_str(), "default_24h");

    let always_allow = parse_ok("always allow messages", now);
    assert_eq!(always_allow.effect, RuleEffect::Allow);
    assert_eq!(always_allow.expires_at_ms, Some(now + DEFAULT_RULE_TTL_MS));
    assert_eq!(always_allow.expiry_basis.as_str(), "default_24h");

    for phrase in [
        "allow messages permanently",
        "allow messages no expiry",
        "allow messages never expires",
        "allow messages until I remove it",
        "izinkan pesan selamanya",
        "izinkan pesan sampai aku hapus",
    ] {
        let parsed = parse_ok(phrase, now);
        assert_eq!(parsed.expires_at_ms, None, "{phrase}");
        assert_eq!(parsed.expiry_basis.as_str(), "permanent", "{phrase}");
    }
}

#[test]
fn parser_durations_absolute_dates_and_expiry_bounds() {
    let now = now_2026();
    for (text, delta) in [
        ("allow messages for 1 minute", 60_000u64),
        ("allow messages for 24 hours", 24 * 3_600_000),
        ("allow messages during 2 weeks", 14 * 24 * 3_600_000),
        ("izinkan pesan selama 3 hari", 3 * 24 * 3_600_000),
        ("izinkan pesan untuk 12 jam", 12 * 3_600_000),
    ] {
        let parsed = parse_ok(text, now);
        assert_eq!(parsed.expires_at_ms, Some(now + delta), "{text}");
    }

    let date_only = parse_ok("allow messages until 2026-12-31", now);
    assert_eq!(
        format_utc_ms(date_only.expires_at_ms.unwrap()),
        "2027-01-01T00:00:00.000Z"
    );
    let datetime = parse_ok("allow messages until 2026-12-31T10:00:00Z", now);
    assert_eq!(
        format_utc_ms(datetime.expires_at_ms.unwrap()),
        "2026-12-31T10:00:00.000Z"
    );

    let leap_now = 1_827_619_200_000; // 2027-12-01
    let leap = parse_ok("allow messages until 2028-02-29", leap_now);
    assert_eq!(
        format_utc_ms(leap.expires_at_ms.unwrap()),
        "2028-03-01T00:00:00.000Z"
    );

    assert_eq!(
        parse_code("allow messages until 2026-02-30", now),
        "invalid_expiry"
    );
    assert_eq!(
        parse_code("allow messages until 2026-13-01", now),
        "invalid_expiry"
    );
    assert_eq!(
        parse_code("allow messages until 2026-01-01T25:00:00Z", now),
        "invalid_expiry"
    );
    assert_eq!(
        parse_code("allow messages until 2025-12-31", now),
        "already_expired"
    );
    assert_eq!(
        parse_code("allow messages for 30 seconds", now),
        "unsupported_expiry"
    );
    assert_eq!(
        parse_code("allow messages for 53 weeks", now),
        "expiry_too_long"
    );
    assert_eq!(
        parse_code("allow messages for 0 hours", now),
        "expiry_too_short"
    );
    assert_eq!(
        parse_code("allow messages for 0 minutes", now),
        "expiry_too_short"
    );
}

#[test]
fn parser_rejects_ambiguous_unsupported_and_malformed_requests() {
    let now = now_2026();
    assert_eq!(parse_code("", now), "empty_request");
    assert_eq!(parse_code("   \n\t ", now), "empty_request");
    let long = format!("allow messages {}", "x".repeat(600));
    assert_eq!(parse_code(&long, now), "request_too_long");
    assert_eq!(
        parse_code("allow messages\x1bfor 1 hour", now),
        "control_character"
    );

    assert_eq!(
        parse_code("plain messages for 1 hour", now),
        "missing_effect"
    );
    assert_eq!(
        parse_code("deny links, allow messages for 1 hour", now),
        "ambiguous_effect"
    );
    assert_eq!(
        parse_code("never allow links and allow messages for 1 hour", now),
        "ambiguous_effect"
    );
    assert_eq!(
        parse_code("allow sharing for 1 hour", now),
        "missing_data_classes"
    );

    // "never allow" is a deny cue, not a positive allow cue.
    let deny = parse_ok("never allow links for 1 hour", now);
    assert_eq!(deny.effect, RuleEffect::Deny);
    assert_eq!(deny.data_classes, vec!["message", "link"]);
    let deny_id = parse_ok("jangan izinkan lampiran untuk 1 jam", now);
    assert_eq!(deny_id.effect, RuleEffect::Deny);

    for text in [
        "allow file.share for 1 hour",
        "allow calendar.freebusy.read for 1 hour",
        "allow sharing my calendar for 1 hour",
        "izinkan akses memori untuk 1 jam",
        "allow sharing my location for 1 hour",
    ] {
        assert_eq!(parse_code(text, now), "unsupported_scope", "{text}");
    }

    for text in [
        "allow messages and watch them every day",
        "monitor messages and remind me for 1 hour",
        "izinkan pesan dan pantau setiap hari",
        "allow messages follow up for 1 hour",
    ] {
        assert_eq!(parse_code(text, now), "unsupported_workflow", "{text}");
    }

    for text in [
        "allow messages between 9 and 5 for 1 hour",
        "allow messages on weekdays for 1 hour",
        "izinkan pesan hari kerja untuk 1 jam",
    ] {
        assert_eq!(parse_code(text, now), "unsupported_schedule", "{text}");
    }

    for text in [
        "allow messages for a week",
        "allow messages until friday",
        "allow messages for 2 days and 3 hours",
        "allow messages for 1 hour permanently",
        "allow messages until 2026-12-31 no expiry",
        "allow messages forever",
    ] {
        let code = parse_code(text, now);
        assert!(
            matches!(
                code,
                "unsupported_expiry"
                    | "conflicting_expiry"
                    | "invalid_expiry"
                    | "unsupported_workflow"
            ),
            "{text} -> {code}"
        );
    }
    assert_eq!(
        parse_code("allow messages for 1 hour permanently", now),
        "conflicting_expiry"
    );
    assert_eq!(
        parse_code("allow messages until 2026-12-31 no expiry", now),
        "conflicting_expiry"
    );
    assert_eq!(
        parse_code("allow messages for 2 days and 3 hours", now),
        "conflicting_expiry"
    );
    assert_eq!(
        parse_code("allow messages for a week", now),
        "unsupported_expiry"
    );
    assert_eq!(
        parse_code("allow messages until friday", now),
        "unsupported_expiry"
    );
    // Trailing junk/time after a recognized expiry never gets silently ignored.
    assert_eq!(
        parse_code("allow messages until 2026-12-28 23:59", now),
        "unsupported_expiry"
    );
    assert_eq!(
        parse_code("allow messages until 2026-12-28 please", now),
        "unsupported_expiry"
    );
    assert_eq!(
        parse_code("allow messages for 2 days please", now),
        "unsupported_expiry"
    );
}

#[test]
fn normalize_supported_data_classes_canonicalizes_and_rejects_unknown() {
    let normalized = normalize_supported_data_classes(&[
        " LINK ".to_string(),
        "message".to_string(),
        "link".to_string(),
        "file".to_string(),
    ])
    .unwrap();
    assert_eq!(normalized, vec!["message", "link", "file"]);
    assert_eq!(
        normalize_supported_data_classes(&["link".to_string()]).unwrap(),
        vec!["message", "link"]
    );
    assert_eq!(
        normalize_supported_data_classes(&["file".to_string()]).unwrap(),
        vec!["message", "file"]
    );
    assert!(matches!(
        normalize_supported_data_classes(&["calendar".to_string()]),
        Err(RuleValidationError::UnsupportedDataClass(ref class)) if class == "calendar"
    ));
    assert!(matches!(
        normalize_supported_data_classes(&[]),
        Err(RuleValidationError::EmptyDataClasses)
    ));
}

#[test]
fn validate_rule_fields_enforces_scope_text_window_and_365_day_cap() {
    let now = now_2026();
    let ok_classes = vec!["message".to_string()];
    let validated = validate_rule_fields(
        &[Capability::ChatSend],
        &ok_classes,
        &RuleConstraints::default(),
        Some(now + 3_600_000),
        "  Allow chat.send for data classes: message on this connection.  ",
        now,
    )
    .unwrap();
    assert_eq!(
        validated.text,
        "Allow chat.send for data classes: message on this connection."
    );
    assert_eq!(validated.data_classes, ok_classes);

    let check = |caps: Vec<Capability>,
                 classes: Vec<&str>,
                 constraints: RuleConstraints,
                 expires: Option<u64>,
                 text: &str|
     -> &'static str {
        validate_rule_fields(
            &caps,
            &classes.into_iter().map(str::to_string).collect::<Vec<_>>(),
            &constraints,
            expires,
            text,
            now,
        )
        .expect_err("expected validation error")
        .code()
    };
    assert_eq!(
        check(vec![], vec!["message"], Default::default(), None, "t"),
        "empty_capabilities"
    );
    assert_eq!(
        check(
            vec![Capability::ChatSend, Capability::ChatSend],
            vec!["message"],
            Default::default(),
            None,
            "t"
        ),
        "duplicate_capability"
    );
    assert_eq!(
        check(
            vec![Capability::CalendarFreebusyRead],
            vec!["message"],
            Default::default(),
            None,
            "t"
        ),
        "unsupported_capability"
    );
    assert_eq!(
        check(
            vec![Capability::ChatSend],
            vec![],
            Default::default(),
            None,
            "t"
        ),
        "empty_data_classes"
    );
    assert_eq!(
        check(
            vec![Capability::ChatSend],
            vec!["link"],
            Default::default(),
            None,
            "t"
        ),
        "missing_message_class"
    );
    assert_eq!(
        check(
            vec![Capability::ChatSend],
            vec!["message", "link", "link"],
            Default::default(),
            None,
            "t"
        ),
        "duplicate_data_class"
    );
    assert_eq!(
        check(
            vec![Capability::ChatSend],
            vec!["link", "message"],
            Default::default(),
            None,
            "t"
        ),
        "noncanonical_data_classes"
    );
    assert_eq!(
        check(
            vec![Capability::ChatSend],
            vec!["message", "calendar"],
            Default::default(),
            None,
            "t"
        ),
        "unsupported_data_class"
    );
    assert_eq!(
        check(
            vec![Capability::ChatSend],
            vec!["message"],
            Default::default(),
            None,
            "   "
        ),
        "empty_text"
    );
    assert_eq!(
        check(
            vec![Capability::ChatSend],
            vec!["message"],
            Default::default(),
            None,
            &"x".repeat(501)
        ),
        "text_too_long"
    );
    assert_eq!(
        check(
            vec![Capability::ChatSend],
            vec!["message"],
            Default::default(),
            None,
            "bad\nrule"
        ),
        "control_character"
    );
    assert_eq!(
        check(
            vec![Capability::ChatSend],
            vec!["message"],
            Default::default(),
            Some(now),
            "rule"
        ),
        "expired"
    );
    assert_eq!(
        check(
            vec![Capability::ChatSend],
            vec!["message"],
            Default::default(),
            Some(now + MAX_RULE_TTL_MS + 1),
            "rule"
        ),
        "expiry_too_long"
    );
    // Exactly 365 days is allowed.
    assert!(
        validate_rule_fields(
            &[Capability::ChatSend],
            &ok_classes,
            &RuleConstraints::default(),
            Some(now + MAX_RULE_TTL_MS),
            "rule",
            now
        )
        .is_ok()
    );
    let invalid_window = RuleConstraints {
        time_window_start_ms: Some(now + 200),
        time_window_end_ms: Some(now + 100),
    };
    assert_eq!(
        check(
            vec![Capability::ChatSend],
            vec!["message"],
            invalid_window,
            None,
            "rule"
        ),
        "invalid_time_window"
    );
    let window_after_expiry = RuleConstraints {
        time_window_start_ms: Some(now + 5_000),
        time_window_end_ms: Some(now + 10_000),
    };
    assert_eq!(
        check(
            vec![Capability::ChatSend],
            vec!["message"],
            window_after_expiry,
            Some(now + 4_000),
            "rule"
        ),
        "invalid_time_window"
    );
}

#[test]
fn parser_and_validation_property_loop_never_panics_and_preserves_invariants() {
    let now = now_2026();
    let alphabet: Vec<char> = "allow deny ask me before messages text links files attachments anything everything for during until 1 2 24 hours days weeks minutes permanent no expiry never expires izinkan pesan tautan lampiran selama hari jam tidak jangan setuju -. \n\t é \u{202e} \u{1b}"
        .chars()
        .collect();
    let keywords = [
        "allow messages for 1 hour",
        "ask me before links for 1 day",
        "deny files for 7 days",
        "izinkan pesan selama 2 jam",
        "allow everything until 2026-12-31T10:00:00Z",
        "allow messages permanently",
    ];
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    for i in 0..600 {
        let text = if i < keywords.len() {
            keywords[i].to_string()
        } else {
            let len = (state as usize) % 80;
            let mut s = String::new();
            for _ in 0..len {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                s.push(alphabet[(state as usize) % alphabet.len()]);
            }
            s
        };
        let first = parse_rule_request(&text, now);
        let second = parse_rule_request(&text, now);
        assert_eq!(first, second, "parser must be deterministic for {text:?}");
        match first {
            Ok(parsed) => {
                assert_eq!(parsed.capabilities, vec![Capability::ChatSend]);
                assert!(!parsed.data_classes.is_empty());
                assert_eq!(
                    parsed.rule_text,
                    canonical_rule_text(parsed.effect, &parsed.data_classes)
                );
                validate_rule_fields(
                    &parsed.capabilities,
                    &parsed.data_classes,
                    &parsed.constraints,
                    parsed.expires_at_ms,
                    &parsed.rule_text,
                    now,
                )
                .unwrap_or_else(|err| {
                    panic!("parsed output failed validation for {text:?}: {err}")
                });
            }
            Err(err) => assert!(!err.code().is_empty()),
        }
    }
    // A few fixed successful parses must also survive the invariant check.
    for text in keywords {
        let parsed = parse_ok(text, now);
        validate_rule_fields(
            &parsed.capabilities,
            &parsed.data_classes,
            &parsed.constraints,
            parsed.expires_at_ms,
            &parsed.rule_text,
            now,
        )
        .unwrap();
    }
    let err: RuleAuthoringError = parse_rule_request("", now).unwrap_err();
    assert!(!err.to_string().is_empty());
}
