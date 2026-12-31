use super::*;
use peergent::{SetupOptionView, SetupOptionsView};
use peergent_core::{
    Approval, ApprovalStatus, Capability, DEFAULT_RULE_TTL_MS, Draft, ExpiryBasis, JobPreview,
    ONGOING_JOB_TASK, OngoingJob, OngoingJobKind, OngoingJobStatus, PROMOTION_RULE_TTL_MS, Part,
    RuleEffect, RuleProposal, RuleProposalOrigin, RuleProposalStatus, RuleScopeLimit, UserMessage,
    UserMessageKind, canonical_rule_text, format_utc_ms, user_quote_hash,
};
use peergent_store::AuditEntry;
use std::collections::HashSet;

const NOW: u64 = 1_767_225_600_000;

fn rule_proposal(effect: RuleEffect, classes: &[&str]) -> (RuleProposal, UserMessage) {
    let classes: Vec<String> = classes.iter().map(|s| (*s).to_string()).collect();
    let request = "Allow plain-text replies for 2 days.";
    let source = UserMessage {
        id: "umsg_src".to_string(),
        relationship_id: "rel-1".to_string(),
        peer_agent_id: "prg_bob".to_string(),
        kind: UserMessageKind::RuleRequest,
        text: request.to_string(),
        created_at_ms: NOW,
        reply_to_approval_id: None,
        reply_to_proposal_id: None,
    };
    let proposal = RuleProposal {
        id: "rprop_1".to_string(),
        relationship_id: "rel-1".to_string(),
        peer_agent_id: "prg_bob".to_string(),
        peer_display_name: "Bob".to_string(),
        status: RuleProposalStatus::Pending,
        origin: RuleProposalOrigin::Authoring,
        setup_group: None,
        original_request: request.to_string(),
        effect,
        capabilities: vec![Capability::ChatSend],
        data_classes: classes.clone(),
        constraints: Default::default(),
        expires_at_ms: Some(NOW + 2 * 86_400_000),
        expiry_basis: ExpiryBasis::Explicit,
        rule_text: canonical_rule_text(effect, &classes),
        source_message_id: source.id.clone(),
        source_quote_hash: user_quote_hash("rel-1", request),
        scope_limit: RuleScopeLimit {
            effect,
            capabilities: vec![Capability::ChatSend],
            data_classes: classes,
            expires_at_ms: Some(NOW + 2 * 86_400_000),
            allow_permanent: false,
        },
        replaces: None,
        created_at_ms: NOW,
        resolved_at_ms: None,
        confirmed_rule_id: None,
    };
    (proposal, source)
}

fn approval_with_parts(parts: Vec<Part>, status: ApprovalStatus) -> Approval {
    let classes = vec!["message".to_string()];
    let draft = Draft::new(parts, Capability::ChatSend, classes);
    let hash = peergent_core::draft_hash("rel-1", &draft);
    Approval {
        id: "appr_1".to_string(),
        relationship_id: "rel-1".to_string(),
        peer_agent_id: "prg_bob".to_string(),
        draft_hash: hash,
        draft,
        trigger: "human_approval_required".to_string(),
        status,
        reason: Some("Human approval required before sending.".to_string()),
        created_at_ms: NOW,
        resolved_at_ms: None,
    }
}

#[test]
fn sanitizer_escapes_controls_bidi_format_and_separators() {
    let raw = "a\x1b[31m\n\t\x7f\u{85}\u{202e}\u{202a}\u{2066}\u{2069}\u{200b}\u{200c}\u{200d}\u{feff}\u{ad}\u{034f}\u{180b}\u{fe0f}\u{e0001}\u{2028}\u{2029}\u{3164}\u{2800}\u{e0080}b";
    let escaped = escape_card_text(raw);
    assert!(escaped.contains("\\u{1b}"));
    assert!(escaped.contains("\\u{a}"));
    assert!(escaped.contains("\\u{9}"));
    assert!(escaped.contains("\\u{7f}"));
    assert!(escaped.contains("\\u{85}"));
    assert!(escaped.contains("\\u{202e}"));
    assert!(escaped.contains("\\u{202a}"));
    assert!(escaped.contains("\\u{2066}"));
    assert!(escaped.contains("\\u{200b}"));
    assert!(escaped.contains("\\u{feff}"));
    assert!(escaped.contains("\\u{ad}"));
    assert!(escaped.contains("\\u{34f}"));
    assert!(escaped.contains("\\u{180b}"));
    assert!(escaped.contains("\\u{fe0f}"));
    assert!(escaped.contains("\\u{e0001}"));
    assert!(escaped.contains("\\u{2028}"));
    assert!(escaped.contains("\\u{2029}"));
    assert!(escaped.contains("\\u{3164}"));
    assert!(escaped.contains("\\u{2800}"));
    assert!(escaped.contains("\\u{e0080}"));
    assert!(escaped.starts_with("a\\u{1b}[31m"));
    assert!(escaped.ends_with('b'));
    for ch in raw.chars() {
        if is_unsafe_card_char(ch) {
            assert!(
                !escaped.contains(ch),
                "raw unsafe char U+{:04X} leaked",
                ch as u32
            );
        }
    }
    // Safe printable text is unchanged.
    assert_eq!(escape_card_text("Hello, Bob! (ok) é"), "Hello, Bob! (ok) é");
}

#[test]
fn sanitize_truncates_only_when_bounded_and_is_utf8_safe() {
    assert_eq!(
        sanitize_card_text("abcdefghijklm", 10),
        "abcdefghij[truncated]"
    );
    assert_eq!(sanitize_card_text("short", 10), "short");
    assert_eq!(sanitize_card_text("éééééé", 3), "ééé[truncated]");
    let long = escape_card_text(&"x".repeat(8_000));
    assert_eq!(long.chars().count(), 8_000);
    assert!(!long.contains("[truncated]"));
}

#[test]
fn render_rule_card_shows_exact_scope_hash_and_all_warnings() {
    let (proposal, source) = rule_proposal(RuleEffect::Allow, &["message"]);
    let hash = proposal.proposal_hash();
    let lines = render_rule_card(&proposal, &source, "Bob", false, NOW);
    let card = lines.join("\n");
    assert!(card.contains("Rule preview rprop_1"));
    assert!(card.contains(&hash));
    assert!(card.contains("Connection: Bob (prg_bob, rel-1)"));
    assert!(card.contains("Requested: \"Allow plain-text replies for 2 days.\""));
    assert!(card.contains("Effect: allow"));
    assert!(card.contains("Capability: chat.send"));
    assert!(card.contains("Data classes: message"));
    assert!(card.contains("Expires: 2026-01-03T00:00:00.000Z (unix 1767398400000 ms; explicit)"));
    assert!(card.contains(&format!("Exact rule text: \"{}\"", proposal.rule_text)));
    assert!(card.contains("Source: your message umsg_src"));
    assert!(card.contains(&proposal.source_quote_hash));
    assert!(card.contains("Nothing is active until you confirm this exact card."));
    assert!(card.contains("peergent rules confirm rprop_1 --hash"));
    assert!(!card.contains("Direct mode is ON"));
    assert!(!card.contains("existing rule already covers"));
    assert!(!card.contains("Default 24-hour expiry"));

    let warned = render_rule_card(&proposal, &source, "Bob", true, NOW).join("\n");
    assert!(warned.contains("An existing rule already covers this scope"));

    let (mut ask, _) = rule_proposal(RuleEffect::Ask, &["message", "link", "file"]);
    ask.rule_text = canonical_rule_text(RuleEffect::Ask, &ask.data_classes);
    let ask_card = render_rule_card(&ask, &source, "Bob", false, NOW).join("\n");
    assert!(ask_card.contains("Effect: ask"));
    assert!(ask_card.contains("Ask rules hold drafts for human approval; they never auto-send."));
    assert!(ask_card.contains("Data classes: message, link, file"));

    // Expired proposal marker.
    let expired_card =
        render_rule_card(&proposal, &source, "Bob", false, NOW + 3 * 86_400_000).join("\n");
    assert!(expired_card.contains("EXPIRED"));
    assert!(expired_card.contains("cannot confirm"));
}

#[test]
fn render_rule_card_escapes_request_quote_and_display_and_default_permanent() {
    let (mut proposal, mut source) = rule_proposal(RuleEffect::Allow, &["message"]);
    proposal.original_request = "Allow \u{202e} replies\n\x1b[31m".to_string();
    source.text = "quote \u{2066} text".to_string();
    let card = render_rule_card(&proposal, &source, "B\u{202e}b\nName", false, NOW).join("\n");
    assert!(card.contains("\\u{202e}"));
    assert!(card.contains("\\u{1b}"));
    assert!(card.contains("\\u{2066}"));
    assert!(!card.contains('\u{202e}'));
    assert!(!card.contains('\u{2066}'));

    // Default 24h warning.
    let (mut defaulted, source) = rule_proposal(RuleEffect::Allow, &["message"]);
    defaulted.expires_at_ms = Some(NOW + DEFAULT_RULE_TTL_MS);
    defaulted.expiry_basis = ExpiryBasis::Default24h;
    let default_card = render_rule_card(&defaulted, &source, "Bob", false, NOW).join("\n");
    assert!(
        default_card.contains("24-hour default because no duration was given")
            || default_card.contains("Default 24-hour expiry")
    );
    assert!(default_card.contains("Expires: 2026-01-02T00:00:00.000Z"));
    // Permanent.
    let (mut permanent, source) = rule_proposal(RuleEffect::Allow, &["message"]);
    permanent.expires_at_ms = None;
    permanent.expiry_basis = ExpiryBasis::Permanent;
    permanent.scope_limit.expires_at_ms = None;
    permanent.scope_limit.allow_permanent = true;
    let permanent_card = render_rule_card(&permanent, &source, "Bob", false, NOW).join("\n");
    assert!(permanent_card.contains("Never (explicit permanent)"));
}

#[test]
fn render_structured_rule_card_and_setup_view() {
    let classes = vec!["message".to_string(), "link".to_string()];
    let text = canonical_rule_text(RuleEffect::Allow, &classes);
    let card = render_structured_rule_card(
        RuleEffect::Allow,
        &[Capability::ChatSend],
        &classes,
        Some(NOW + 3_600_000),
        &text,
        "Bob",
        NOW,
    )
    .join("\n");
    assert!(card.contains("Rule draft (not created yet)"));
    assert!(card.contains("Connection: Bob"));
    assert!(card.contains("Effect: allow"));
    assert!(card.contains("Capability: chat.send"));
    assert!(card.contains("Data classes: message, link"));
    assert!(card.contains("Expires: 2026-01-01T01:00:00.000Z"));
    assert!(card.contains(&text));
    assert!(card.contains("No rule exists yet. Type yes to create this exact rule."));
    let permanent = render_structured_rule_card(
        RuleEffect::Ask,
        &[Capability::ChatSend],
        &["message".to_string()],
        None,
        "Require approval (ask) for chat.send with data classes: message on this connection.",
        "Bob",
        NOW,
    )
    .join("\n");
    assert!(permanent.contains("Never (explicit permanent)"));

    // Setup view.
    let (p1, source) = rule_proposal(RuleEffect::Allow, &["message"]);
    let (mut p2, _) = rule_proposal(RuleEffect::Allow, &["message", "link"]);
    p2.id = "rprop_2".to_string();
    p2.origin = RuleProposalOrigin::Setup { option: 2 };
    p2.setup_group = Some("setup_g".to_string());
    let view = SetupOptionsView {
        relationship_id: "rel-1".to_string(),
        peer_agent_id: "prg_bob".to_string(),
        peer_display_name: "Bob".to_string(),
        preset: peergent_core::TrustPreset::Restricted,
        existing_rule_count: 0,
        pending_approval_count: 1,
        expired_pending_count: 0,
        options: vec![
            SetupOptionView {
                proposal: p1,
                already_covered: false,
            },
            SetupOptionView {
                proposal: p2,
                already_covered: true,
            },
        ],
    };
    let setup = render_setup_view(&view, NOW).join("\n");
    assert!(setup.contains("No option is enabled. Pick at most one option"));
    assert!(setup.contains("confirming one option closes the others"));
    assert!(setup.contains("Connection: Bob"));
    assert!(setup.contains("Existing rules: 0"));
    assert!(setup.contains("Pending approvals: 1"));
    assert!(setup.contains("Option 1: rprop_1"));
    assert!(setup.contains("Option 2: rprop_2"));
    assert!(setup.contains("already covered"));
    assert!(setup.contains("Nothing is active until you confirm"));
    assert_eq!(source.id, "umsg_src");
}

#[test]
fn approval_card_shows_full_long_draft_hash_commands_and_escapes_untrusted_text() {
    let suffix = "SENSITIVE-SUFFIX";
    let mut draft_text = "a".repeat(7_500);
    draft_text.push_str(suffix);
    draft_text.push_str("\u{202e}\x1b[31m");
    let approval = approval_with_parts(
        vec![
            Part::Text {
                text: draft_text.clone(),
            },
            Part::File {
                name: "plan\u{202e}.txt".to_string(),
                sha256: "a".repeat(64),
                mime: "text/plain".to_string(),
                size: 42,
            },
        ],
        ApprovalStatus::Pending,
    );
    let card_lines = render_approval_card(&approval, "Bob", NOW);
    let card = card_lines.join("\n");
    assert!(card.contains("Held draft appr_1"));
    assert!(card.contains("Status: pending"));
    assert!(card.contains("Connection: Bob (prg_bob, rel-1)"));
    assert!(card.contains(&format!("Draft hash: {}", approval.draft_hash)));
    assert!(card.contains("Capability: chat.send"));
    assert!(card.contains("Data classes: message"));
    assert!(card.contains("Trigger: human_approval_required"));
    assert!(card.contains("Reason: Human approval required before sending."));
    // The complete exact draft must be present, including its tail, with no truncation marker.
    assert!(card.contains(&"a".repeat(7_500)) || card.contains("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    assert!(card.contains(suffix));
    assert!(!card.contains("[truncated]"));
    // Escaping in the draft and file metadata.
    assert!(card.contains("\\u{202e}"));
    assert!(card.contains("\\u{1b}"));
    assert!(card.contains("plan\\u{202e}.txt"));
    assert!(!card.contains('\u{202e}'));
    // Pending commands and exact-hash copy (no citations, no primary drop).
    assert!(card.contains("Send to Bob"));
    assert!(card.contains("peergent approve appr_1"));
    assert!(!card.contains("--cite"));
    assert!(card.contains("deny appr_1"));
    assert!(!card.contains("peergent drop appr_1"));
    assert!(card.contains("One local gesture approves this exact draft hash only"));
    assert!(!card.to_lowercase().contains("always allow"));

    for (status, label) in [
        (ApprovalStatus::Approved, "approved"),
        (ApprovalStatus::Denied, "denied"),
        (ApprovalStatus::Dropped, "dropped"),
    ] {
        let mut resolved = approval.clone();
        resolved.status = status;
        resolved.resolved_at_ms = Some(NOW + 100);
        let card = render_approval_card(&resolved, "Bob", NOW).join("\n");
        assert!(card.contains(&format!("Status: {label}")));
        assert!(!card.contains("Approve once"));
        assert!(!card.contains("Reject: deny"));
    }
}

#[test]
fn job_cards_show_bounds_fixed_task_and_never_direct_send_copy() {
    let job = OngoingJob {
        id: "job_1".to_string(),
        relationship_id: "rel-1".to_string(),
        peer_agent_id: "prg_bob".to_string(),
        kind: OngoingJobKind::ReplyWatch,
        status: OngoingJobStatus::Active,
        task: ONGOING_JOB_TASK.to_string(),
        trigger: "new_inbound".to_string(),
        max_triggers: 3,
        triggers_used: 1,
        expires_at_ms: NOW + 3_600_000,
        created_at_ms: NOW,
        updated_at_ms: NOW,
    };
    let card = render_job_card(&job, "Bob", NOW).join("\n");
    assert!(card.contains("Job job_1"));
    assert!(card.contains("Status: active"));
    assert!(card.contains("Connection: Bob (prg_bob, rel-1)"));
    assert!(card.contains("Workflow: Reply-watch (fixed broker drafting task)"));
    assert!(card.contains("Trigger: new inbound message from this peer only"));
    assert!(card.contains("Trigger budget: 1/3"));
    assert!(card.contains("Expires: 2026-01-01T01:00:00.000Z"));
    assert!(card.contains(ONGOING_JOB_TASK));
    assert!(card.contains("Each trigger still goes through precheck, tightening reviewer triage, and human approval holds; flagged inbound turns suppress it; it never auto-sends free text."));
    assert!(card.contains("peergent jobs cancel job_1"));

    let preview = JobPreview::new(OngoingJobKind::ReplyWatch, 3, NOW + 3_600_000);
    let dry = render_job_confirmation(&preview, "Bob", NOW, true).join("\n");
    assert!(dry.contains("Job preview (not created yet)"));
    assert!(dry.contains("Trigger budget: 0/3"));
    assert!(dry.contains(ONGOING_JOB_TASK));
    assert!(dry.contains("No job has been created yet."));
    assert!(dry.contains("No job was created. (dry run)"));
    assert!(!dry.contains("peergent jobs cancel"));
}

#[test]
fn citation_preview_and_audit_lines_are_escaped_and_filtered() {
    let entry = |seq: i64, event: &str, detail: &str, ts: u64| AuditEntry {
        seq,
        ts_ms: ts,
        actor: "prg_alice".to_string(),
        event: event.to_string(),
        detail_json: detail.to_string(),
        prev_hash: "prev".to_string(),
        hash: "hash".to_string(),
    };
    let entries = vec![
        entry(1, "rule_confirmed", r#"{"rel_id":"rel-old"}"#, NOW),
        entry(
            2,
            "ongoing_job_triggered",
            r#"{"peer_agent_id":"prg_bob","rel_id":"rel-x","job_id":"job_1"}"#,
            NOW + 1,
        ),
        entry(
            3,
            "ongoing_job_suppressed",
            r#"{"rel_id":"rel-old","job_id":"job_2","reason":"rate_limit"}"#,
            NOW + 2,
        ),
        entry(
            4,
            "ongoing_job_cancelled",
            "{\"reason\":\"x\",\"text\":\"bad\\u001b[31m\"}",
            NOW + 3,
        ),
    ];
    let rels: HashSet<String> = ["rel-old".to_string(), "rel-new".to_string()]
        .into_iter()
        .collect();
    let filter = AuditFilter {
        peer: Some(("prg_bob".to_string(), rels)),
        event: None,
        job: None,
        limit: 10,
    };
    let filtered = filter_audit_entries(&entries, &filter);
    assert_eq!(
        filtered.iter().map(|e| e.seq).collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    let event_filter = AuditFilter {
        peer: None,
        event: Some("ongoing_job_triggered".to_string()),
        job: None,
        limit: 10,
    };
    assert_eq!(
        filter_audit_entries(&entries, &event_filter)
            .iter()
            .map(|e| e.seq)
            .collect::<Vec<_>>(),
        vec![2]
    );
    let job_filter = AuditFilter {
        peer: None,
        event: None,
        job: Some("job_2".to_string()),
        limit: 10,
    };
    assert_eq!(
        filter_audit_entries(&entries, &job_filter)
            .iter()
            .map(|e| e.seq)
            .collect::<Vec<_>>(),
        vec![3]
    );
    let limit_filter = AuditFilter {
        peer: None,
        event: None,
        job: None,
        limit: 2,
    };
    assert_eq!(
        filter_audit_entries(&entries, &limit_filter)
            .iter()
            .map(|e| e.seq)
            .collect::<Vec<_>>(),
        vec![3, 4]
    );
    let no_match = AuditFilter {
        peer: Some(("prg_other".to_string(), HashSet::new())),
        event: None,
        job: None,
        limit: 10,
    };
    assert!(filter_audit_entries(&entries, &no_match).is_empty());

    let lines = render_audit_lines(&entries);
    assert_eq!(lines.len(), 4);
    assert!(lines[0].contains("#1"));
    assert!(lines[0].contains("rule_confirmed"));
    assert!(lines[0].contains("2026-01-01T00:00:00.000Z"));
    assert!(lines[3].contains("\\u{1b}") || lines[3].contains("\\u001b"));
    assert!(!lines[3].contains('\u{1b}'));
}

#[test]
fn job_window_validation_and_expiry_mode_helpers() {
    // TTL hours conversion bounds (1..=168 hours).
    assert_eq!(job_ttl_ms_from_hours(1).unwrap(), 3_600_000);
    assert_eq!(job_ttl_ms_from_hours(168).unwrap(), 168 * 3_600_000);
    assert!(job_ttl_ms_from_hours(0).is_err());
    assert!(job_ttl_ms_from_hours(169).is_err());
    assert!(job_ttl_ms_from_hours(u64::MAX).is_err());

    // Data class CLI canonicalization wraps core normalization.
    assert_eq!(
        cli_normalize_classes(&[" LINK ".to_string(), "message".to_string()]).unwrap(),
        vec!["message", "link"]
    );
    assert!(cli_normalize_classes(&["calendar".to_string()]).is_err());
    // Structured expiry mode requires exactly one of --expires-in-hours/--permanent.
    assert!(cli_rule_expiry(None, false, NOW).is_err());
    assert!(cli_rule_expiry(Some(24), true, NOW).is_err());
    assert!(cli_rule_expiry(Some(0), false, NOW).is_err());
    assert!(cli_rule_expiry(Some(8761), false, NOW).is_err());
    assert_eq!(
        cli_rule_expiry(Some(2), false, NOW).unwrap(),
        RuleExpiry::Temporary(NOW + 7_200_000)
    );
    assert_eq!(
        cli_rule_expiry(None, true, NOW).unwrap(),
        RuleExpiry::Permanent
    );
    // Outcome JSON maps every ResolveOutcome.
    assert_eq!(
        resolve_outcome_json(&ResolveOutcome::Dropped),
        serde_json::json!({"status": "dropped"})
    );
    assert_eq!(
        resolve_outcome_json(&ResolveOutcome::Denied),
        serde_json::json!({"status": "denied"})
    );
    assert_eq!(
        resolve_outcome_json(&ResolveOutcome::Sent {
            message_id: "m1".to_string()
        }),
        serde_json::json!({"status": "sent", "message_id": "m1"})
    );
    // Card helper accepts default-24h basis labels.
    assert_eq!(
        expiry_basis_label(ExpiryBasis::Default24h),
        "24-hour default because no duration was given"
    );
    assert_eq!(expiry_basis_label(ExpiryBasis::Explicit), "explicit");
    assert_eq!(
        expiry_basis_label(ExpiryBasis::Permanent),
        "explicit permanent"
    );
    let _ = (format_utc_ms(NOW), PROMOTION_RULE_TTL_MS);
}

#[test]
fn sandbox_relay_hidden_subcommand_parses_trailing_harness_command() {
    use clap::Parser;
    let cli = Cli::try_parse_from([
        "peergent",
        "sandbox-relay",
        "--unix-socket",
        "/run/peergent-proxy/proxy.sock",
        "--token-file",
        "/run/peergent-proxy/token",
        "--file-limit-bytes",
        "67108864",
        "--",
        "/run/peergent/harness",
        "acp",
    ])
    .expect("relay args parse");
    let Commands::SandboxRelay {
        unix_socket,
        token_file,
        file_limit_bytes,
        command,
    } = cli.command
    else {
        panic!("expected sandbox-relay");
    };
    assert_eq!(unix_socket, PathBuf::from("/run/peergent-proxy/proxy.sock"));
    assert_eq!(token_file, PathBuf::from("/run/peergent-proxy/token"));
    assert_eq!(file_limit_bytes, 67_108_864);
    assert_eq!(
        command,
        vec!["/run/peergent/harness".to_string(), "acp".to_string()]
    );
    assert!(
        Cli::try_parse_from([
            "peergent",
            "sandbox-relay",
            "--unix-socket",
            "/run/peergent-proxy/proxy.sock",
            "--token-file",
            "/run/peergent-proxy/token",
            "--file-limit-bytes",
            "67108864",
        ])
        .is_err(),
        "relay requires a harness command"
    );
    // Hidden status: the subcommand name is not advertised in top-level help.
    use clap::CommandFactory;
    let mut command = Cli::command();
    let help = command.render_help().to_string();
    assert!(!help.contains("sandbox-relay"), "{help}");
}
