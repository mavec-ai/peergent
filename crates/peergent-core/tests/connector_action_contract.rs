use peergent_core::{
    CONNECTOR_ACTION_CALENDAR_EVENT_CREATE, CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ,
    ConnectorAction, ConnectorActionClass, ConnectorActionDecision, ConnectorActionGrant,
    ConnectorActionPolicyInput, ConnectorDenyKind, ConnectorGrantRevokeReason,
    ConnectorGrantStatus, ConnectorValidationError, MAX_CONNECTOR_ACTION_SPAN_MS, ProposalSource,
    connector_grant_hash, evaluate_connector_action, is_valid_account_handle, is_valid_grant_id,
    new_account_handle, new_connector_grant_id, preview_connector_grant, validate_connector_label,
    validate_connector_secret,
};

const NOW: u64 = 1_700_000_000_000;
const REL: &str = "rel_1";
const PEER: &str = "prg_bob";

fn grant(max_window_ms: u64, max_uses: u32) -> ConnectorActionGrant {
    let handle = new_account_handle();
    let preview = preview_connector_grant(
        REL,
        PEER,
        &handle,
        CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ,
        max_window_ms,
        max_uses,
        NOW + 86_400_000,
        NOW,
    )
    .unwrap();
    preview.into_grant()
}

fn input<'a>(
    action: &'a ConnectorAction,
    grant: Option<&'a ConnectorActionGrant>,
) -> ConnectorActionPolicyInput<'a> {
    ConnectorActionPolicyInput {
        source: ProposalSource::Broker,
        relationship_id: REL,
        peer_agent_id: PEER,
        relationship_active: true,
        capability_granted: true,
        flagged_inbound: false,
        conversation_tainted: false,
        grant,
        action,
        now_ms: NOW,
    }
}

#[test]
fn action_serde_is_strict_and_hash_is_stable() {
    let action = ConnectorAction::read(100, 200);
    let json = serde_json::to_string(&action).unwrap();
    assert_eq!(
        json,
        r#"{"id":"calendar.freebusy.read","start_ms":100,"end_ms":200}"#
    );
    assert_eq!(
        serde_json::from_str::<ConnectorAction>(&json).unwrap(),
        action
    );
    assert!(
        serde_json::from_str::<ConnectorAction>(
            r#"{"id":"calendar.freebusy.read","start_ms":100,"end_ms":200,"extra":1}"#
        )
        .unwrap_err()
        .to_string()
        .contains("unknown field")
    );
    assert!(
        serde_json::from_str::<ConnectorAction>(
            r#"{"id":"calendar.freebusy.read","start_ms":100}"#
        )
        .is_err()
    );
    assert!(serde_json::from_str::<ConnectorAction>(r#"{"id":"unknown"}"#).is_err());
    assert_eq!(
        action.canonical_hash(),
        ConnectorAction::read(100, 200).canonical_hash()
    );
    assert_ne!(
        action.canonical_hash(),
        ConnectorAction::read(100, 201).canonical_hash()
    );
    // Golden vector: sha256("peergent/connector-action/v1\0" || len("calendar.freebusy.read") || id || be64(100) || be64(200))
    assert_eq!(
        action.canonical_hash(),
        "sha256:804414bfc29e67d22d697e370275e3884c6e402b36e705cf7fbc92a4d57af412"
    );
    assert_eq!(action.class(), ConnectorActionClass::Read);
    assert_eq!(
        ConnectorAction::CalendarEventCreate.class(),
        ConnectorActionClass::Write
    );
    assert_eq!(
        ConnectorAction::CalendarEventCreate.id(),
        CONNECTOR_ACTION_CALENDAR_EVENT_CREATE
    );
    assert!(ConnectorAction::read(10, 10).validate().is_err());
    assert_eq!(
        ConnectorAction::read(0, MAX_CONNECTOR_ACTION_SPAN_MS + 1).validate(),
        Err(ConnectorValidationError::WindowTooLarge)
    );
}

#[test]
fn validation_bounds_and_preview_hash_are_closed() {
    assert!(is_valid_account_handle(&new_account_handle()));
    assert!(!is_valid_account_handle("acct_short"));
    assert!(!is_valid_account_handle(
        "acct_ABCDEF0123456789ABCDEF0123456789"
    ));
    assert!(is_valid_grant_id(&new_connector_grant_id()));
    assert!(!is_valid_grant_id("cgr_x"));
    assert!(validate_connector_label("Work calendar").is_ok());
    assert!(validate_connector_label(" ").is_err());
    assert!(validate_connector_label("bad\nlabel").is_err());
    for ch in [
        '\u{0600}',
        '\u{13440}',
        '\u{3164}',
        '\u{FFA0}',
        '\u{FFF0}',
        '\u{2800}',
    ] {
        assert!(
            validate_connector_label(&format!("label{ch}")).is_err(),
            "connector label must reject U+{:04X}",
            ch as u32
        );
    }
    assert!(validate_connector_secret("token_ABC-123").is_ok());
    assert!(validate_connector_secret("has space").is_err());
    assert!(validate_connector_secret("").is_err());
    assert!(validate_connector_secret(&"a".repeat(4097)).is_err());

    let handle = new_account_handle();
    let preview = preview_connector_grant(
        REL,
        PEER,
        &handle,
        CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ,
        3_600_000,
        5,
        NOW + 3_600_000,
        NOW,
    )
    .unwrap();
    assert!(is_valid_grant_id(&preview.grant_id));
    assert_eq!(preview.grant_hash.len(), 71);
    assert_eq!(
        preview.grant_hash,
        connector_grant_hash(
            &preview.grant_id,
            REL,
            PEER,
            &handle,
            CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ,
            3_600_000,
            5,
            NOW,
            NOW + 3_600_000
        )
    );
    let mut tampered = preview.clone().into_grant();
    assert!(tampered.verify_integrity().is_ok());
    assert_eq!(tampered.status(NOW), ConnectorGrantStatus::Active);
    tampered.max_uses = 6;
    assert_eq!(
        tampered.verify_integrity(),
        Err(ConnectorValidationError::GrantIntegrityFailed)
    );
    // Bounds: zero window, >744h, 0 uses, >100 uses, expiry too soon/too long.
    for (window, uses, expires, code) in [
        (0, 1, NOW + 3_600_000, "invalid_window_limit"),
        (745 * 3_600_000, 1, NOW + 3_600_000, "invalid_window_limit"),
        (3_600_000, 0, NOW + 3_600_000, "invalid_max_uses"),
        (3_600_000, 101, NOW + 3_600_000, "invalid_max_uses"),
        (3_600_000, 1, NOW + 30_000, "invalid_ttl"),
        (3_600_000, 1, NOW + 169 * 3_600_000, "invalid_ttl"),
    ] {
        let err = preview_connector_grant(
            REL,
            PEER,
            &handle,
            CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ,
            window,
            uses,
            expires,
            NOW,
        )
        .unwrap_err();
        assert_eq!(err.code(), code);
    }
    let write_err = preview_connector_grant(
        REL,
        PEER,
        &handle,
        CONNECTOR_ACTION_CALENDAR_EVENT_CREATE,
        3_600_000,
        1,
        NOW + 3_600_000,
        NOW,
    )
    .unwrap_err();
    assert_eq!(write_err, ConnectorValidationError::InvalidAction);
}

#[test]
fn policy_order_and_denials_are_exact() {
    let action = ConnectorAction::read(NOW, NOW + 3_600_000);
    let g = grant(7_200_000, 2);
    assert_eq!(
        evaluate_connector_action(&input(&action, Some(&g))),
        ConnectorActionDecision::Allow {
            grant_id: g.grant_id.clone()
        }
    );

    let mut denied = input(&action, Some(&g));
    denied.source = ProposalSource::HostAgentMcp;
    assert_eq!(
        evaluate_connector_action(&denied),
        ConnectorActionDecision::Deny(ConnectorDenyKind::SourceNotAllowed)
    );
    let mut denied = input(&action, Some(&g));
    denied.relationship_active = false;
    assert_eq!(
        evaluate_connector_action(&denied),
        ConnectorActionDecision::Deny(ConnectorDenyKind::RelationshipInactive)
    );
    let mut denied = input(&action, Some(&g));
    denied.capability_granted = false;
    assert_eq!(
        evaluate_connector_action(&denied),
        ConnectorActionDecision::Deny(ConnectorDenyKind::CapabilityNotGranted)
    );
    let mut denied = input(&action, Some(&g));
    denied.flagged_inbound = true;
    assert_eq!(
        evaluate_connector_action(&denied),
        ConnectorActionDecision::Deny(ConnectorDenyKind::FlaggedInbound)
    );
    assert_eq!(
        evaluate_connector_action(&input(&action, None)),
        ConnectorActionDecision::Deny(ConnectorDenyKind::GrantRequired)
    );

    let mut revoked = g.clone();
    revoked.revoked_at_ms = Some(NOW);
    revoked.revoke_reason = Some(ConnectorGrantRevokeReason::HumanRevoked);
    revoked.grant_hash = connector_grant_hash(
        &revoked.grant_id,
        &revoked.relationship_id,
        &revoked.peer_agent_id,
        &revoked.account_handle,
        &revoked.action_id,
        revoked.max_window_ms,
        revoked.max_uses,
        revoked.created_at_ms,
        revoked.expires_at_ms,
    );
    assert_eq!(
        evaluate_connector_action(&input(&action, Some(&revoked))),
        ConnectorActionDecision::Deny(ConnectorDenyKind::GrantRevoked)
    );

    let mut expired = input(&action, Some(&g));
    expired.now_ms = NOW + 86_400_000;
    assert_eq!(
        evaluate_connector_action(&expired),
        ConnectorActionDecision::Deny(ConnectorDenyKind::GrantExpired)
    );

    let mut exhausted = g.clone();
    exhausted.uses_count = exhausted.max_uses;
    exhausted.grant_hash = connector_grant_hash(
        &exhausted.grant_id,
        &exhausted.relationship_id,
        &exhausted.peer_agent_id,
        &exhausted.account_handle,
        &exhausted.action_id,
        exhausted.max_window_ms,
        exhausted.max_uses,
        exhausted.created_at_ms,
        exhausted.expires_at_ms,
    );
    assert_eq!(
        evaluate_connector_action(&input(&action, Some(&exhausted))),
        ConnectorActionDecision::Deny(ConnectorDenyKind::GrantExhausted)
    );

    let wide = ConnectorAction::read(NOW, NOW + 7_200_001);
    assert_eq!(
        evaluate_connector_action(&input(&wide, Some(&g))),
        ConnectorActionDecision::Deny(ConnectorDenyKind::WindowExceedsGrant)
    );
    let too_wide = ConnectorAction::read(0, MAX_CONNECTOR_ACTION_SPAN_MS + 1);
    assert_eq!(
        evaluate_connector_action(&input(&too_wide, Some(&g))),
        ConnectorActionDecision::Deny(ConnectorDenyKind::WindowExceedsMax)
    );
    let invalid = ConnectorAction::read(10, 10);
    assert_eq!(
        evaluate_connector_action(&input(&invalid, Some(&g))),
        ConnectorActionDecision::Deny(ConnectorDenyKind::InvalidWindow)
    );
    let write = ConnectorAction::CalendarEventCreate;
    assert_eq!(
        evaluate_connector_action(&input(&write, Some(&g))),
        ConnectorActionDecision::Deny(ConnectorDenyKind::GrantRequired)
    );
    let mut write_grant = g.clone();
    write_grant.action_id = CONNECTOR_ACTION_CALENDAR_EVENT_CREATE.to_string();
    write_grant.grant_hash = connector_grant_hash(
        &write_grant.grant_id,
        &write_grant.relationship_id,
        &write_grant.peer_agent_id,
        &write_grant.account_handle,
        &write_grant.action_id,
        write_grant.max_window_ms,
        write_grant.max_uses,
        write_grant.created_at_ms,
        write_grant.expires_at_ms,
    );
    assert_eq!(
        evaluate_connector_action(&input(&write, Some(&write_grant))),
        ConnectorActionDecision::Deny(ConnectorDenyKind::ActionNotAllowed)
    );
    let mut tampered = g.clone();
    tampered.account_handle = new_account_handle();
    assert_eq!(
        evaluate_connector_action(&input(&action, Some(&tampered))),
        ConnectorActionDecision::Deny(ConnectorDenyKind::GrantIntegrityFailed)
    );
}
