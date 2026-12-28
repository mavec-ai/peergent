mod support;

use std::sync::Arc;

use peergent::{BrokerOptions, Daemon, DaemonOptions, PairingHost, util::now_ms};
use peergent_llm::{ChatModel, ChatRequest, LlmError};
use serde_json::{Value, json};
use support::{Session, TestApp};

struct NoopModel;
impl ChatModel for NoopModel {
    fn complete(&self, _request: &ChatRequest) -> Result<String, LlmError> {
        Ok(r#"{"action":"no_reply"}"#.to_string())
    }
}

async fn post_json(app: &TestApp, session: &Session, path: &str, body: &Value) -> (u16, Value) {
    let response = app
        .send(app.authed_req(session, "POST", path).body_json(body))
        .await;
    (response.status, response.json())
}

async fn get_json(app: &TestApp, session: &Session, path: &str) -> Value {
    let response = app
        .send(app.authed_req(session, "GET", path).content_type(None))
        .await;
    assert_eq!(response.status, 200, "GET {path}: {}", response.body_text());
    response.json()
}

async fn journal_count(app: &TestApp, session: &Session, peer: &str) -> usize {
    let view = get_json(app, session, &format!("/api/peers/{peer}/user-messages")).await;
    view["messages"].as_array().unwrap().len()
}

async fn pair_daemon(
    app: &TestApp,
) -> (
    Daemon,
    PairingHost,
    peergent::TransportListener,
    tempfile::TempDir,
) {
    let bob_dir = tempfile::tempdir().unwrap();
    let bob = Daemon::init(bob_dir.path(), "Bob", "bob-mutations-passphrase").unwrap();
    let host = PairingHost::start(&app.daemon, "127.0.0.1:0", "Alice", 60_000, now_ms(), false)
        .await
        .unwrap();
    let code = host.invite_code().to_string();
    let listener = bob.secure_listener("127.0.0.1:0").await.unwrap();
    let addr = listener.tcp_local_addr().unwrap().to_string();
    let (host_result, join_result) = tokio::join!(
        host.wait_for_peer(|_| true),
        bob.join_invite(&code, &addr, |_| true)
    );
    host_result.unwrap();
    join_result.unwrap();
    (bob, host, listener, bob_dir)
}

fn broker_app_options() -> DaemonOptions {
    DaemonOptions::tcp_only().with_broker(BrokerOptions::new(Arc::new(NoopModel)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rule_authoring_confirm_edit_reject_setup_and_delete_flow() {
    let app = TestApp::start_with_daemon_options(|_| {}, broker_app_options()).await;
    let (bob, _host, _listener, _bob_dir) = pair_daemon(&app).await;
    let bob_id = bob.agent_id();
    let session = app.bootstrap().await;

    // Malformed NL is rejected by the pure parser before journaling anything.
    let (status, error) = post_json(
        &app,
        &session,
        &format!("/api/peers/{bob_id}/rules/propose"),
        &json!({"text": "please do something"}),
    )
    .await;
    assert_eq!(status, 422, "{error}");
    assert_eq!(error["error"]["code"], "missing_effect");
    assert_eq!(journal_count(&app, &session, bob_id).await, 0);
    let rules = get_json(&app, &session, &format!("/api/peers/{bob_id}/rules")).await;
    assert!(rules["proposals"].as_array().unwrap().is_empty());

    // Valid authoring creates a pending proposal and a local RuleRequest only.
    let (status, created) = post_json(
        &app,
        &session,
        &format!("/api/peers/{bob_id}/rules/propose"),
        &json!({"text": "  Allow messages for 2 days  "}),
    )
    .await;
    assert_eq!(status, 200, "{created}");
    let proposal = &created["proposal"];
    let proposal_id = proposal["proposalId"].as_str().unwrap().to_string();
    let hash = proposal["proposalHash"].as_str().unwrap().to_string();
    assert_eq!(proposal["status"], "pending");
    assert_eq!(proposal["effect"], "allow");
    assert_eq!(proposal["capabilities"], json!(["chat.send"]));
    assert_eq!(proposal["dataClasses"], json!(["message"]));
    assert_eq!(proposal["sourceMessage"]["kind"], "rule_request");
    assert_eq!(
        proposal["sourceMessage"]["text"],
        "Allow messages for 2 days"
    );
    assert_eq!(proposal["actionable"], true);
    assert_eq!(journal_count(&app, &session, bob_id).await, 1);
    assert!(
        get_json(&app, &session, &format!("/api/peers/{bob_id}/rules")).await["rules"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // Wrong hash is rejected before recording a confirmation message.
    let (status, error) = post_json(
        &app,
        &session,
        &format!("/api/proposals/{proposal_id}/confirm"),
        &json!({"expectedHash": "sha256:deadbeef", "confirmationText": "Yes, confirm this rule"}),
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(error["error"]["code"], "proposal_stale");
    assert_eq!(journal_count(&app, &session, bob_id).await, 1);

    // Empty confirmation text fails citation validation before journaling.
    let (status, error) = post_json(
        &app,
        &session,
        &format!("/api/proposals/{proposal_id}/confirm"),
        &json!({"expectedHash": hash, "confirmationText": "   "}),
    )
    .await;
    assert_eq!(status, 422);
    assert_eq!(error["error"]["code"], "empty_message");
    assert_eq!(journal_count(&app, &session, bob_id).await, 1);

    // Negative cue is recorded as the user's message but daemon rejects the confirmation.
    let (status, error) = post_json(
        &app,
        &session,
        &format!("/api/proposals/{proposal_id}/confirm"),
        &json!({"expectedHash": hash, "confirmationText": "No, do not confirm this rule"}),
    )
    .await;
    assert_eq!(status, 422);
    assert_eq!(error["error"]["code"], "negative_intent");
    assert_eq!(journal_count(&app, &session, bob_id).await, 2);
    let rules_view = get_json(&app, &session, &format!("/api/peers/{bob_id}/rules")).await;
    assert!(rules_view["rules"].as_array().unwrap().is_empty());
    let proposals = rules_view["proposals"].as_array().unwrap();
    assert_eq!(proposals[0]["proposalId"], proposal_id);
    assert_eq!(proposals[0]["status"], "pending");

    // Valid typed confirmation creates exactly one active rule.
    let (status, confirmed) = post_json(
        &app,
        &session,
        &format!("/api/proposals/{proposal_id}/confirm"),
        &json!({"expectedHash": hash, "confirmationText": "Yes, confirm this rule"}),
    )
    .await;
    assert_eq!(status, 200, "{confirmed}");
    let rule_id = confirmed["rule"]["id"].as_str().unwrap().to_string();
    assert_eq!(confirmed["rule"]["effect"], "allow");
    assert_eq!(confirmed["rule"]["expired"], false);
    assert_eq!(confirmed["proposal"]["status"], "confirmed");
    assert_eq!(confirmed["proposal"]["confirmedRuleId"], rule_id);
    assert_eq!(confirmed["proposal"]["actionable"], false);
    assert!(confirmed["supersededSetup"].as_array().unwrap().is_empty());
    assert_eq!(journal_count(&app, &session, bob_id).await, 3);
    let rules_view = get_json(&app, &session, &format!("/api/peers/{bob_id}/rules")).await;
    assert_eq!(rules_view["rules"].as_array().unwrap().len(), 1);

    // Edit: malformed text rejects before journaling; valid text supersedes old proposal.
    let (status, second) = post_json(
        &app,
        &session,
        &format!("/api/peers/{bob_id}/rules/propose"),
        &json!({"text": "Allow messages for 1 day"}),
    )
    .await;
    assert_eq!(status, 200);
    let old_id = second["proposal"]["proposalId"]
        .as_str()
        .unwrap()
        .to_string();
    let before_edit = journal_count(&app, &session, bob_id).await;
    let (status, error) = post_json(
        &app,
        &session,
        &format!("/api/proposals/{old_id}/edit"),
        &json!({"text": "something vague"}),
    )
    .await;
    assert!(!matches!(status, 200), "{error}");
    assert_eq!(error["error"]["code"], "missing_effect");
    assert_eq!(journal_count(&app, &session, bob_id).await, before_edit);
    let (status, edited) = post_json(
        &app,
        &session,
        &format!("/api/proposals/{old_id}/edit"),
        &json!({"text": "Deny links for 2 days"}),
    )
    .await;
    assert_eq!(status, 200, "{edited}");
    let new_id = edited["proposal"]["proposalId"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        edited["proposal"]["proposalHash"]
            .as_str()
            .unwrap()
            .starts_with("sha256:")
    );
    assert_ne!(new_id, old_id);
    assert_eq!(edited["proposal"]["effect"], "deny");
    assert_eq!(
        edited["proposal"]["dataClasses"],
        json!(["message", "link"])
    );
    assert_eq!(edited["proposal"]["origin"]["kind"], "edit");
    assert_eq!(edited["proposal"]["origin"]["previousProposalId"], old_id);
    assert_eq!(edited["proposal"]["replaces"], old_id);
    assert_eq!(journal_count(&app, &session, bob_id).await, before_edit + 1);
    let rules_view = get_json(&app, &session, &format!("/api/peers/{bob_id}/rules")).await;
    let proposals = rules_view["proposals"].as_array().unwrap();
    let old_view = proposals
        .iter()
        .find(|p| p["proposalId"] == old_id)
        .unwrap();
    assert_eq!(old_view["status"], "superseded");
    assert_eq!(old_view["actionable"], false);
    // Confirming the superseded old card now fails closed.
    let (status, error) = post_json(
        &app,
        &session,
        &format!("/api/proposals/{old_id}/confirm"),
        &json!({"expectedHash": hash, "confirmationText": "Yes, confirm this rule"}),
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(error["error"]["code"], "proposal_not_pending");

    // Reject and idempotence.
    let (status, rejected) = post_json(
        &app,
        &session,
        &format!("/api/proposals/{new_id}/reject"),
        &json!({}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(rejected["proposal"]["status"], "rejected");
    let (status, error) = post_json(
        &app,
        &session,
        &format!("/api/proposals/{new_id}/reject"),
        &json!({}),
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(error["error"]["code"], "proposal_resolved");

    // Setup creates tailored pending options; confirming one supersedes siblings.
    let (status, setup) = post_json(
        &app,
        &session,
        &format!("/api/peers/{bob_id}/setup"),
        &json!({}),
    )
    .await;
    assert_eq!(status, 200, "{setup}");
    let view = &setup["view"];
    assert_eq!(view["existingRuleCount"], 1);
    assert_eq!(view["directModeWarning"], false);
    assert_eq!(view["preset"], "restricted");
    assert_eq!(view["mode"], "mediated");
    let options = view["options"].as_array().unwrap();
    assert!((2..=3).contains(&options.len()));
    for option in options {
        assert_eq!(option["proposal"]["status"], "pending");
        assert_eq!(option["proposal"]["actionable"], true);
        assert_eq!(option["proposal"]["origin"]["kind"], "setup");
        assert_eq!(option["proposal"]["sourceMessage"]["kind"], "setup_request");
        assert_eq!(option["proposal"]["sourceMessage"]["text"], "setup");
        assert!(option["proposal"]["setupGroup"].is_string());
    }
    let chosen = &options[0]["proposal"];
    let chosen_id = chosen["proposalId"].as_str().unwrap().to_string();
    let chosen_hash = chosen["proposalHash"].as_str().unwrap().to_string();
    let (status, chosen_confirmed) = post_json(
        &app,
        &session,
        &format!("/api/proposals/{chosen_id}/confirm"),
        &json!({"expectedHash": chosen_hash, "confirmationText": "Yes, confirm this option"}),
    )
    .await;
    assert_eq!(status, 200, "{chosen_confirmed}");
    let superseded = chosen_confirmed["supersededSetup"].as_array().unwrap();
    assert_eq!(superseded.len(), options.len() - 1);
    assert!(
        superseded
            .iter()
            .all(|p| p["status"] == "superseded" && p["actionable"] == false)
    );
    let rules_view = get_json(&app, &session, &format!("/api/peers/{bob_id}/rules")).await;
    assert_eq!(rules_view["rules"].as_array().unwrap().len(), 2);
    let sibling_id = options
        .iter()
        .find(|o| o["proposal"]["proposalId"] != chosen_id.as_str())
        .unwrap()["proposal"]["proposalId"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, error) = post_json(
        &app,
        &session,
        &format!("/api/proposals/{sibling_id}/confirm"),
        &json!({"expectedHash": "sha256:any", "confirmationText": "Yes, confirm this option"}),
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(error["error"]["code"], "proposal_not_pending");

    // Delete rules (DELETE requires no content-type and no body).
    let delete = app
        .send(
            app.authed_req(&session, "DELETE", &format!("/api/rules/{rule_id}"))
                .content_type(None),
        )
        .await;
    assert_eq!(delete.status, 200, "{}", delete.body_text());
    assert_eq!(delete.json()["deleted"], true);
    let rules_view = get_json(&app, &session, &format!("/api/peers/{bob_id}/rules")).await;
    assert_eq!(rules_view["rules"].as_array().unwrap().len(), 1);
    let delete_again = app
        .send(
            app.authed_req(&session, "DELETE", &format!("/api/rules/{rule_id}"))
                .content_type(None),
        )
        .await;
    assert_eq!(delete_again.status, 200);
    assert_eq!(delete_again.json()["deleted"], false);
    let delete_missing = app
        .send(
            app.authed_req(&session, "DELETE", "/api/rules/rule_missing")
                .content_type(None),
        )
        .await;
    assert_eq!(delete_missing.status, 200);
    assert_eq!(delete_missing.json()["deleted"], false);

    // Auth/validation errors for rule mutations.
    let (status, error) = post_json(
        &app,
        &session,
        "/api/proposals/rprop_missing/confirm",
        &json!({"expectedHash": "sha256:x", "confirmationText": "Yes, confirm"}),
    )
    .await;
    assert_eq!(status, 404);
    assert_eq!(error["error"]["code"], "proposal_not_found");
    let no_csrf = app
        .send(
            app.authed_req(
                &session,
                "POST",
                &format!("/api/peers/{bob_id}/rules/propose"),
            )
            .no_csrf()
            .body_json(&json!({"text": "Allow messages for 1 day"})),
        )
        .await;
    assert_eq!(no_csrf.status, 403);
    assert_eq!(no_csrf.error_code(), "csrf_missing");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jobs_and_peer_lifecycle_mutations_enforce_bounds_and_confirmation_literals() {
    let app = TestApp::start_with_daemon_options(|_| {}, broker_app_options()).await;
    let (bob, _host, _listener, _bob_dir) = pair_daemon(&app).await;
    let bob_id = bob.agent_id().to_string();
    let session = app.bootstrap().await;

    // Jobs validation.
    for (body, code) in [
        (json!({"maxTriggers": 0, "ttlHours": 1}), "invalid_triggers"),
        (
            json!({"maxTriggers": 11, "ttlHours": 1}),
            "invalid_triggers",
        ),
        (json!({"maxTriggers": 2, "ttlHours": 0}), "invalid_ttl"),
        (json!({"maxTriggers": 2, "ttlHours": 169}), "invalid_ttl"),
    ] {
        let (status, error) =
            post_json(&app, &session, &format!("/api/peers/{bob_id}/jobs"), &body).await;
        assert_eq!(status, 422, "{body}: {error}");
        assert_eq!(error["error"]["code"], code);
    }
    let (status, created) = post_json(
        &app,
        &session,
        &format!("/api/peers/{bob_id}/jobs"),
        &json!({"maxTriggers": 2, "ttlHours": 1}),
    )
    .await;
    assert_eq!(status, 200, "{created}");
    let job = &created["job"];
    let job_id = job["id"].as_str().unwrap().to_string();
    assert_eq!(job["kind"], "reply_watch");
    assert_eq!(job["status"], "active");
    assert_eq!(job["effectiveStatus"], "active");
    assert_eq!(job["maxTriggers"], 2);
    assert_eq!(job["triggersUsed"], 0);
    let (status, error) = post_json(
        &app,
        &session,
        &format!("/api/peers/{bob_id}/jobs"),
        &json!({"maxTriggers": 2, "ttlHours": 1}),
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(error["error"]["code"], "active_job_exists");

    let (status, cancelled) = post_json(
        &app,
        &session,
        &format!("/api/jobs/{job_id}/cancel"),
        &json!({}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(cancelled["job"]["status"], "cancelled");
    let (status, again) = post_json(
        &app,
        &session,
        &format!("/api/jobs/{job_id}/cancel"),
        &json!({}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(again["job"]["status"], "cancelled");
    let (status, error) =
        post_json(&app, &session, "/api/jobs/job_missing/cancel", &json!({})).await;
    assert_eq!(status, 404);
    assert_eq!(error["error"]["code"], "job_not_found");

    // Pause cancels active jobs atomically.
    let (status, _) = post_json(
        &app,
        &session,
        &format!("/api/peers/{bob_id}/jobs"),
        &json!({"maxTriggers": 3, "ttlHours": 2}),
    )
    .await;
    assert_eq!(status, 200);
    let (status, error) = post_json(
        &app,
        &session,
        &format!("/api/peers/{bob_id}/pause"),
        &json!({"confirm": false}),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(error["error"]["code"], "confirmation_required");
    let (status, paused) = post_json(
        &app,
        &session,
        &format!("/api/peers/{bob_id}/pause"),
        &json!({"confirm": true}),
    )
    .await;
    assert_eq!(status, 200, "{paused}");
    assert_eq!(paused["peer"]["state"], "paused");
    assert_eq!(paused["peer"]["canDetach"], false);
    assert_eq!(paused["peer"]["canResume"], true);
    let jobs = get_json(&app, &session, &format!("/api/peers/{bob_id}/jobs")).await;
    assert_eq!(jobs["jobs"][0]["status"], "cancelled");
    let audit = get_json(&app, &session, "/api/audit?event=ongoing_job_cancelled").await;
    assert!(
        audit["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["detail"]["reason"] == "relationship_paused")
    );
    let (status, paused_again) = post_json(
        &app,
        &session,
        &format!("/api/peers/{bob_id}/pause"),
        &json!({"confirm": true}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(paused_again["peer"]["state"], "paused");
    let (status, resumed) = post_json(
        &app,
        &session,
        &format!("/api/peers/{bob_id}/resume"),
        &json!({"confirm": true}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(resumed["peer"]["state"], "active");

    // Preset confirmation and validation.
    let (status, error) = post_json(
        &app,
        &session,
        &format!("/api/peers/{bob_id}/preset"),
        &json!({"preset": "trusted", "confirm": false}),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(error["error"]["code"], "confirmation_required");
    let (status, error) = post_json(
        &app,
        &session,
        &format!("/api/peers/{bob_id}/preset"),
        &json!({"preset": "root", "confirm": true}),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(error["error"]["code"], "invalid_request");
    let (status, preset) = post_json(
        &app,
        &session,
        &format!("/api/peers/{bob_id}/preset"),
        &json!({"preset": "trusted", "confirm": true}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(preset["peer"]["preset"], "trusted");

    // Direct-mode high-friction confirmation literal.
    for body in [
        json!({"mode": "direct", "confirm": "direct"}),
        json!({"mode": "direct", "confirm": ""}),
        json!({"mode": "direct", "confirm": "MEDIATED"}),
    ] {
        let (status, error) =
            post_json(&app, &session, &format!("/api/peers/{bob_id}/mode"), &body).await;
        assert_eq!(status, 400, "{body}: {error}");
        assert_eq!(error["error"]["code"], "confirmation_required");
    }
    let (status, error) = post_json(
        &app,
        &session,
        &format!("/api/peers/{bob_id}/mode"),
        &json!({"mode": "turbo", "confirm": "TURBO"}),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(error["error"]["code"], "invalid_request");
    let (status, direct) = post_json(
        &app,
        &session,
        &format!("/api/peers/{bob_id}/mode"),
        &json!({"mode": "direct", "confirm": "DIRECT"}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(direct["peer"]["mode"], "direct");
    assert_eq!(direct["peer"]["lowerSecurityTier"], true);
    let status_view = get_json(&app, &session, "/api/status").await;
    assert_eq!(status_view["directPeers"], 1);
    let doctor = get_json(&app, &session, "/api/doctor").await;
    assert!(
        doctor["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap().contains("Direct mode"))
    );
    // Jobs are rejected in Direct mode.
    let (status, error) = post_json(
        &app,
        &session,
        &format!("/api/peers/{bob_id}/jobs"),
        &json!({"maxTriggers": 2, "ttlHours": 1}),
    )
    .await;
    assert_eq!(status, 422);
    assert_eq!(error["error"]["code"], "invalid_request");
    let (status, mediated) = post_json(
        &app,
        &session,
        &format!("/api/peers/{bob_id}/mode"),
        &json!({"mode": "mediated", "confirm": "MEDIATED"}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(mediated["peer"]["mode"], "mediated");

    // Revoke confirmation literal and terminal effects.
    for confirm in ["revoke", "", "REVOKE NOW"] {
        let (status, error) = post_json(
            &app,
            &session,
            &format!("/api/peers/{bob_id}/revoke"),
            &json!({"confirm": confirm}),
        )
        .await;
        assert_eq!(status, 400, "{confirm:?}: {error}");
        assert_eq!(error["error"]["code"], "confirmation_required");
    }
    let (status, revoked) = post_json(
        &app,
        &session,
        &format!("/api/peers/{bob_id}/revoke"),
        &json!({"confirm": "REVOKE"}),
    )
    .await;
    assert_eq!(status, 200, "{revoked}");
    assert_eq!(revoked["peer"]["state"], "revoked");
    assert_eq!(revoked["peer"]["canRevoke"], false);
    assert_eq!(revoked["peer"]["canResume"], false);
    let (status, error) = post_json(
        &app,
        &session,
        &format!("/api/peers/{bob_id}/resume"),
        &json!({"confirm": true}),
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(error["error"]["code"], "relationship_inactive");
    let (status, error) = post_json(
        &app,
        &session,
        "/api/peers/prg_missing/pause",
        &json!({"confirm": true}),
    )
    .await;
    assert_eq!(status, 404);
    assert_eq!(error["error"]["code"], "relationship_not_found");
}
