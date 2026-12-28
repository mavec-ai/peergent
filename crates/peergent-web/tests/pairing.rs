mod support;

use std::time::Duration;

use peergent::{SubmitOutcome, util::now_ms};
use peergent_core::{Part, RelationshipMode};
use serde_json::{Value, json};
use support::{Session, TestApp};

async fn post_json(app: &TestApp, session: &Session, path: &str, body: &Value) -> (u16, Value) {
    let response = app
        .send(app.authed_req(session, "POST", path).body_json(body))
        .await;
    let code = response.status;
    let value = response.json();
    (code, value)
}

async fn get_json(app: &TestApp, session: &Session, path: &str) -> Value {
    let response = app
        .send(app.authed_req(session, "GET", path).content_type(None))
        .await;
    assert_eq!(response.status, 200, "GET {path}: {}", response.body_text());
    response.json()
}

async fn get_session(app: &TestApp, session: &Session, id: &str) -> Value {
    get_json(app, session, &format!("/api/pairing/sessions/{id}")).await["session"].clone()
}

async fn wait_session_state(
    app: &TestApp,
    session: &Session,
    id: &str,
    states: &[&str],
    timeout_ms: u64,
) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        let view = get_session(app, session, id).await;
        if let Some(state) = view["state"].as_str()
            && states.contains(&state)
        {
            return view;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("timed out waiting for pairing state {states:?}; last={view}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_until<F, Fut>(what: &str, timeout_ms: u64, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        if check().await {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("timed out waiting for {what}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn start_host(app: &TestApp, session: &Session, body: Value) -> Value {
    let (status, value) = post_json(app, session, "/api/pairing/host", &body).await;
    assert_eq!(status, 201, "host start failed: {value}");
    value["session"].clone()
}

async fn start_join(app: &TestApp, session: &Session, invite: &str) -> (u16, Value) {
    post_json(
        app,
        session,
        "/api/pairing/join",
        &json!({"invite": invite}),
    )
    .await
}

struct PairedApps {
    alice: TestApp,
    bob: TestApp,
    alice_session: Session,
    bob_session: Session,
    alice_peer_id: String,
    bob_peer_id: String,
}

async fn pair_apps_with(mutate: impl Fn(&mut peergent_web::WebOptions)) -> PairedApps {
    let alice = TestApp::start_with(&mutate).await;
    let bob = TestApp::start_named_with("Bob", &mutate).await;
    let alice_session = alice.bootstrap().await;
    let bob_session = bob.bootstrap().await;
    pair_existing(&alice, &alice_session, &bob, &bob_session).await;
    PairedApps {
        alice_peer_id: bob.daemon.agent_id().to_string(),
        bob_peer_id: alice.daemon.agent_id().to_string(),
        alice,
        bob,
        alice_session,
        bob_session,
    }
}

async fn pair_existing(
    alice: &TestApp,
    alice_session: &Session,
    bob: &TestApp,
    bob_session: &Session,
) {
    let host = start_host(alice, alice_session, json!({})).await;
    assert_eq!(host["state"], "waiting");
    let host_id = host["sessionId"].as_str().unwrap().to_string();
    let invite = host["inviteLink"].as_str().unwrap().to_string();
    let (status, joined) = start_join(bob, bob_session, &invite).await;
    assert_eq!(status, 201, "join start failed: {joined}");
    let join_id = joined["session"]["sessionId"].as_str().unwrap().to_string();

    // Protocol order: the joiner sees the SAS prompt first; after the joiner
    // confirms, the host receives PairingConfirm and sees its own prompt.
    wait_session_state(
        bob,
        bob_session,
        &join_id,
        &["awaiting_confirmation"],
        5_000,
    )
    .await;
    let (bob_accept, _) = post_json(
        bob,
        bob_session,
        &format!("/api/pairing/sessions/{join_id}/decision"),
        &json!({"accept": true}),
    )
    .await;
    assert_eq!(bob_accept, 200);
    wait_session_state(
        alice,
        alice_session,
        &host_id,
        &["awaiting_confirmation"],
        5_000,
    )
    .await;
    let (alice_accept, _) = post_json(
        alice,
        alice_session,
        &format!("/api/pairing/sessions/{host_id}/decision"),
        &json!({"accept": true}),
    )
    .await;
    assert_eq!(alice_accept, 200);
    wait_session_state(alice, alice_session, &host_id, &["paired"], 5_000).await;
    wait_session_state(bob, bob_session, &join_id, &["paired"], 5_000).await;
}

fn free_loopback_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn web_pairing_requires_both_confirmations_and_serves_inbound() {
    let alice = TestApp::start().await;
    let bob = TestApp::start_named("Bob").await;
    let sa = alice.bootstrap().await;
    let sb = bob.bootstrap().await;

    let host = start_host(&alice, &sa, json!({})).await;
    assert_eq!(host["role"], "host");
    assert_eq!(host["state"], "waiting");
    let host_id = host["sessionId"].as_str().unwrap().to_string();
    let invite = host["inviteLink"].as_str().unwrap().to_string();
    assert!(invite.starts_with("peergent://pair#"));
    assert!(host["expiresAtMs"].as_u64().unwrap() > now_ms());
    assert!(host["prompt"].is_null());
    assert!(host["peer"].is_null());
    assert_eq!(host["error"], Value::Null);
    let sessions = get_json(&alice, &sa, "/api/pairing/sessions").await;
    assert_eq!(sessions["sessions"].as_array().unwrap().len(), 1);
    let bob_sessions = get_json(&bob, &sb, "/api/pairing/sessions").await;
    assert_eq!(bob_sessions["sessions"].as_array().unwrap().len(), 0);

    let (status, joined) = start_join(&bob, &sb, &invite).await;
    assert_eq!(status, 201, "join failed: {joined}");
    let join = &joined["session"];
    assert_eq!(join["role"], "join");
    assert!(join["inviteLink"].is_null());
    let join_id = join["sessionId"].as_str().unwrap().to_string();

    // Joiner sees the SAS prompt first; host stays waiting until joiner confirms.
    let join_prompt_view =
        wait_session_state(&bob, &sb, &join_id, &["awaiting_confirmation"], 5_000).await;
    let host_waiting = get_session(&alice, &sa, &host_id).await;
    assert_eq!(host_waiting["state"], "waiting");
    assert!(host_waiting["prompt"].is_null());

    // No relationship or listener exists before both humans confirm.
    let alice_peers = get_json(&alice, &sa, "/api/peers").await;
    let bob_peers = get_json(&bob, &sb, "/api/peers").await;
    assert_eq!(alice_peers["peers"].as_array().unwrap().len(), 0);
    assert_eq!(bob_peers["peers"].as_array().unwrap().len(), 0);
    let alice_status = get_json(&alice, &sa, "/api/status").await;
    assert_eq!(
        alice_status["inboundListeners"].as_array().unwrap().len(),
        0
    );

    // Joiner accepts first: still no relationship until host confirms.
    let (code, joined_accept) = post_json(
        &bob,
        &sb,
        &format!("/api/pairing/sessions/{join_id}/decision"),
        &json!({"accept": true}),
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(joined_accept["session"]["state"], "pairing");
    let host_prompt_view =
        wait_session_state(&alice, &sa, &host_id, &["awaiting_confirmation"], 5_000).await;
    let host_prompt = &host_prompt_view["prompt"];
    let join_prompt = &join_prompt_view["prompt"];
    assert_eq!(
        host_prompt["sas"]["digits"], join_prompt["sas"]["digits"],
        "both sides must see the same SAS"
    );
    assert_eq!(host_prompt["sas"]["words"], join_prompt["sas"]["words"]);
    assert_eq!(host_prompt["sas"]["display"], join_prompt["sas"]["display"]);
    assert_eq!(host_prompt["sas"]["digits"].as_str().unwrap().len(), 6);
    assert_eq!(host_prompt["sas"]["words"].as_array().unwrap().len(), 2);
    assert_eq!(host_prompt["peer"]["displayName"], "Bob");
    assert_eq!(host_prompt["peer"]["agentId"], bob.daemon.agent_id());
    assert_eq!(join_prompt["peer"]["displayName"], "Alice");
    assert_eq!(join_prompt["peer"]["agentId"], alice.daemon.agent_id());
    assert!(
        host_prompt["peer"]["mlDsaFingerprint"]
            .as_str()
            .unwrap()
            .len()
            > 10
    );
    assert!(host_prompt["replacement"].is_null());
    assert!(join_prompt["replacement"].is_null());
    let bob_peers = get_json(&bob, &sb, "/api/peers").await;
    assert_eq!(bob_peers["peers"].as_array().unwrap().len(), 0);

    let (code, host_accept) = post_json(
        &alice,
        &sa,
        &format!("/api/pairing/sessions/{host_id}/decision"),
        &json!({"accept": true}),
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(host_accept["session"]["state"], "pairing");
    let host_paired = wait_session_state(&alice, &sa, &host_id, &["paired"], 5_000).await;
    let join_paired = wait_session_state(&bob, &sb, &join_id, &["paired"], 5_000).await;
    assert_eq!(host_paired["peer"]["agentId"], bob.daemon.agent_id());
    assert_eq!(join_paired["peer"]["agentId"], alice.daemon.agent_id());
    assert!(
        !host_paired["inboundEndpoints"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(
        !join_paired["inboundEndpoints"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(host_paired["inviteLink"].is_null());
    assert!(host_paired["prompt"].is_null());
    assert_eq!(host_paired["error"], Value::Null);

    let alice_peers = get_json(&alice, &sa, "/api/peers").await;
    let alice_peer = &alice_peers["peers"][0];
    assert_eq!(alice_peer["agentId"], bob.daemon.agent_id());
    assert_eq!(alice_peer["state"], "active");
    assert_eq!(alice_peer["inboundListenerActive"], true);
    let bob_peers = get_json(&bob, &sb, "/api/peers").await;
    assert_eq!(bob_peers["peers"][0]["inboundListenerActive"], true);
    let alice_status = get_json(&alice, &sa, "/api/status").await;
    assert_eq!(
        alice_status["inboundListeners"].as_array().unwrap().len(),
        1
    );
    assert_eq!(
        alice_status["inboundListeners"][0]["peerAgentId"],
        bob.daemon.agent_id()
    );

    // Already-paired session refuses cancel with 409.
    let (code, cancel_paired) = post_json(
        &alice,
        &sa,
        &format!("/api/pairing/sessions/{host_id}/cancel"),
        &json!({}),
    )
    .await;
    assert_eq!(code, 409);
    assert_eq!(cancel_paired["error"]["code"], "pairing_already_paired");

    // Both web listeners actually serve inbound messages over the paired TLS/Noise
    // transport (paired worker threads keep their listeners alive).
    alice
        .daemon
        .set_mode(bob.daemon.agent_id(), RelationshipMode::Direct, now_ms())
        .unwrap();
    bob.daemon
        .set_mode(alice.daemon.agent_id(), RelationshipMode::Direct, now_ms())
        .unwrap();
    let sent = bob
        .daemon
        .submit_draft(
            alice.daemon.agent_id(),
            vec![Part::Text {
                text: "hello through the paired web listener".to_string(),
            }],
            "test",
            now_ms(),
        )
        .await
        .unwrap();
    assert!(matches!(sent, SubmitOutcome::Sent { .. }));
    wait_until("inbound message to be stored on Alice", 3_000, || async {
        let messages = get_json(
            &alice,
            &sa,
            &format!("/api/peers/{}/messages", bob.daemon.agent_id()),
        )
        .await;
        messages["messages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|message| {
                message["direction"] == "inbound"
                    && message["parts"][0]["text"] == "hello through the paired web listener"
            })
    })
    .await;
    let bob_messages = get_json(
        &bob,
        &sb,
        &format!("/api/peers/{}/messages", alice.daemon.agent_id()),
    )
    .await;
    assert!(
        bob_messages["messages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|message| message["direction"] == "outbound")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pairing_validation_cap_cancel_releases_port_and_setup_failure() {
    let app = TestApp::start_with(|options| {
        options.pairing_max_active = 1;
        options.pairing_housekeeping_ms = 20;
    })
    .await;
    let session = app.bootstrap().await;

    // Setup failures return 422 pairing_setup_failed and retain no session.
    let (status, err) = post_json(
        &app,
        &session,
        "/api/pairing/host",
        &json!({"listen": "0.0.0.0:0"}),
    )
    .await;
    assert_eq!(status, 422);
    assert_eq!(err["error"]["code"], "pairing_setup_failed");
    let sessions = get_json(&app, &session, "/api/pairing/sessions").await;
    assert_eq!(sessions["sessions"].as_array().unwrap().len(), 0);

    for body in [
        json!({"displayName": "   "}),
        json!({"displayName": "a\nb"}),
        json!({"ttlHours": 0}),
        json!({"ttlHours": 169}),
    ] {
        let (status, err) = post_json(&app, &session, "/api/pairing/host", &body).await;
        assert_eq!(status, 400, "{body}: {err}");
        assert_eq!(err["error"]["code"], "invalid_request");
    }
    let (status, err) = post_json(
        &app,
        &session,
        "/api/pairing/host",
        &json!({"listen": "bad address"}),
    )
    .await;
    assert_eq!(status, 422);
    assert_eq!(err["error"]["code"], "pairing_setup_failed");

    // Invalid join inputs fail synchronously with 422 invalid_invite.
    for invite in ["", "   ", "peergent://pair#bad code", "abc\ndef"] {
        let (status, err) = start_join(&app, &session, invite).await;
        assert_eq!(status, 422, "{invite:?}: {err}");
        assert_eq!(err["error"]["code"], "invalid_invite");
    }
    let huge = "a".repeat(34 * 1024);
    let (status, err) = start_join(&app, &session, &huge).await;
    assert_eq!(status, 422);
    assert_eq!(err["error"]["code"], "invalid_invite");
    // Oversized HTTP body (>128 KiB pairing join limit) is a 413 envelope.
    let over_body = format!("{{\"invite\":\"{}\"}}", "a".repeat(140 * 1024));
    let response = app
        .send(
            app.authed_req(&session, "POST", "/api/pairing/join")
                .body_raw(over_body),
        )
        .await;
    assert_eq!(response.status, 413);
    assert_eq!(response.error_code(), "payload_too_large");

    // Start host on a concrete free loopback port so we can prove cancellation
    // releases the listener.
    let port = free_loopback_port();
    let host = start_host(
        &app,
        &session,
        json!({"listen": format!("127.0.0.1:{port}"), "ttlHours": 1}),
    )
    .await;
    assert_eq!(host["state"], "waiting");
    let host_id = host["sessionId"].as_str().unwrap().to_string();
    let invite = host["inviteLink"].as_str().unwrap().to_string();
    assert!(invite.starts_with("peergent://pair#"));
    assert!(host["expiresAtMs"].as_u64().unwrap() > now_ms());
    tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .expect("listener should be up")
    .expect("connect listener");

    // Active session cap=1 rejects another host with 429 pairing_limit.
    let (status, capped) = post_json(&app, &session, "/api/pairing/host", &json!({})).await;
    assert_eq!(status, 429);
    assert_eq!(capped["error"]["code"], "pairing_limit");

    // Decision before awaiting_confirmation is a 409 state error.
    let (status, bad_decision) = post_json(
        &app,
        &session,
        &format!("/api/pairing/sessions/{host_id}/decision"),
        &json!({"accept": true}),
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(
        bad_decision["error"]["code"],
        "pairing_not_awaiting_confirmation"
    );

    // Cancel closes the listener (port released), clears secrets, is idempotent,
    // and frees the active cap.
    let (status, cancelled) = post_json(
        &app,
        &session,
        &format!("/api/pairing/sessions/{host_id}/cancel"),
        &json!({}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(cancelled["session"]["state"], "cancelled");
    assert!(cancelled["session"]["inviteLink"].is_null());
    assert!(cancelled["session"]["prompt"].is_null());
    wait_until("pairing port release", 2_000, || async {
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_err()
    })
    .await;
    let (status, again) = post_json(
        &app,
        &session,
        &format!("/api/pairing/sessions/{host_id}/cancel"),
        &json!({}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(again["session"]["state"], "cancelled");

    // Cap is free after cancel.
    let host2 = start_host(&app, &session, json!({"ttlHours": 1})).await;
    assert_eq!(host2["state"], "waiting");
    let host2_id = host2["sessionId"].as_str().unwrap().to_string();
    let (status, _) = post_json(
        &app,
        &session,
        &format!("/api/pairing/sessions/{host2_id}/cancel"),
        &json!({}),
    )
    .await;
    assert_eq!(status, 200);

    // Unknown session id -> 404.
    let missing = app
        .send(
            app.authed_req(&session, "GET", "/api/pairing/sessions/nope")
                .content_type(None),
        )
        .await;
    assert_eq!(missing.status, 404);
    assert_eq!(missing.error_code(), "pairing_session_not_found");
    let (status, missing_post) = post_json(
        &app,
        &session,
        "/api/pairing/sessions/nope/decision",
        &json!({"accept": true}),
    )
    .await;
    assert_eq!(status, 404);
    assert_eq!(missing_post["error"]["code"], "pairing_session_not_found");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pairing_reject_cancel_during_prompt_and_decision_race() {
    let alice = TestApp::start().await;
    let bob = TestApp::start().await;
    let sa = alice.bootstrap().await;
    let sb = bob.bootstrap().await;

    // --- Join-side decline -> rejected, no relationship. ---
    let host = start_host(&alice, &sa, json!({})).await;
    let host_id = host["sessionId"].as_str().unwrap().to_string();
    let invite = host["inviteLink"].as_str().unwrap().to_string();
    let (_, joined) = start_join(&bob, &sb, &invite).await;
    let join_id = joined["session"]["sessionId"].as_str().unwrap().to_string();
    wait_session_state(&bob, &sb, &join_id, &["awaiting_confirmation"], 5_000).await;
    assert_eq!(get_session(&alice, &sa, &host_id).await["state"], "waiting");

    let (status, rejected) = post_json(
        &bob,
        &sb,
        &format!("/api/pairing/sessions/{join_id}/decision"),
        &json!({"accept": false}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(rejected["session"]["state"], "rejected");
    assert!(rejected["session"]["prompt"].is_null());
    assert!(rejected["session"]["inviteLink"].is_null());
    // Rejected terminal cancel is idempotent.
    let (status, idempotent) = post_json(
        &bob,
        &sb,
        &format!("/api/pairing/sessions/{join_id}/cancel"),
        &json!({}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(idempotent["session"]["state"], "rejected");
    // The host learns of the rejection (or is still waiting); cancel is safe either way.
    let (status, host_cancelled) = post_json(
        &alice,
        &sa,
        &format!("/api/pairing/sessions/{host_id}/cancel"),
        &json!({}),
    )
    .await;
    assert_eq!(status, 200);
    assert!(
        matches!(
            host_cancelled["session"]["state"].as_str(),
            Some("cancelled" | "rejected")
        ),
        "unexpected host state: {host_cancelled}"
    );
    let peers = get_json(&alice, &sa, "/api/peers").await;
    assert_eq!(peers["peers"].as_array().unwrap().len(), 0);

    // --- Cancel the host during the confirmation prompt. ---
    let host = start_host(&alice, &sa, json!({})).await;
    let host_id = host["sessionId"].as_str().unwrap().to_string();
    let invite = host["inviteLink"].as_str().unwrap().to_string();
    let (_, joined) = start_join(&bob, &sb, &invite).await;
    let join_id = joined["session"]["sessionId"].as_str().unwrap().to_string();
    wait_session_state(&bob, &sb, &join_id, &["awaiting_confirmation"], 5_000).await;
    let (status, _) = post_json(
        &bob,
        &sb,
        &format!("/api/pairing/sessions/{join_id}/decision"),
        &json!({"accept": true}),
    )
    .await;
    assert_eq!(status, 200);
    let host_prompt =
        wait_session_state(&alice, &sa, &host_id, &["awaiting_confirmation"], 5_000).await;
    assert!(host_prompt["prompt"].is_object());
    let (status, cancelled) = post_json(
        &alice,
        &sa,
        &format!("/api/pairing/sessions/{host_id}/cancel"),
        &json!({}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(cancelled["session"]["state"], "cancelled");
    assert!(cancelled["session"]["prompt"].is_null());
    assert!(cancelled["session"]["inviteLink"].is_null());
    let peers = get_json(&alice, &sa, "/api/peers").await;
    assert_eq!(peers["peers"].as_array().unwrap().len(), 0);

    // Fresh session for decision-vs-cancel race.
    let host = start_host(&alice, &sa, json!({})).await;
    let host_id = host["sessionId"].as_str().unwrap().to_string();
    let invite = host["inviteLink"].as_str().unwrap().to_string();
    let (_, joined) = start_join(&bob, &sb, &invite).await;
    let join_id = joined["session"]["sessionId"].as_str().unwrap().to_string();
    wait_session_state(&bob, &sb, &join_id, &["awaiting_confirmation"], 5_000).await;
    // Bob accepts first so the host accept can complete pairing immediately.
    let (status, _) = post_json(
        &bob,
        &sb,
        &format!("/api/pairing/sessions/{join_id}/decision"),
        &json!({"accept": true}),
    )
    .await;
    assert_eq!(status, 200);
    wait_session_state(&alice, &sa, &host_id, &["awaiting_confirmation"], 5_000).await;

    let decision_req = alice
        .authed_req(
            &sa,
            "POST",
            &format!("/api/pairing/sessions/{host_id}/decision"),
        )
        .body_json(&json!({"accept": true}));
    let cancel_req = alice
        .authed_req(
            &sa,
            "POST",
            &format!("/api/pairing/sessions/{host_id}/cancel"),
        )
        .body_json(&json!({}));
    let (decision_response, cancel_response) =
        tokio::join!(alice.send(decision_req), alice.send(cancel_req));
    let winner = if decision_response.status == 200 {
        assert_eq!(
            cancel_response.status,
            409,
            "{}",
            cancel_response.body_text()
        );
        let code = cancel_response.error_code();
        assert!(
            code == "pairing_in_progress" || code == "pairing_already_paired",
            "unexpected cancel loser code {code}"
        );
        "decision"
    } else {
        assert_eq!(
            cancel_response.status,
            200,
            "{}",
            cancel_response.body_text()
        );
        assert_eq!(decision_response.status, 409);
        assert_eq!(
            decision_response.error_code(),
            "pairing_not_awaiting_confirmation"
        );
        "cancel"
    };
    if winner == "decision" {
        wait_session_state(&alice, &sa, &host_id, &["paired"], 5_000).await;
        wait_session_state(&bob, &sb, &join_id, &["paired"], 5_000).await;
        let (status, already) = post_json(
            &alice,
            &sa,
            &format!("/api/pairing/sessions/{host_id}/cancel"),
            &json!({}),
        )
        .await;
        assert_eq!(status, 409);
        assert_eq!(already["error"]["code"], "pairing_already_paired");
    } else {
        assert_eq!(cancel_response.json()["session"]["state"], "cancelled");
        let peers = get_json(&alice, &sa, "/api/peers").await;
        assert_eq!(peers["peers"].as_array().unwrap().len(), 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn paired_listener_survives_record_cleanup_and_revoke_repair_serves_inbound() {
    let paired = pair_apps_with(|options| {
        options.pairing_session_retention_ms = 30;
        options.pairing_housekeeping_ms = 20;
        options.event_poll_ms = 30;
    })
    .await;
    let PairedApps {
        alice,
        bob,
        alice_session,
        bob_session,
        alice_peer_id,
        bob_peer_id,
    } = paired;

    // Wait for both paired session records to be cleaned up; listeners persist.
    wait_until("paired session records cleaned up", 3_000, || async {
        let a = get_json(&alice, &alice_session, "/api/pairing/sessions").await;
        let b = get_json(&bob, &bob_session, "/api/pairing/sessions").await;
        a["sessions"].as_array().unwrap().is_empty() && b["sessions"].as_array().unwrap().is_empty()
    })
    .await;
    let alice_peers = get_json(&alice, &alice_session, "/api/peers").await;
    assert_eq!(alice_peers["peers"][0]["inboundListenerActive"], true);
    let alice_status = get_json(&alice, &alice_session, "/api/status").await;
    assert_eq!(
        alice_status["inboundListeners"].as_array().unwrap().len(),
        1
    );

    // Listener still accepts messages after the UI record is gone.
    alice
        .daemon
        .set_mode(&alice_peer_id, RelationshipMode::Direct, now_ms())
        .unwrap();
    bob.daemon
        .set_mode(&bob_peer_id, RelationshipMode::Direct, now_ms())
        .unwrap();
    let sent = bob
        .daemon
        .submit_draft(
            &bob_peer_id,
            vec![Part::Text {
                text: "after record cleanup".to_string(),
            }],
            "test",
            now_ms(),
        )
        .await
        .unwrap();
    assert!(matches!(sent, SubmitOutcome::Sent { .. }));
    let messages = get_json(
        &alice,
        &alice_session,
        &format!("/api/peers/{alice_peer_id}/messages"),
    )
    .await;
    assert_eq!(messages["messages"].as_array().unwrap().len(), 1);

    // Revoking stops the superseded listener via housekeeping reconciliation.
    alice.daemon.revoke(&alice_peer_id, now_ms()).unwrap();
    wait_until("old listener removed after revoke", 3_000, || async {
        let status = get_json(&alice, &alice_session, "/api/status").await;
        status["inboundListeners"].as_array().unwrap().is_empty()
    })
    .await;
    let alice_peers = get_json(&alice, &alice_session, "/api/peers").await;
    assert_eq!(alice_peers["peers"][0]["state"], "revoked");
    assert_eq!(alice_peers["peers"][0]["inboundListenerActive"], false);

    // Re-pair through the web UI: new listener serves inbound messages.
    pair_existing(&alice, &alice_session, &bob, &bob_session).await;
    let alice_peers = get_json(&alice, &alice_session, "/api/peers").await;
    assert_eq!(alice_peers["peers"][0]["state"], "active");
    assert_eq!(alice_peers["peers"][0]["inboundListenerActive"], true);
    let bob_peers = get_json(&bob, &bob_session, "/api/peers").await;
    assert_eq!(bob_peers["peers"][0]["inboundListenerActive"], true);
    alice
        .daemon
        .set_mode(&alice_peer_id, RelationshipMode::Direct, now_ms())
        .unwrap();
    bob.daemon
        .set_mode(&bob_peer_id, RelationshipMode::Direct, now_ms())
        .unwrap();
    let sent = alice
        .daemon
        .submit_draft(
            &alice_peer_id,
            vec![Part::Text {
                text: "new pairing listener works".to_string(),
            }],
            "test",
            now_ms(),
        )
        .await
        .unwrap();
    assert!(matches!(sent, SubmitOutcome::Sent { .. }));
    wait_until("new listener stores inbound on Bob", 3_000, || async {
        let messages = get_json(
            &bob,
            &bob_session,
            &format!("/api/peers/{bob_peer_id}/messages"),
        )
        .await;
        messages["messages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|message| {
                message["direction"] == "inbound"
                    && message["parts"][0]["text"] == "new pairing listener works"
            })
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pairing_self_and_invalid_invites_fail_with_fixed_codes() {
    let app = TestApp::start_with(|options| {
        options.pairing_housekeeping_ms = 20;
    })
    .await;
    let session = app.bootstrap().await;

    // Own invite fails in the worker with self_invite and creates no relationship.
    let host = start_host(&app, &session, json!({})).await;
    let host_id = host["sessionId"].as_str().unwrap().to_string();
    let invite = host["inviteLink"].as_str().unwrap().to_string();
    let (status, joined) = start_join(&app, &session, &invite).await;
    assert_eq!(status, 201);
    let join_id = joined["session"]["sessionId"].as_str().unwrap().to_string();
    let failed = wait_session_state(&app, &session, &join_id, &["failed"], 5_000).await;
    assert_eq!(failed["error"]["code"], "self_invite");
    assert!(failed["error"]["message"].as_str().unwrap().len() < 200);
    let peers = get_json(&app, &session, "/api/peers").await;
    assert_eq!(peers["peers"].as_array().unwrap().len(), 0);
    let (status, _) = post_json(
        &app,
        &session,
        &format!("/api/pairing/sessions/{host_id}/cancel"),
        &json!({}),
    )
    .await;
    assert_eq!(status, 200);

    // Structurally invalid invite code fails in the worker (not a 500).
    let (status, joined) = start_join(&app, &session, "peergent://pair#not-a-valid-invite").await;
    assert_eq!(status, 201);
    let join_id = joined["session"]["sessionId"].as_str().unwrap().to_string();
    let failed = wait_session_state(&app, &session, &join_id, &["failed"], 5_000).await;
    assert_eq!(failed["error"]["code"], "invalid_invite");
    assert_eq!(failed["peer"], Value::Null);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn join_expired_invite_fails_with_fixed_code_instead_of_expired_state() {
    let alice = TestApp::start().await;
    let bob = TestApp::start_named("Bob").await;
    let sb = bob.bootstrap().await;

    // Create an invite that expires almost immediately, then let it expire before join.
    let host =
        peergent::PairingHost::start(&alice.daemon, "127.0.0.1:0", "Host", 150, now_ms(), false)
            .await
            .unwrap();
    let invite = format!("peergent://pair#{}", host.invite_code());
    tokio::time::sleep(Duration::from_millis(300)).await;

    let (status, joined) = start_join(&bob, &sb, &invite).await;
    assert_eq!(status, 201, "join start: {joined}");
    let join_id = joined["session"]["sessionId"].as_str().unwrap().to_string();
    let failed = wait_session_state(&bob, &sb, &join_id, &["failed"], 5_000).await;
    let code = failed["error"]["code"].as_str().unwrap();
    assert!(
        matches!(code, "invite_expired" | "invite_unavailable"),
        "unexpected join expiry error: {failed}"
    );
    assert_eq!(failed["peer"], Value::Null);
    assert!(failed["inviteLink"].is_null());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn external_revoke_reconciles_listener_via_sse_poller_before_slow_housekeeping() {
    let paired = pair_apps_with(|options| {
        options.pairing_housekeeping_ms = 60_000;
        options.event_poll_ms = 30;
    })
    .await;
    let PairedApps {
        alice,
        alice_session,
        alice_peer_id,
        ..
    } = paired;
    wait_until("paired listener registered", 3_000, || async {
        let status = get_json(&alice, &alice_session, "/api/status").await;
        status["inboundListeners"].as_array().unwrap().len() == 1
    })
    .await;

    // Simulate an external CLI/serve revoke: no web mutation notify/housekeep call.
    alice.daemon.revoke(&alice_peer_id, now_ms()).unwrap();
    wait_until("poller reconciles revoked listener", 2_000, || async {
        let status = get_json(&alice, &alice_session, "/api/status").await;
        status["inboundListeners"].as_array().unwrap().is_empty()
    })
    .await;
    let peers = get_json(&alice, &alice_session, "/api/peers").await;
    assert_eq!(peers["peers"][0]["state"], "revoked");
    assert_eq!(peers["peers"][0]["inboundListenerActive"], false);
}
