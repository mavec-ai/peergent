mod support;

use std::{
    sync::{Arc, Mutex, mpsc},
    time::Duration,
};

use peergent::{
    Daemon, DaemonOptions, DepositResult, PairingHost, PostboxApi, PostboxError, PostboxRecord,
    SubmitOutcome, util::now_ms,
};
use peergent_core::{Part, UserMessageKind};
use serde_json::{Value, json};
use support::{Session, TestApp};
use tokio::{io::AsyncWriteExt, net::TcpStream};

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

async fn wait_state(
    app: &TestApp,
    session: &Session,
    id: &str,
    states: &[&str],
    timeout_ms: u64,
) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        let view =
            get_json(app, session, &format!("/api/pairing/sessions/{id}")).await["session"].clone();
        if let Some(state) = view["state"].as_str()
            && states.contains(&state)
        {
            return view;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("timed out waiting for {states:?}; last={view}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn pair_existing(
    alice: &TestApp,
    alice_session: &Session,
    bob: &TestApp,
    bob_session: &Session,
) {
    let (status, host) = post_json(alice, alice_session, "/api/pairing/host", &json!({})).await;
    assert_eq!(status, 201, "{host}");
    let host_id = host["session"]["sessionId"].as_str().unwrap().to_string();
    let invite = host["session"]["inviteLink"].as_str().unwrap().to_string();
    let response = bob
        .send(
            bob.authed_req(bob_session, "POST", "/api/pairing/join")
                .body_json(&json!({"invite": invite})),
        )
        .await;
    assert_eq!(response.status, 201, "{}", response.body_text());
    let join_id = response.json()["session"]["sessionId"]
        .as_str()
        .unwrap()
        .to_string();
    wait_state(
        bob,
        bob_session,
        &join_id,
        &["awaiting_confirmation"],
        5_000,
    )
    .await;
    let (status, _) = post_json(
        bob,
        bob_session,
        &format!("/api/pairing/sessions/{join_id}/decision"),
        &json!({"accept": true}),
    )
    .await;
    assert_eq!(status, 200);
    wait_state(
        alice,
        alice_session,
        &host_id,
        &["awaiting_confirmation"],
        5_000,
    )
    .await;
    let (status, _) = post_json(
        alice,
        alice_session,
        &format!("/api/pairing/sessions/{host_id}/decision"),
        &json!({"accept": true}),
    )
    .await;
    assert_eq!(status, 200);
    wait_state(alice, alice_session, &host_id, &["paired"], 5_000).await;
    wait_state(bob, bob_session, &join_id, &["paired"], 5_000).await;
}

async fn hold_draft(app: &TestApp, peer: &str, text: &str) -> (String, String) {
    match app
        .daemon
        .submit_draft(
            peer,
            vec![Part::Text {
                text: text.to_string(),
            }],
            "test",
            now_ms(),
        )
        .await
        .unwrap()
    {
        SubmitOutcome::Held { approval_id, .. } => {
            let approval = app.daemon.approval(&approval_id).unwrap().unwrap();
            (approval_id, approval.draft_hash)
        }
        other => panic!("expected held draft, got {other:?}"),
    }
}

async fn journal_len(app: &TestApp, session: &Session, peer: &str) -> usize {
    get_json(app, session, &format!("/api/peers/{peer}/user-messages")).await["messages"]
        .as_array()
        .unwrap()
        .len()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cited_approvals_promotion_deny_drop_and_scoping() {
    let alice = TestApp::start().await;
    let bob = TestApp::start_named("Bob").await;
    let sa = alice.bootstrap().await;
    let sb = bob.bootstrap().await;
    pair_existing(&alice, &sa, &bob, &sb).await;
    let bob_id = bob.daemon.agent_id().to_string();
    let alice_id = alice.daemon.agent_id().to_string();

    // --- Reply-mode approve: stale hash rejects before recording anything. ---
    let (appr1, hash1) = hold_draft(&alice, &bob_id, "Approval one body").await;
    let (status, stale) = post_json(
        &alice,
        &sa,
        &format!("/api/approvals/{appr1}/approve"),
        &json!({"expectedDraftHash": "sha256:wrong", "replyText": "Yes, approve and send it."}),
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(stale["error"]["code"], "approval_stale");
    assert_eq!(journal_len(&alice, &sa, &bob_id).await, 0);
    for body in [
        json!({"expectedDraftHash": hash1}),
        json!({"expectedDraftHash": hash1, "citationIds": []}),
        json!({"expectedDraftHash": hash1, "replyText": "Yes", "citationIds": ["umsg_x"]}),
    ] {
        let (status, error) = post_json(
            &alice,
            &sa,
            &format!("/api/approvals/{appr1}/approve"),
            &body,
        )
        .await;
        assert_eq!(status, 400, "{body}: {error}");
        assert_eq!(error["error"]["code"], "invalid_request");
    }
    assert_eq!(journal_len(&alice, &sa, &bob_id).await, 0);

    let (status, approved1) = post_json(
        &alice,
        &sa,
        &format!("/api/approvals/{appr1}/approve"),
        &json!({
            "expectedDraftHash": hash1,
            "replyText": "  Yes, approve and send it.  "
        }),
    )
    .await;
    assert_eq!(status, 200, "{approved1}");
    assert_eq!(approved1["outcome"]["status"], "sent");
    assert!(approved1["outcome"]["messageId"].is_string());
    assert_eq!(approved1["recordedMessage"]["kind"], "approval_reply");
    assert_eq!(
        approved1["recordedMessage"]["text"],
        "Yes, approve and send it."
    );
    assert_eq!(approved1["recordedMessage"]["replyToApprovalId"], appr1);
    let detail = get_json(&alice, &sa, &format!("/api/approvals/{appr1}")).await;
    assert_eq!(detail["approval"]["status"], "approved");
    assert!(detail["approval"]["blockedReason"].is_null());
    assert_eq!(
        get_json(&alice, &sa, "/api/approvals").await["approvals"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    // Peer actually received the exact held draft.
    let bob_messages = get_json(&bob, &sb, &format!("/api/peers/{alice_id}/messages")).await;
    assert!(
        bob_messages["messages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["direction"] == "inbound" && m["parts"][0]["text"] == "Approval one body")
    );
    // Audit approval_approved carries daemon-verified citation details.
    let audit = get_json(&alice, &sa, "/api/audit?event=approval_approved").await;
    let last = audit["entries"].as_array().unwrap().last().unwrap();
    assert_eq!(last["detail"]["approval_id"], appr1);
    assert_eq!(
        last["detail"]["citations"][0]["message_id"],
        approved1["recordedMessage"]["id"]
    );
    assert!(
        last["detail"]["citations"][0]["quote_hash"]
            .as_str()
            .unwrap()
            .starts_with("sha256:")
    );

    // --- Citation-mode approve with an existing local human message. ---
    let citation_msg = alice
        .daemon
        .record_user_message(
            &bob_id,
            "Yes, I approve sending that.",
            UserMessageKind::ChatMessage,
            None,
            None,
            now_ms(),
        )
        .unwrap();
    let (appr2, hash2) = hold_draft(&alice, &bob_id, "Approval two body").await;
    let (status, approved2) = post_json(
        &alice,
        &sa,
        &format!("/api/approvals/{appr2}/approve"),
        &json!({"expectedDraftHash": hash2, "citationIds": [citation_msg.id]}),
    )
    .await;
    assert_eq!(status, 200, "{approved2}");
    assert_eq!(approved2["outcome"]["status"], "sent");
    assert!(approved2["recordedMessage"].is_null());
    assert_eq!(
        get_json(&alice, &sa, &format!("/api/approvals/{appr2}")).await["approval"]["status"],
        "approved"
    );
    let bob_messages = get_json(&bob, &sb, &format!("/api/peers/{alice_id}/messages")).await;
    assert!(
        bob_messages["messages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["direction"] == "inbound" && m["parts"][0]["text"] == "Approval two body")
    );
    let audit = get_json(&alice, &sa, "/api/audit?event=approval_approved").await;
    let last = audit["entries"].as_array().unwrap().last().unwrap();
    assert_eq!(
        last["detail"]["citations"][0]["message_id"],
        citation_msg.id
    );

    // --- Citation without an affirmative cue fails closed and audits. ---
    let bad_cue = alice
        .daemon
        .record_user_message(
            &bob_id,
            "hello there",
            UserMessageKind::ChatMessage,
            None,
            None,
            now_ms(),
        )
        .unwrap();
    let (appr3, hash3) = hold_draft(&alice, &bob_id, "Approval three body").await;
    let (status, rejected) = post_json(
        &alice,
        &sa,
        &format!("/api/approvals/{appr3}/approve"),
        &json!({"expectedDraftHash": hash3, "citationIds": [bad_cue.id]}),
    )
    .await;
    assert_eq!(status, 422);
    assert_eq!(rejected["error"]["code"], "missing_affirmative_cue");
    assert_eq!(
        get_json(&alice, &sa, &format!("/api/approvals/{appr3}")).await["approval"]["status"],
        "pending"
    );
    let rejected_audit = get_json(&alice, &sa, "/api/audit?event=approval_citation_rejected").await;
    let last = rejected_audit["entries"]
        .as_array()
        .unwrap()
        .last()
        .unwrap();
    assert_eq!(last["detail"]["approval_id"], appr3);
    assert_eq!(last["detail"]["reason"], "missing_affirmative_cue");
    // Too many citations is rejected before daemon resolution.
    let (status, error) = post_json(
        &alice,
        &sa,
        &format!("/api/approvals/{appr3}/approve"),
        &json!({
            "expectedDraftHash": hash3,
            "citationIds": ["a", "b", "c", "d"]
        }),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(error["error"]["code"], "invalid_request");

    // --- Reason validation, drop, deny, and resolved idempotence. ---
    let too_long_reason = "x".repeat(501);
    for reason in [too_long_reason, "line\nbreak".to_string()] {
        let (status, error) = post_json(
            &alice,
            &sa,
            &format!("/api/approvals/{appr3}/drop"),
            &json!({"reason": reason}),
        )
        .await;
        assert_eq!(status, 400);
        assert_eq!(error["error"]["code"], "invalid_request");
    }
    let (status, dropped) = post_json(
        &alice,
        &sa,
        &format!("/api/approvals/{appr3}/drop"),
        &json!({}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(dropped["outcome"]["status"], "dropped");
    let detail = get_json(&alice, &sa, &format!("/api/approvals/{appr3}")).await;
    assert_eq!(detail["approval"]["status"], "dropped");
    let (status, error) = post_json(
        &alice,
        &sa,
        &format!("/api/approvals/{appr3}/drop"),
        &json!({}),
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(error["error"]["code"], "approval_resolved");

    let (appr4, _hash4) = hold_draft(&alice, &bob_id, "Approval four body").await;
    let (status, denied) = post_json(
        &alice,
        &sa,
        &format!("/api/approvals/{appr4}/deny"),
        &json!({"reason": "not appropriate"}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(denied["outcome"]["status"], "denied");
    let detail = get_json(&alice, &sa, &format!("/api/approvals/{appr4}")).await;
    assert_eq!(detail["approval"]["status"], "denied");
    assert_eq!(detail["approval"]["reason"], "not appropriate");
    let (status, error) = post_json(
        &alice,
        &sa,
        &format!("/api/approvals/{appr4}/deny"),
        &json!({}),
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(error["error"]["code"], "approval_resolved");

    // --- Repeated approvals produce a suggestion; promotion requires confirmation. ---
    let rules_view = get_json(&alice, &sa, &format!("/api/peers/{bob_id}/rules")).await;
    let suggestions = rules_view["suggestions"].as_array().unwrap();
    assert!(!suggestions.is_empty(), "expected standing rule suggestion");
    let suggestion = suggestions
        .iter()
        .find(|s| s["dataClasses"] == json!(["message"]))
        .unwrap();
    assert_eq!(suggestion["effect"], "allow");
    assert!(suggestion["approvedCount"].as_u64().unwrap() >= 2);
    let suggestion_id = suggestion["id"].as_str().unwrap().to_string();
    let (status, promoted) = post_json(
        &alice,
        &sa,
        &format!("/api/peers/{bob_id}/suggestions/{suggestion_id}/promote"),
        &json!({}),
    )
    .await;
    assert_eq!(status, 200, "{promoted}");
    let promo = &promoted["proposal"];
    assert_eq!(promo["origin"]["kind"], "promotion");
    assert_eq!(promo["status"], "pending");
    assert_eq!(promo["expiryBasis"], "explicit");
    assert_eq!(promo["effect"], "allow");
    let expires = promo["expiresAtMs"].as_u64().unwrap();
    assert!(expires <= now_ms() + 7 * 24 * 3_600_000 + 1_000);
    assert!(
        !promo["origin"]["approvalIds"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let promo_id = promo["proposalId"].as_str().unwrap().to_string();
    let promo_hash = promo["proposalHash"].as_str().unwrap().to_string();
    let (status, confirmed) = post_json(
        &alice,
        &sa,
        &format!("/api/proposals/{promo_id}/confirm"),
        &json!({"expectedHash": promo_hash, "confirmationText": "Yes, confirm this rule"}),
    )
    .await;
    assert_eq!(status, 200, "{confirmed}");
    assert_eq!(confirmed["rule"]["effect"], "allow");
    assert!(
        confirmed["rule"]["expiresAtMs"].as_u64().unwrap() <= now_ms() + 7 * 24 * 3_600_000 + 1_000
    );

    // --- Paused/revoked scoping and allowed-vs-blocked transitions. ---
    let (appr5, hash5) = hold_draft(&alice, &bob_id, "Approval five body").await;
    let journal_before = journal_len(&alice, &sa, &bob_id).await;
    let (status, _) = post_json(
        &alice,
        &sa,
        &format!("/api/peers/{bob_id}/pause"),
        &json!({"confirm": true}),
    )
    .await;
    assert_eq!(status, 200);
    let (status, blocked) = post_json(
        &alice,
        &sa,
        &format!("/api/approvals/{appr5}/approve"),
        &json!({"expectedDraftHash": hash5, "replyText": "Yes, approve and send it."}),
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(blocked["error"]["code"], "relationship_paused");
    assert_eq!(journal_len(&alice, &sa, &bob_id).await, journal_before);
    let paused_list = get_json(&alice, &sa, "/api/approvals").await;
    assert_eq!(paused_list["approvals"].as_array().unwrap().len(), 1);
    assert_eq!(
        paused_list["approvals"][0]["blockedReason"],
        "relationship_paused"
    );
    let (status, denied_paused) = post_json(
        &alice,
        &sa,
        &format!("/api/approvals/{appr5}/deny"),
        &json!({}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(denied_paused["outcome"]["status"], "denied");

    let (status, _) = post_json(
        &alice,
        &sa,
        &format!("/api/peers/{bob_id}/resume"),
        &json!({"confirm": true}),
    )
    .await;
    assert_eq!(status, 200);
    let (appr6, hash6) = hold_draft(&alice, &bob_id, "Approval six body").await;
    let (status, _) = post_json(
        &alice,
        &sa,
        &format!("/api/peers/{bob_id}/revoke"),
        &json!({"confirm": "REVOKE"}),
    )
    .await;
    assert_eq!(status, 200);
    let (status, blocked) = post_json(
        &alice,
        &sa,
        &format!("/api/approvals/{appr6}/approve"),
        &json!({"expectedDraftHash": hash6, "replyText": "Yes, approve and send it."}),
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(blocked["error"]["code"], "relationship_inactive");
    let (status, dropped_revoked) = post_json(
        &alice,
        &sa,
        &format!("/api/approvals/{appr6}/drop"),
        &json!({}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(dropped_revoked["outcome"]["status"], "dropped");

    let (status, error) = post_json(
        &alice,
        &sa,
        "/api/approvals/appr_missing/approve",
        &json!({"expectedDraftHash": "sha256:x", "replyText": "Yes, approve"}),
    )
    .await;
    assert_eq!(status, 404);
    assert_eq!(error["error"]["code"], "approval_not_found");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delivery_failure_keeps_approval_pending_and_retryable() {
    let alice = TestApp::start().await;
    let bob_dir = tempfile::tempdir().unwrap();
    let bob = Daemon::init(bob_dir.path(), "Bob", "bob-failure-passphrase").unwrap();
    let host = PairingHost::start(
        &alice.daemon,
        "127.0.0.1:0",
        "Alice",
        60_000,
        now_ms(),
        false,
    )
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
    // Drop both listeners so Alice's delivery to Bob fails at connect time.
    drop(host);
    drop(listener);

    let (appr, hash) = hold_draft(&alice, bob.agent_id(), "delivery failure body").await;
    let session = alice.bootstrap().await;
    let bob_id = bob.agent_id().to_string();
    let (status, error) = post_json(
        &alice,
        &session,
        &format!("/api/approvals/{appr}/approve"),
        &json!({"expectedDraftHash": hash, "replyText": "Yes, approve and send it."}),
    )
    .await;
    assert_eq!(status, 503, "{error}");
    assert_eq!(error["error"]["code"], "delivery_failed");
    let detail = get_json(&alice, &session, &format!("/api/approvals/{appr}")).await;
    assert_eq!(detail["approval"]["status"], "pending");
    // The claim was released: retrying returns the same delivery failure, not
    // "approval already resolved" / a wedged sending state.
    let (status, error) = post_json(
        &alice,
        &session,
        &format!("/api/approvals/{appr}/approve"),
        &json!({"expectedDraftHash": hash, "replyText": "Yes, approve and send it."}),
    )
    .await;
    assert_eq!(status, 503);
    assert_eq!(error["error"]["code"], "delivery_failed");
    assert_eq!(
        get_json(&alice, &session, &format!("/api/approvals/{appr}")).await["approval"]["status"],
        "pending"
    );
    // Journal rule: both approval replies were recorded as local human messages.
    let journal = get_json(
        &alice,
        &session,
        &format!("/api/peers/{bob_id}/user-messages"),
    )
    .await;
    assert_eq!(journal["messages"].as_array().unwrap().len(), 2);
    assert!(
        journal["messages"]
            .as_array()
            .unwrap()
            .iter()
            .all(|m| m["kind"] == "approval_reply")
    );
}

struct BlockingPostbox {
    entered: Mutex<Option<mpsc::Sender<()>>>,
    release: Mutex<mpsc::Receiver<()>>,
}

#[async_trait::async_trait]
impl PostboxApi for BlockingPostbox {
    async fn deposit(&self, _record: &PostboxRecord) -> Result<DepositResult, PostboxError> {
        if let Some(tx) = self.entered.lock().unwrap().take() {
            let _ = tx.send(());
        }
        let _ = self
            .release
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(20));
        Ok(DepositResult { duplicate: false })
    }

    async fn fetch(&self, _routing_ids: &[String]) -> Result<Vec<PostboxRecord>, PostboxError> {
        Ok(Vec::new())
    }

    async fn ack(&self, _routing_id: &str, _deposit_ids: &[String]) -> Result<u64, PostboxError> {
        Ok(0)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn approve_survives_dropped_client_socket_without_wedging_sending() {
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let postbox = Arc::new(BlockingPostbox {
        entered: Mutex::new(Some(entered_tx)),
        release: Mutex::new(release_rx),
    });
    let options = DaemonOptions::tcp_only().with_postbox(postbox);
    let alice = TestApp::start_with_daemon_options(|_| {}, options).await;
    let bob_dir = tempfile::tempdir().unwrap();
    let bob = Daemon::init(bob_dir.path(), "Bob", "bob-detached-passphrase").unwrap();
    let host = PairingHost::start(
        &alice.daemon,
        "127.0.0.1:0",
        "Alice",
        60_000,
        now_ms(),
        false,
    )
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
    drop(host);
    drop(listener);

    let (appr, hash) = hold_draft(&alice, bob.agent_id(), "queued while client drops").await;
    let session = alice.bootstrap().await;
    let body = serde_json::to_string(&json!({
        "expectedDraftHash": hash,
        "replyText": "Yes, approve and send it."
    }))
    .unwrap();
    let request = format!(
        "POST /api/approvals/{appr}/approve HTTP/1.1\r\nHost: {}\r\nOrigin: {}\r\nCookie: {}\r\nX-Peergent-CSRF: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        alice.host,
        alice.origin,
        session.cookie_header,
        session.csrf,
        body.len(),
        body
    );
    let mut stream = TcpStream::connect(alice.addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();

    // Wait until delivery reached the blocking Postbox deposit, then drop the
    // client socket while delivery is still in flight and release it. Dropping
    // only after the deposit is entered avoids a client-side close racing the
    // server's request read (which could skip the handler entirely on a loaded
    // runner) while still exercising the detached task surviving a dropped
    // client connection.
    // Generous CI budget: debug-mode hybrid signing/store work plus the direct
    // dial fallback can take several seconds on a loaded runner before deposit.
    let entered = tokio::task::spawn_blocking(move || {
        entered_rx.recv_timeout(Duration::from_secs(30)).is_ok()
    })
    .await
    .unwrap();
    assert!(entered, "approval delivery did not reach postbox deposit");
    drop(stream);
    release_tx.send(()).unwrap();

    // The approval completes as approved (queued outcome) instead of sticking in
    // `sending`; the server stays responsive to new requests.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let detail = get_json(&alice, &session, &format!("/api/approvals/{appr}")).await;
        if detail["approval"]["status"] == "approved" {
            break;
        }
        assert_ne!(detail["approval"]["status"], "sending");
        if tokio::time::Instant::now() >= deadline {
            panic!("approval did not complete: {detail}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        get_json(&alice, &session, "/api/approvals").await["approvals"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    let status = get_json(&alice, &session, "/api/status").await;
    assert_eq!(status["postboxOutbox"]["withdrawPending"], 0);
}
