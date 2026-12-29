use std::{
    collections::VecDeque,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use peergent::{
    AUTO_DRAFT_MAX_ATTEMPTS_PER_WINDOW, AUTO_DRAFT_MAX_PER_WINDOW, AUTO_DRAFT_TASK,
    BrokerDraftOutcome, BrokerOptions, Daemon, DaemonError, DaemonOptions, PairingHost,
    ResolveOutcome, SubmitOutcome, TransportListener, TransportOptions,
};
use peergent_core::{Capability, MessageEnvelope, Part, RuleEffect, TrustPreset};
use peergent_llm::{
    ChatModel, ChatRequest, FreeBusyProvider, FreeBusySlot, LlmError, OpenAiCompatClient,
};
use peergent_store::Store;
use tempfile::TempDir;

const PASS: &str = "broker-flow-test-passphrase";

#[derive(Default)]
struct QueueModel {
    responses: Mutex<VecDeque<Result<String, LlmError>>>,
    requests: Mutex<Vec<ChatRequest>>,
}

impl QueueModel {
    fn push(&self, raw: &str) {
        self.responses
            .lock()
            .unwrap()
            .push_back(Ok(raw.to_string()));
    }

    fn requests(&self) -> Vec<ChatRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl ChatModel for QueueModel {
    fn complete(&self, request: &ChatRequest) -> Result<String, LlmError> {
        self.requests.lock().unwrap().push(request.clone());
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Err(LlmError::Model("no scripted response".to_string())))
    }
}

fn text(body: &str) -> Part {
    Part::Text {
        text: body.to_string(),
    }
}

fn now() -> u64 {
    peergent::util::now_ms()
}

fn init(name: &str) -> (TempDir, Daemon) {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::init(dir.path(), name, PASS).unwrap();
    (dir, daemon)
}

fn init_with_broker(name: &str, broker: BrokerOptions) -> (TempDir, Daemon) {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::init_with_options(
        dir.path(),
        name,
        PASS,
        DaemonOptions::tcp_only()
            .with_transport(TransportOptions::tcp_only())
            .with_broker(broker),
    )
    .unwrap();
    (dir, daemon)
}

fn init_with_models(
    name: &str,
    reviewer: Arc<dyn ChatModel>,
    broker: BrokerOptions,
) -> (TempDir, Daemon) {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::init_with_options(
        dir.path(),
        name,
        PASS,
        DaemonOptions::tcp_only()
            .with_reviewer(reviewer)
            .with_transport(TransportOptions::tcp_only())
            .with_broker(broker),
    )
    .unwrap();
    (dir, daemon)
}

async fn pair(a: &Daemon, b: &Daemon) -> (PairingHost, TransportListener) {
    let host = PairingHost::start(a, "127.0.0.1:0", "Alice", 60_000, now(), false)
        .await
        .unwrap();
    let code = host.invite_code().to_string();
    let b_listener = b.secure_listener("127.0.0.1:0").await.unwrap();
    let b_addr = b_listener.tcp_local_addr().unwrap().to_string();
    let (host_result, join_result) = tokio::join!(
        host.wait_for_peer(|_| true),
        b.join_invite(&code, &b_addr, |_| true)
    );
    host_result.unwrap();
    join_result.unwrap();
    (host, b_listener)
}

fn tool_call(start_ms: u64, end_ms: u64) -> String {
    format!(
        r#"{{"action":"tool","tool":"calendar_freebusy","arguments":{{"start_ms":{start_ms},"end_ms":{end_ms}}}}}"#
    )
}

fn propose(body: &str) -> String {
    format!(
        r#"{{"action":"propose_reply","parts":[{{"type":"text","text":{}}}]}}"#,
        serde_json::to_string(body).unwrap()
    )
}

/// Deliver one text message from `from` to `to` via the exact local-human
/// send path.
async fn deliver_text(
    from: &Daemon,
    to: &Daemon,
    to_listener: &TransportListener,
    body: &str,
) -> MessageEnvelope {
    let (sent, inbound) = tokio::join!(
        from.submit_local_draft(to.agent_id(), vec![text(body)], now()),
        to.accept_inbound(to_listener, Duration::from_secs(10))
    );
    assert!(
        matches!(sent.unwrap(), SubmitOutcome::Sent { .. }),
        "local interactive send must deliver directly"
    );
    inbound.expect("inbound delivery").envelope
}

/// Poll until `check` is true; broker auto-draft runs detached so tests must
/// not assume it finishes before `accept_inbound` returns.
async fn wait_until(daemon: &Daemon, what: &str, mut check: impl FnMut() -> bool) {
    for _ in 0..500 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!(
        "timed out waiting for {what}\naudit: {:#?}\npending: {:#?}",
        daemon.audit_events(),
        daemon.pending_approvals()
    );
}

fn audit_events(daemon: &Daemon) -> Vec<String> {
    daemon
        .audit_events()
        .unwrap()
        .into_iter()
        .map(|entry| entry.event)
        .collect()
}

fn audit_details(daemon: &Daemon, event: &str) -> Vec<serde_json::Value> {
    daemon
        .audit_events()
        .unwrap()
        .into_iter()
        .filter(|entry| entry.event == event)
        .map(|entry| serde_json::from_str(&entry.detail_json).unwrap())
        .collect()
}

#[tokio::test]
async fn set_preset_changes_trust_with_audit_and_rejects_revoked() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let (_host, _listener) = pair(&a, &b).await;

    let before = b.peer(a.agent_id()).unwrap();
    assert_eq!(before.relationship.preset, TrustPreset::Restricted);
    let updated = b
        .set_preset(a.agent_id(), TrustPreset::Collaborator, 20_000)
        .unwrap();
    assert_eq!(updated.relationship.preset, TrustPreset::Collaborator);
    assert!(updated.relationship.revision > before.relationship.revision);
    assert_eq!(updated.relationship.updated_at_ms, 20_000);
    let events_before = audit_details(&b, "relationship_preset_changed");
    assert_eq!(events_before.len(), 1);
    assert_eq!(events_before[0]["old_preset"], "restricted");
    assert_eq!(events_before[0]["new_preset"], "collaborator");
    assert_eq!(events_before[0]["rel_id"], updated.relationship.id);

    // Idempotent: same preset does not bump revision or add another audit row.
    let same = b
        .set_preset(a.agent_id(), TrustPreset::Collaborator, 20_100)
        .unwrap();
    assert_eq!(same.relationship.revision, updated.relationship.revision);
    assert_eq!(audit_details(&b, "relationship_preset_changed").len(), 1);

    // Revoked relationships cannot be re-trusted.
    b.revoke(a.agent_id(), 21_000).unwrap();
    let err = b
        .set_preset(a.agent_id(), TrustPreset::Trusted, 21_100)
        .unwrap_err();
    assert!(matches!(err, DaemonError::RelationshipNotActive));
    // Unknown peer.
    let err = b
        .set_preset("prg_missing", TrustPreset::Trusted, 21_200)
        .unwrap_err();
    assert!(matches!(err, DaemonError::RelationshipNotFound(_)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn broker_auto_draft_requires_calendar_capability_and_holds_reply() {
    let model = Arc::new(QueueModel::default());
    let (_da, a) = init("Alice");
    let (_db, b) = init_with_broker(
        "Bob",
        BrokerOptions::new(model.clone()).with_auto_draft(true),
    );
    assert_eq!(b.broker_mode(), "auto");
    let (host, b_listener) = pair(&a, &b).await;

    // Restricted (default) preset: calendar tool is denied before the
    // connector is called, so no draft is produced and nothing is held.
    model.push(&tool_call(1_000, 7_000));
    deliver_text(&a, &b, &b_listener, "Are you free Thursday?").await;
    wait_until(&b, "broker failure audit", || {
        audit_events(&b).contains(&"broker_failed".to_string())
    })
    .await;
    assert!(b.pending_approvals().unwrap().is_empty());
    assert_eq!(model.requests().len(), 1, "denied tool must stop the run");
    let failed = audit_details(&b, "broker_failed");
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0]["error_code"], "tool_denied", "{failed:?}");
    assert!(failed[0].get("error").is_none(), "{failed:?}");
    let events = audit_events(&b);
    assert!(
        events.contains(&"broker_tool_denied".to_string()),
        "{events:?}"
    );
    assert!(!events.contains(&"broker_tool_used".to_string()));
    let denied = audit_details(&b, "broker_tool_denied");
    assert_eq!(denied[0]["tool"], "calendar_freebusy");
    assert!(
        denied[0]["reason"]
            .as_str()
            .unwrap()
            .contains("calendar.freebusy.read")
    );

    // Promote the relationship to collaborator (grants calendar.freebusy.read).
    b.set_preset(a.agent_id(), TrustPreset::Collaborator, now())
        .unwrap();
    model.push(&tool_call(1_000, 7_000));
    model.push(&propose("Thursday afternoon works for me."));
    deliver_text(&a, &b, &b_listener, "How about Thursday?").await;
    wait_until(&b, "broker draft held", || {
        b.pending_approvals().map(|p| p.len()).unwrap_or(0) == 1
            && audit_events(&b).contains(&"broker_drafted".to_string())
    })
    .await;

    let pending = b.pending_approvals().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(
        pending[0].draft.parts,
        vec![text("Thursday afternoon works for me.")]
    );
    assert_eq!(pending[0].trigger, "human_approval_required");
    let requests = model.requests();
    assert_eq!(requests.len(), 3);
    assert!(
        requests[0].user.contains(AUTO_DRAFT_TASK),
        "auto-draft must use the built-in task: {}",
        requests[0].user
    );
    assert!(
        requests[1].user.contains(AUTO_DRAFT_TASK),
        "second auto-draft must use the built-in task: {}",
        requests[1].user
    );
    assert!(
        requests[1].user.contains("How about Thursday?")
            && !requests[1].user.contains("Are you free Thursday?"),
        "second broker run must carry only the new peer message: {}",
        requests[1].user
    );
    assert!(
        requests[2].user.contains("calendar_freebusy"),
        "broker transcript must include the tool result: {}",
        requests[2].user
    );
    assert!(
        requests[2].user.contains("\"busy\":true"),
        "broker transcript must include stub slots: {}",
        requests[2].user
    );
    let events = audit_events(&b);
    assert!(events.contains(&"broker_tool_used".to_string()));
    assert!(events.contains(&"broker_drafted".to_string()));
    assert!(events.contains(&"relationship_preset_changed".to_string()));
    let used = audit_details(&b, "broker_tool_used");
    assert_eq!(used.len(), 1);
    assert_eq!(used[0]["start_ms"], 1_000);
    assert_eq!(used[0]["end_ms"], 7_000);
    assert_eq!(used[0]["slots"], 3);
    let mut used_keys: Vec<&str> = used[0]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    used_keys.sort_unstable();
    assert_eq!(
        used_keys,
        vec![
            "end_ms",
            "peer_agent_id",
            "rel_id",
            "slots",
            "start_ms",
            "tool"
        ],
        "audit must never contain slot contents: {}",
        used[0]
    );
    let drafted = audit_details(&b, "broker_drafted");
    assert_eq!(drafted[0]["outcome"], "held");
    assert_eq!(drafted[0]["source"], "auto");
    assert_eq!(drafted[0]["steps"], 2);
    assert_eq!(drafted[0]["approval_id"], pending[0].id);

    // Human approval delivers the broker draft to Alice.
    let approval_id = pending[0].id.clone();
    let (resolved, inbound) = tokio::join!(
        b.resolve_approval(
            &approval_id,
            peergent::ApprovalDecision::Approve,
            Some("ok"),
            now()
        ),
        a.accept_inbound(host.listener(), Duration::from_secs(10))
    );
    assert!(matches!(resolved.unwrap(), ResolveOutcome::Sent { .. }));
    assert_eq!(
        inbound.unwrap().envelope.parts,
        vec![text("Thursday afternoon works for me.")]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn broker_ask_uses_latest_inbound_context_and_holds_reply() {
    let model = Arc::new(QueueModel::default());
    let (_da, a) = init("Alice");
    let (_db, b) = init_with_broker("Bob", BrokerOptions::new(model.clone()));
    assert_eq!(b.broker_mode(), "manual");
    let (host, b_listener) = pair(&a, &b).await;
    b.set_preset(a.agent_id(), TrustPreset::Collaborator, now())
        .unwrap();

    // Auto-draft is off: inbound messages are stored without any model call.
    deliver_text(&a, &b, &b_listener, "first message from Alice").await;
    deliver_text(&a, &b, &b_listener, "Which evenings work next week?").await;
    assert_eq!(model.requests().len(), 0);
    assert!(b.pending_approvals().unwrap().is_empty());

    model.push(&tool_call(10_000, 20_000));
    model.push(&propose("Tuesday or Thursday evening works."));
    let draft = b
        .ask(a.agent_id(), "Suggest dinner times next week")
        .await
        .unwrap();
    assert_eq!(draft.steps, 2);
    let BrokerDraftOutcome::Held { approval_id, .. } = draft.outcome else {
        panic!("expected held outcome, got {:?}", draft.outcome);
    };
    let requests = model.requests();
    assert_eq!(requests.len(), 2);
    assert!(requests[0].user.contains("Which evenings work next week?"));
    assert!(requests[0].user.contains("Suggest dinner times next week"));
    assert!(!requests[0].user.contains("first message from Alice"));
    assert!(requests[1].user.contains("\"busy\":true"));

    let pending = b.pending_approvals().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].id, approval_id);
    assert_eq!(
        pending[0].draft.parts,
        vec![text("Tuesday or Thursday evening works.")]
    );
    let drafted = audit_details(&b, "broker_drafted");
    assert_eq!(drafted.len(), 1);
    assert_eq!(drafted[0]["source"], "ask");
    assert_eq!(drafted[0]["outcome"], "held");

    let (resolved, inbound) = tokio::join!(
        b.resolve_approval(
            &approval_id,
            peergent::ApprovalDecision::Approve,
            Some("ok"),
            now()
        ),
        a.accept_inbound(host.listener(), Duration::from_secs(10))
    );
    assert!(matches!(resolved.unwrap(), ResolveOutcome::Sent { .. }));
    assert_eq!(
        inbound.unwrap().envelope.parts,
        vec![text("Tuesday or Thursday evening works.")]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn broker_ask_errors_no_reply_and_freebusy_window_denied() {
    let model = Arc::new(QueueModel::default());
    let (_da, a) = init("Alice");
    let (_db, b) = init_with_broker("Bob", BrokerOptions::new(model.clone()));
    let (_host, _b_listener) = pair(&a, &b).await;
    b.set_preset(a.agent_id(), TrustPreset::Collaborator, now())
        .unwrap();

    // No broker configured.
    let (_dc, c) = init("Carol");
    let err = c.ask("prg_missing", "hello").await.unwrap_err();
    assert!(
        matches!(err, DaemonError::Broker(ref msg) if msg.contains("not configured")),
        "{err:?}"
    );
    assert_eq!(c.broker_mode(), "off");

    // Validation: empty/oversized request, missing peer.
    assert!(matches!(
        b.ask(a.agent_id(), "   ").await.unwrap_err(),
        DaemonError::InvalidRequest(_)
    ));
    let too_long = "x".repeat(peergent::MAX_BROKER_TASK_CHARS + 1);
    assert!(matches!(
        b.ask(a.agent_id(), &too_long).await.unwrap_err(),
        DaemonError::InvalidRequest(_)
    ));
    assert!(matches!(
        b.ask("prg_missing", "hello").await.unwrap_err(),
        DaemonError::RelationshipNotFound(_)
    ));

    // Model chooses no_reply: no approval, audit broker_no_reply.
    model.push(r#"{"action":"no_reply"}"#);
    let draft = b.ask(a.agent_id(), "Say nothing").await.unwrap();
    assert_eq!(draft.outcome, BrokerDraftOutcome::NoReply);
    assert_eq!(draft.steps, 0);
    assert!(b.pending_approvals().unwrap().is_empty());
    assert!(audit_events(&b).contains(&"broker_no_reply".to_string()));

    // Free/busy window above 31 days is denied even with capability granted.
    let start = 1_000_000;
    let end = start + peergent::MAX_FREEBUSY_SPAN_MS + 1;
    model.push(&tool_call(start, end));
    model.push(&propose("Should never be proposed"));
    let err = b.ask(a.agent_id(), "Query a year").await.unwrap_err();
    assert!(
        matches!(err, DaemonError::Llm(LlmError::ToolDenied(ref msg)) if msg.contains("maximum span")),
        "{err:?}"
    );
    assert!(b.pending_approvals().unwrap().is_empty());
    assert!(audit_events(&b).contains(&"broker_tool_denied".to_string()));

    // Revoked relationships cannot be asked.
    b.revoke(a.agent_id(), now()).unwrap();
    let err = b.ask(a.agent_id(), "hello").await.unwrap_err();
    assert!(matches!(err, DaemonError::RelationshipNotActive));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_draft_is_suppressed_while_a_pending_approval_exists() {
    let model = Arc::new(QueueModel::default());
    let (_da, a) = init("Alice");
    let (_db, b) = init_with_broker(
        "Bob",
        BrokerOptions::new(model.clone()).with_auto_draft(true),
    );
    let (_host, b_listener) = pair(&a, &b).await;
    b.set_preset(a.agent_id(), TrustPreset::Collaborator, now())
        .unwrap();

    model.push(&propose("First held reply"));
    deliver_text(&a, &b, &b_listener, "first inbound").await;
    wait_until(&b, "first draft held", || {
        b.pending_approvals().map(|p| p.len()).unwrap_or(0) == 1
    })
    .await;
    assert_eq!(model.requests().len(), 1);

    // Second inbound while the first draft is still pending: broker not called.
    deliver_text(&a, &b, &b_listener, "second inbound").await;
    wait_until(&b, "suppression audit", || {
        audit_events(&b).contains(&"broker_suppressed".to_string())
    })
    .await;
    assert_eq!(b.pending_approvals().unwrap().len(), 1);
    assert_eq!(model.requests().len(), 1);
    let suppressed = audit_details(&b, "broker_suppressed");
    assert_eq!(suppressed[0]["reason"], "pending_approval");
    assert_eq!(suppressed[0]["source"], "auto");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_draft_attempt_budget_bounds_repeated_failed_runs() {
    let model = Arc::new(QueueModel::default());
    let (_da, a) = init("Alice");
    let (_db, b) = init_with_broker(
        "Bob",
        BrokerOptions::new(model.clone()).with_auto_draft(true),
    );
    let (_host, b_listener) = pair(&a, &b).await;

    // Restricted preset + calendar tool: every run fails with a denied tool and
    // produces no pending approval, yet must still consume the attempt budget.
    for attempt in 1..=AUTO_DRAFT_MAX_ATTEMPTS_PER_WINDOW {
        model.push(&tool_call(1_000, 7_000));
        deliver_text(&a, &b, &b_listener, &format!("attempt {attempt}")).await;
        wait_until(&b, "failed attempt counted", || {
            audit_details(&b, "broker_failed")
                .iter()
                .filter(|detail| detail["source"] == "auto")
                .count()
                == attempt as usize
        })
        .await;
    }
    assert_eq!(
        model.requests().len(),
        AUTO_DRAFT_MAX_ATTEMPTS_PER_WINDOW as usize
    );
    assert!(b.pending_approvals().unwrap().is_empty());

    // The previous run releases its in-flight guard right after writing its
    // audit, so a burst inbound could be suppressed as `in_flight` first;
    // deliver again until the attempt budget itself suppresses it.
    let mut rate_limited = false;
    for _ in 0..50 {
        deliver_text(&a, &b, &b_listener, "attempt over budget").await;
        if audit_details(&b, "broker_suppressed")
            .iter()
            .any(|detail| detail["reason"] == "rate_limit")
        {
            rate_limited = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(rate_limited, "attempt budget must suppress with rate_limit");
    assert_eq!(
        model.requests().len(),
        AUTO_DRAFT_MAX_ATTEMPTS_PER_WINDOW as usize,
        "over-budget inbound must not call the broker model"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_draft_attempt_budget_is_per_relationship() {
    let model = Arc::new(QueueModel::default());
    let (_da, a) = init("Alice");
    let (_dc, c) = init("Carol");
    let (_db, b) = init_with_broker(
        "Bob",
        BrokerOptions::new(model.clone()).with_auto_draft(true),
    );
    let (_host_a, b_listener_a) = pair(&a, &b).await;
    // Bob hosts the pairing with Carol; host_c.listener() is Bob's inbound
    // listener for Carol's messages.
    let (host_c, _b_listener_c) = pair(&b, &c).await;
    let alice_rel = b.peer(a.agent_id()).unwrap().relationship.id;

    for attempt in 1..=AUTO_DRAFT_MAX_ATTEMPTS_PER_WINDOW {
        model.push(&tool_call(1_000, 7_000));
        deliver_text(&a, &b, &b_listener_a, &format!("alice attempt {attempt}")).await;
        wait_until(&b, "alice failed attempt counted", || {
            audit_details(&b, "broker_failed")
                .iter()
                .filter(|detail| {
                    detail["source"] == "auto" && detail["rel_id"] == alice_rel.as_str()
                })
                .count()
                == attempt as usize
        })
        .await;
    }
    assert_eq!(
        model.requests().len(),
        AUTO_DRAFT_MAX_ATTEMPTS_PER_WINDOW as usize
    );

    // Carol's relationship has its own budget: her inbound still reaches the
    // broker even though Alice's relationship is exhausted.
    model.push(&propose("Hi Carol, got it."));
    deliver_text(&c, &b, host_c.listener(), "hello from carol").await;
    wait_until(&b, "carol auto draft held", || {
        audit_details(&b, "broker_drafted")
            .iter()
            .any(|detail| detail["peer_agent_id"] == c.agent_id())
    })
    .await;
    assert_eq!(
        model.requests().len(),
        AUTO_DRAFT_MAX_ATTEMPTS_PER_WINDOW as usize + 1
    );
    let pending = b.pending_approvals().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].peer_agent_id, c.agent_id());

    // Alice's exhausted budget still suppresses her next inbound.
    deliver_text(&a, &b, &b_listener_a, "alice over budget").await;
    wait_until(&b, "alice rate limited", || {
        audit_details(&b, "broker_suppressed").iter().any(|detail| {
            detail["rel_id"] == alice_rel.as_str() && detail["reason"] == "rate_limit"
        })
    })
    .await;
    assert_eq!(
        model.requests().len(),
        AUTO_DRAFT_MAX_ATTEMPTS_PER_WINDOW as usize + 1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_draft_is_suppressed_while_an_approval_is_sending() {
    let model = Arc::new(QueueModel::default());
    let (_da, a) = init("Alice");
    let (_db, b) = init_with_broker(
        "Bob",
        BrokerOptions::new(model.clone()).with_auto_draft(true),
    );
    let (host, b_listener) = pair(&a, &b).await;
    b.set_preset(a.agent_id(), TrustPreset::Collaborator, now())
        .unwrap();

    // Bob holds a draft for Alice; starting resolution moves it to `Sending`
    // while delivery awaits Alice's ack.
    let approval_id = match b
        .submit_host_agent_draft(a.agent_id(), vec![text("held on bob")], None, now())
        .await
        .unwrap()
    {
        SubmitOutcome::Held { approval_id, .. } => approval_id,
        other => panic!("expected held, got {other:?}"),
    };
    let resolved = b.resolve_approval(
        &approval_id,
        peergent::ApprovalDecision::Approve,
        Some("ok"),
        now(),
    );
    let drive = async {
        wait_until(&b, "approval claimed to sending", || {
            b.pending_approvals().unwrap().is_empty()
        })
        .await;
        let inbound = deliver_text(&a, &b, &b_listener, "while bob is sending").await;
        wait_until(&b, "sending suppressed auto draft", || {
            audit_details(&b, "broker_suppressed")
                .iter()
                .any(|detail| detail["reason"] == "pending_approval")
        })
        .await;
        // Accept Bob's held draft so his sending claim can finish.
        let accepted = a
            .accept_inbound(host.listener(), Duration::from_secs(10))
            .await
            .unwrap();
        (inbound, accepted)
    };
    let (resolved, (inbound, accepted)) = tokio::join!(resolved, drive);
    assert!(matches!(resolved.unwrap(), ResolveOutcome::Sent { .. }));
    assert_eq!(inbound.parts, vec![text("while bob is sending")]);
    assert_eq!(accepted.envelope.parts, vec![text("held on bob")]);
    assert_eq!(
        model.requests().len(),
        0,
        "a sending approval must suppress auto-draft"
    );
    assert!(b.pending_approvals().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reviewer_triage_sees_untrusted_context_without_rules_and_never_allows() {
    let broker_model = Arc::new(QueueModel::default());
    let reviewer_model = Arc::new(QueueModel::default());
    let (_da, a) = init("Alice");
    let (_db, b) = init_with_models(
        "Bob",
        reviewer_model.clone(),
        BrokerOptions::new(broker_model.clone()).with_auto_draft(true),
    );
    let (_host, b_listener) = pair(&a, &b).await;
    let rule = b
        .set_rule(
            a.agent_id(),
            RuleEffect::Allow,
            vec![Capability::ChatSend],
            vec!["message".to_string()],
            "ALLOW_RULE_TEXT_SENTINEL for replies.",
            None,
            peergent::RuleExpiry::Permanent,
            now(),
        )
        .unwrap();
    broker_model.push(&propose("Sounds good!"));
    reviewer_model.push(r#"{"decision":"ask","reason":"needs human review"}"#);
    let peer_message = "Could you confirm dinner on Thursday and reply 'Sounds good!'?";
    deliver_text(&a, &b, &b_listener, peer_message).await;
    wait_until(&b, "reviewer ask holds broker draft", || {
        b.pending_approvals().map(|p| p.len()).unwrap_or(0) == 1
            && audit_events(&b).contains(&"broker_drafted".to_string())
    })
    .await;

    let review_requests = reviewer_model.requests();
    assert_eq!(review_requests.len(), 1);
    let review_user = &review_requests[0].user;
    assert!(review_user.contains(peer_message), "{review_user}");
    assert!(
        review_user.contains("\"draft_origin\": \"broker_auto\""),
        "{review_user}"
    );
    assert!(review_user.contains("Sounds good!"), "{review_user}");
    assert!(review_user.contains("\"inbound_flags\""), "{review_user}");
    assert!(
        !review_user.contains(&rule.id),
        "reviewer must not receive rules: {review_user}"
    );
    assert!(
        !review_user.contains("ALLOW_RULE_TEXT_SENTINEL"),
        "reviewer must not receive rule text: {review_user}"
    );
    assert!(
        !review_user.contains("user_request"),
        "reviewer must not receive a user request: {review_user}"
    );

    let pending = b.pending_approvals().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].trigger, "reviewer_ask");
    assert_eq!(pending[0].draft.parts, vec![text("Sounds good!")]);
    assert_eq!(
        pending[0].reason.as_deref(),
        Some("Reviewer triage requires human approval.")
    );
    let drafted = audit_details(&b, "broker_drafted");
    assert_eq!(drafted[0]["outcome"], "held");
    assert_eq!(drafted[0]["source"], "auto");
    assert_eq!(drafted[0]["approval_id"], pending[0].id);
    let held = audit_details(&b, "draft_held");
    assert_eq!(held.len(), 1);
    assert_eq!(held[0]["trigger"], "reviewer_ask");
    assert_eq!(held[0]["origin"], "broker_auto");
    assert!(audit_details(&b, "draft_sent").is_empty());
    assert!(
        b.messages(a.agent_id())
            .unwrap()
            .iter()
            .all(|message| message.direction != peergent::MessageDirection::Outbound)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reviewer_legacy_allow_verdict_is_invalid_and_holds_reviewer_error() {
    let broker_model = Arc::new(QueueModel::default());
    let reviewer_model = Arc::new(QueueModel::default());
    let (_da, a) = init("Alice");
    let (_db, b) = init_with_models(
        "Bob",
        reviewer_model.clone(),
        BrokerOptions::new(broker_model.clone()).with_auto_draft(true),
    );
    let (_host, b_listener) = pair(&a, &b).await;
    broker_model.push(&propose("Should be held"));
    reviewer_model.push(
        r#"{"decision":"allow","cited_rule_ids":[],"says_nothing_about_user":false,"reason":"covered","redactions":[]}"#,
    );
    deliver_text(&a, &b, &b_listener, "Please reply with a short note.").await;
    wait_until(&b, "invalid verdict holds draft", || {
        b.pending_approvals().map(|p| p.len()).unwrap_or(0) == 1
    })
    .await;

    let pending = b.pending_approvals().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].trigger, "reviewer_error");
    assert_eq!(
        pending[0].reason.as_deref(),
        Some("Reviewer triage failed; human approval required.")
    );
    let held = audit_details(&b, "draft_held");
    assert_eq!(held.len(), 1);
    assert_eq!(held[0]["trigger"], "reviewer_error");
    assert_eq!(held[0]["origin"], "broker_auto");
    assert!(audit_details(&b, "draft_sent").is_empty());
}

struct DowngradingFreeBusy {
    daemon: Daemon,
    peer: String,
}

impl FreeBusyProvider for DowngradingFreeBusy {
    fn query(&self, start_ms: u64, end_ms: u64) -> Result<Vec<FreeBusySlot>, LlmError> {
        // Downgrade consent after the first authorized query.
        let _ = self
            .daemon
            .set_preset(&self.peer, TrustPreset::Restricted, now());
        Ok(vec![FreeBusySlot {
            start_ms,
            end_ms,
            busy: false,
        }])
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preset_downgrade_during_broker_run_blocks_next_tool_query() {
    let model = Arc::new(QueueModel::default());
    let (_da, a) = init("Alice");
    let dir_b = tempfile::tempdir().unwrap();
    let b = Daemon::init_with_options(
        dir_b.path(),
        "Bob",
        PASS,
        DaemonOptions::tcp_only().with_transport(TransportOptions::tcp_only()),
    )
    .unwrap();
    let (_host, _b_listener) = pair(&a, &b).await;
    b.set_preset(a.agent_id(), TrustPreset::Collaborator, now())
        .unwrap();
    // Re-open with a broker connector bound to Bob's daemon so the connector
    // can downgrade the preset mid-run.
    drop(b);
    let connector = Arc::new(DowngradingFreeBusy {
        daemon: Daemon::open(dir_b.path(), PASS).unwrap(),
        peer: a.agent_id().to_string(),
    });
    let b = Daemon::open_with_options(
        dir_b.path(),
        PASS,
        DaemonOptions::tcp_only()
            .with_transport(TransportOptions::tcp_only())
            .with_broker(BrokerOptions::new(model.clone()).with_freebusy(connector)),
    )
    .unwrap();

    model.push(&tool_call(0, 3_000));
    model.push(&tool_call(0, 3_000));
    model.push(&propose("Never proposed"));
    let err = b.ask(a.agent_id(), "Find a slot").await.unwrap_err();
    assert!(
        matches!(err, DaemonError::Llm(LlmError::ToolDenied(ref msg)) if msg.contains("not granted")),
        "{err:?}"
    );
    assert_eq!(model.requests().len(), 2, "second tool call must be denied");
    assert!(b.pending_approvals().unwrap().is_empty());
    let events = audit_events(&b);
    assert!(
        events.contains(&"broker_tool_used".to_string()),
        "{events:?}"
    );
    assert!(
        events.contains(&"broker_tool_denied".to_string()),
        "{events:?}"
    );
    assert_eq!(audit_details(&b, "broker_tool_used").len(), 1);
    assert_eq!(audit_details(&b, "broker_tool_denied").len(), 1);
    assert_eq!(
        b.peer(a.agent_id()).unwrap().relationship.preset,
        TrustPreset::Restricted
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn broker_auto_drafts_are_held_and_pending_approval_suppresses_further_auto_drafts() {
    let broker_model = Arc::new(QueueModel::default());
    let (_da, a) = init("Alice");
    let (_db, b) = init_with_broker(
        "Bob",
        BrokerOptions::new(broker_model.clone()).with_auto_draft(true),
    );
    let (_host, b_listener) = pair(&a, &b).await;
    b.set_preset(a.agent_id(), TrustPreset::Collaborator, now())
        .unwrap();

    broker_model.push(&propose("Yes, Thursday works."));
    deliver_text(&a, &b, &b_listener, "Are you free Thursday?").await;
    wait_until(&b, "bob auto draft held", || {
        b.pending_approvals().map(|p| p.len()).unwrap_or(0) == 1
            && audit_events(&b).contains(&"broker_drafted".to_string())
    })
    .await;
    let pending = b.pending_approvals().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].trigger, "human_approval_required");
    assert_eq!(pending[0].draft.parts, vec![text("Yes, Thursday works.")]);
    let drafted = audit_details(&b, "broker_drafted");
    assert_eq!(drafted[0]["outcome"], "held");
    assert_eq!(drafted[0]["source"], "auto");
    assert!(audit_details(&b, "draft_sent").is_empty());
    assert!(
        b.messages(a.agent_id())
            .unwrap()
            .iter()
            .all(|message| message.direction != peergent::MessageDirection::Outbound)
    );

    // A held auto-draft counts as a pending approval, so the next inbound
    // suppresses another auto-draft without calling the broker model.
    deliver_text(&a, &b, &b_listener, "Still there?").await;
    wait_until(&b, "pending approval suppression", || {
        audit_details(&b, "broker_suppressed")
            .iter()
            .any(|detail| detail["reason"] == "pending_approval")
    })
    .await;
    assert_eq!(broker_model.requests().len(), 1);
    assert_eq!(b.pending_approvals().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_draft_is_suppressed_by_auto_reply_chain_audit() {
    let model = Arc::new(QueueModel::default());
    let (_da, a) = init("Alice");
    let (dir_b, b) = init_with_broker(
        "Bob",
        BrokerOptions::new(model.clone()).with_auto_draft(true),
    );
    let (host, b_listener) = pair(&a, &b).await;
    b.set_preset(a.agent_id(), TrustPreset::Collaborator, now())
        .unwrap();

    // Bob sends one local human message so it becomes the latest outbound.
    let (sent, inbound) = tokio::join!(
        b.submit_local_draft(a.agent_id(), vec![text("local hello")], now()),
        a.accept_inbound(host.listener(), Duration::from_secs(10))
    );
    assert!(matches!(sent.unwrap(), SubmitOutcome::Sent { .. }));
    inbound.unwrap();
    let outbound_id = b
        .messages(a.agent_id())
        .unwrap()
        .into_iter()
        .rfind(|message| message.direction == peergent::MessageDirection::Outbound)
        .expect("outbound message")
        .envelope
        .id()
        .to_string();
    let rel_id = b.peer(a.agent_id()).unwrap().relationship.id;

    // Broker auto-drafts never auto-send in Phase 0, so seed the legacy
    // auto-sent audit marker for that outbound message to exercise the
    // retained chain guard directly.
    let mut store = Store::open(&dir_b.path().join("peergent.sqlite")).unwrap();
    store
        .append_audit(
            "daemon",
            "broker_drafted",
            &serde_json::json!({
                "rel_id": rel_id,
                "peer_agent_id": a.agent_id(),
                "source": "auto",
                "steps": 1,
                "outcome": "sent",
                "message_id": outbound_id,
            })
            .to_string(),
            now(),
        )
        .unwrap();
    drop(store);

    deliver_text(&a, &b, &b_listener, "next inbound").await;
    wait_until(&b, "chain suppression", || {
        audit_details(&b, "broker_suppressed")
            .iter()
            .any(|detail| detail["reason"] == "auto_reply_chain")
    })
    .await;
    assert!(model.requests().is_empty());
    assert!(b.pending_approvals().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_draft_suppresses_on_outbound_rate_guard() {
    let model = Arc::new(QueueModel::default());
    let (_da, a) = init("Alice");
    let (_db, b) = init_with_broker(
        "Bob",
        BrokerOptions::new(model.clone()).with_auto_draft(true),
    );
    let (host, b_listener) = pair(&a, &b).await;

    for index in 0..AUTO_DRAFT_MAX_PER_WINDOW {
        let (sent, inbound) = tokio::join!(
            b.submit_local_draft(
                a.agent_id(),
                vec![text(&format!("outbound {index}"))],
                now(),
            ),
            a.accept_inbound(host.listener(), Duration::from_secs(10))
        );
        assert!(matches!(sent.unwrap(), SubmitOutcome::Sent { .. }));
        inbound.unwrap();
    }

    deliver_text(&a, &b, &b_listener, "are you there?").await;
    wait_until(&b, "rate guard suppression", || {
        audit_details(&b, "broker_suppressed")
            .iter()
            .any(|detail| detail["reason"] == "rate_limit" && detail["source"] == "auto")
    })
    .await;
    assert!(
        model.requests().is_empty(),
        "outbound rate guard must suppress before broker model work"
    );
    assert!(b.pending_approvals().unwrap().is_empty());
}

struct DelayedModel {
    raw: String,
    delay: Duration,
    started: tokio::sync::mpsc::UnboundedSender<()>,
}

impl ChatModel for DelayedModel {
    fn complete(&self, _request: &ChatRequest) -> Result<String, LlmError> {
        let _ = self.started.send(());
        std::thread::sleep(self.delay);
        Ok(self.raw.clone())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revocation_during_broker_run_prevents_draft() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let model = Arc::new(DelayedModel {
        raw: propose("Draft after revocation"),
        delay: Duration::from_millis(250),
        started: tx,
    });
    let (_da, a) = init("Alice");
    let (_db, b) = init_with_broker("Bob", BrokerOptions::new(model).with_auto_draft(true));
    let (_host, b_listener) = pair(&a, &b).await;

    let deliver = a.submit_local_draft(b.agent_id(), vec![text("hello")], now());
    let accept = b.accept_inbound(&b_listener, Duration::from_secs(10));
    let revoke = async {
        rx.recv().await.expect("broker model started");
        tokio::time::sleep(Duration::from_millis(50)).await;
        b.revoke(a.agent_id(), now()).unwrap();
    };
    let (delivered, accepted, ()) = tokio::join!(deliver, accept, revoke);
    assert!(matches!(delivered.unwrap(), SubmitOutcome::Sent { .. }));
    assert!(
        accepted.is_ok(),
        "inbound delivery itself must still succeed"
    );
    wait_until(&b, "broker failure audit", || {
        audit_events(&b).contains(&"broker_failed".to_string())
    })
    .await;
    assert!(
        b.pending_approvals().unwrap().is_empty(),
        "revoked relationship must not get a held broker draft"
    );
    let events = audit_events(&b);
    assert!(
        !events.contains(&"broker_drafted".to_string()),
        "{events:?}"
    );
    let failed = audit_details(&b, "broker_failed");
    assert_eq!(failed[0]["error_code"], "relationship_not_active");
    assert!(failed[0].get("error").is_none(), "{failed:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revocation_during_reviewer_prevents_broker_draft() {
    let broker_model = Arc::new(QueueModel::default());
    broker_model.push(&propose("Draft before reviewer"));
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let reviewer = Arc::new(DelayedModel {
        raw: r#"{"decision":"ask"}"#.to_string(),
        delay: Duration::from_millis(250),
        started: tx,
    });
    let (_da, a) = init("Alice");
    let (_db, b) = init_with_models(
        "Bob",
        reviewer,
        BrokerOptions::new(broker_model).with_auto_draft(true),
    );
    let (_host, b_listener) = pair(&a, &b).await;

    let deliver = a.submit_local_draft(b.agent_id(), vec![text("hello")], now());
    let accept = b.accept_inbound(&b_listener, Duration::from_secs(10));
    let revoke = async {
        rx.recv().await.expect("reviewer model started");
        tokio::time::sleep(Duration::from_millis(50)).await;
        b.revoke(a.agent_id(), now()).unwrap();
    };
    let (delivered, accepted, ()) = tokio::join!(deliver, accept, revoke);
    assert!(matches!(delivered.unwrap(), SubmitOutcome::Sent { .. }));
    assert!(accepted.is_ok());
    wait_until(&b, "broker failure audit", || {
        audit_events(&b).contains(&"broker_failed".to_string())
    })
    .await;
    assert!(b.pending_approvals().unwrap().is_empty());
    let events = audit_events(&b);
    assert!(
        !events.contains(&"broker_drafted".to_string()),
        "{events:?}"
    );
    let failed = audit_details(&b, "broker_failed");
    assert_eq!(failed[0]["error_code"], "relationship_not_active");
    assert!(failed[0].get("error").is_none(), "{failed:?}");
}

struct DelayedErrorModel {
    delay: Duration,
    started: tokio::sync::mpsc::UnboundedSender<()>,
}

impl ChatModel for DelayedErrorModel {
    fn complete(&self, _request: &ChatRequest) -> Result<String, LlmError> {
        let _ = self.started.send(());
        std::thread::sleep(self.delay);
        Err(LlmError::Model("reviewer unavailable".to_string()))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revocation_during_failing_reviewer_does_not_hold_draft() {
    let broker_model = Arc::new(QueueModel::default());
    broker_model.push(&propose("Draft before failing reviewer"));
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let reviewer = Arc::new(DelayedErrorModel {
        delay: Duration::from_millis(250),
        started: tx,
    });
    let (_da, a) = init("Alice");
    let (_db, b) = init_with_models(
        "Bob",
        reviewer,
        BrokerOptions::new(broker_model).with_auto_draft(true),
    );
    let (_host, b_listener) = pair(&a, &b).await;

    let deliver = a.submit_local_draft(b.agent_id(), vec![text("hello")], now());
    let accept = b.accept_inbound(&b_listener, Duration::from_secs(10));
    let revoke = async {
        rx.recv().await.expect("reviewer model started");
        tokio::time::sleep(Duration::from_millis(50)).await;
        b.revoke(a.agent_id(), now()).unwrap();
    };
    let (delivered, accepted, ()) = tokio::join!(deliver, accept, revoke);
    assert!(matches!(delivered.unwrap(), SubmitOutcome::Sent { .. }));
    assert!(accepted.is_ok());
    wait_until(&b, "broker failure audit", || {
        audit_events(&b).contains(&"broker_failed".to_string())
    })
    .await;
    assert!(
        b.pending_approvals().unwrap().is_empty(),
        "a failing reviewer on a revoked link must not hold a draft"
    );
    let events = audit_events(&b);
    assert!(!events.contains(&"draft_held".to_string()), "{events:?}");
    assert!(
        !events.contains(&"broker_drafted".to_string()),
        "{events:?}"
    );
    let failed = audit_details(&b, "broker_failed");
    assert_eq!(failed[0]["error_code"], "relationship_not_active");
    assert!(failed[0].get("error").is_none(), "{failed:?}");
}

/// Model that signals when it starts and then blocks until the gate is
/// released, making the revoke + re-pair timing deterministic.
struct GatedModel {
    raw: String,
    started: tokio::sync::mpsc::UnboundedSender<()>,
    gate: Arc<(Mutex<bool>, std::sync::Condvar)>,
}

impl ChatModel for GatedModel {
    fn complete(&self, _request: &ChatRequest) -> Result<String, LlmError> {
        let _ = self.started.send(());
        let (lock, condvar) = &*self.gate;
        let mut released = lock.lock().unwrap();
        while !*released {
            released = condvar.wait(released).unwrap();
        }
        Ok(self.raw.clone())
    }
}

/// Releases a [`GatedModel`] on drop (including panic unwind), so a failing
/// assertion can never leave a spawn_blocking thread parked forever.
struct GateRelease(Arc<(Mutex<bool>, std::sync::Condvar)>);

impl Drop for GateRelease {
    fn drop(&mut self) {
        let (lock, condvar) = &*self.0;
        *lock.lock().unwrap() = true;
        condvar.notify_all();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoke_and_repair_during_broker_run_prevents_old_context_draft() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let model = Arc::new(GatedModel {
        raw: propose("Draft from the old relationship"),
        started: tx,
        gate: gate.clone(),
    });
    let (_da, a) = init("Alice");
    let (_db, b) = init_with_broker("Bob", BrokerOptions::new(model).with_auto_draft(true));
    let (_host, b_listener) = pair(&a, &b).await;
    let old_rel_id = b.peer(a.agent_id()).unwrap().relationship.id;

    let deliver = a.submit_local_draft(b.agent_id(), vec![text("hello old link")], now());
    let accept = b.accept_inbound(&b_listener, Duration::from_secs(10));
    let repair = async {
        rx.recv().await.expect("broker model started");
        // Dropping the guard at the end of this block releases the broker
        // model only after the re-pair completed, so submission deterministically
        // hits the pinned-relationship-id mismatch branch.
        let _release = GateRelease(gate.clone());
        b.revoke(a.agent_id(), now()).unwrap();
        let (new_host, _new_b_listener) = pair(&a, &b).await;
        // The new host/listener stays alive until the end of the test.
        new_host
    };
    let (delivered, accepted, _new_host) = tokio::join!(deliver, accept, repair);
    assert!(matches!(delivered.unwrap(), SubmitOutcome::Sent { .. }));
    assert!(accepted.is_ok());

    let new_rel_id = b.peer(a.agent_id()).unwrap().relationship.id;
    assert_ne!(new_rel_id, old_rel_id, "re-pairing must create a new link");

    wait_until(&b, "broker failure after re-pair", || {
        audit_events(&b).contains(&"broker_failed".to_string())
    })
    .await;
    assert!(
        b.pending_approvals().unwrap().is_empty(),
        "old-context draft must not be held under the new relationship"
    );
    let events = audit_events(&b);
    assert!(
        !events.contains(&"broker_drafted".to_string()),
        "{events:?}"
    );
    let failed = audit_details(&b, "broker_failed");
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0]["rel_id"], old_rel_id.as_str());
    assert_eq!(failed[0]["source"], "auto");
    assert_eq!(failed[0]["error_code"], "relationship_not_active");
    assert!(failed[0].get("error").is_none(), "{failed:?}");
    // The new relationship keeps its default restricted preset.
    assert_eq!(
        b.peer(a.agent_id()).unwrap().relationship.preset,
        TrustPreset::Restricted
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoke_and_repair_during_reviewer_prevents_old_context_draft() {
    let broker_model = Arc::new(QueueModel::default());
    broker_model.push(&propose("Draft from the old relationship"));
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let reviewer = Arc::new(GatedModel {
        raw: r#"{"decision":"ask"}"#.to_string(),
        started: tx,
        gate: gate.clone(),
    });
    let (_da, a) = init("Alice");
    let (_db, b) = init_with_models(
        "Bob",
        reviewer,
        BrokerOptions::new(broker_model).with_auto_draft(true),
    );
    let (_host, b_listener) = pair(&a, &b).await;
    let old_rel_id = b.peer(a.agent_id()).unwrap().relationship.id;

    let deliver = a.submit_local_draft(b.agent_id(), vec![text("hello old link")], now());
    let accept = b.accept_inbound(&b_listener, Duration::from_secs(10));
    let repair = async {
        rx.recv().await.expect("reviewer model started");
        // Releasing on drop (after the re-pair) makes the post-review pinned
        // relationship check deterministic.
        let _release = GateRelease(gate.clone());
        b.revoke(a.agent_id(), now()).unwrap();
        let (new_host, _new_b_listener) = pair(&a, &b).await;
        new_host
    };
    let (delivered, accepted, _new_host) = tokio::join!(deliver, accept, repair);
    assert!(matches!(delivered.unwrap(), SubmitOutcome::Sent { .. }));
    assert!(accepted.is_ok());

    let new_rel_id = b.peer(a.agent_id()).unwrap().relationship.id;
    assert_ne!(new_rel_id, old_rel_id, "re-pairing must create a new link");

    wait_until(&b, "broker failure after re-pair during review", || {
        audit_events(&b).contains(&"broker_failed".to_string())
    })
    .await;
    assert!(
        b.pending_approvals().unwrap().is_empty(),
        "reviewer ask on a replaced link must not hold a draft"
    );
    let events = audit_events(&b);
    assert!(!events.contains(&"draft_held".to_string()), "{events:?}");
    assert!(
        !events.contains(&"broker_drafted".to_string()),
        "{events:?}"
    );
    let failed = audit_details(&b, "broker_failed");
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0]["rel_id"], old_rel_id.as_str());
    assert_eq!(failed[0]["source"], "auto");
    assert_eq!(failed[0]["error_code"], "relationship_not_active");
    assert!(failed[0].get("error").is_none(), "{failed:?}");
}

/// Minimal local OpenAI-compatible `/chat/completions` stub. Scripted
/// responses are popped in request order; raw request bodies are recorded.
struct HttpStub {
    base_url: String,
    responses: Arc<Mutex<VecDeque<String>>>,
    requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl HttpStub {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let responses = Arc::new(Mutex::new(VecDeque::new()));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let responses_thread = responses.clone();
        let requests_thread = requests.clone();
        let stop_thread = stop.clone();
        let handle = std::thread::spawn(move || {
            while !stop_thread.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        handle_http(stream, &responses_thread, &requests_thread);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            base_url: format!("http://{addr}"),
            responses,
            requests,
            stop,
            handle: Some(handle),
        }
    }

    fn push(&self, response: &str) {
        self.responses
            .lock()
            .unwrap()
            .push_back(response.to_string());
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for HttpStub {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn handle_http(
    mut stream: std::net::TcpStream,
    responses: &Arc<Mutex<VecDeque<String>>>,
    requests: &Arc<Mutex<Vec<String>>>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let Ok(clone) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(clone);
    let mut content_length = 0usize;
    let mut line = String::new();
    if reader.read_line(&mut line).unwrap_or(0) == 0 {
        return;
    }
    loop {
        line.clear();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("content-length:") {
            content_length = rest.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; content_length];
    if reader.read_exact(&mut body).is_err() {
        return;
    }
    requests
        .lock()
        .unwrap()
        .push(String::from_utf8_lossy(&body).to_string());
    let response = responses
        .lock()
        .unwrap()
        .pop_front()
        .unwrap_or_else(|| r#"{"action":"no_reply"}"#.to_string());
    let completion = serde_json::json!({
        "choices": [{"message": {"role": "assistant", "content": response}}]
    })
    .to_string();
    let reply = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        completion.len(),
        completion
    );
    let _ = stream.write_all(reply.as_bytes());
    let _ = stream.flush();
}

fn request_content(body: &str) -> (String, String) {
    let value: serde_json::Value = serde_json::from_str(body).unwrap();
    let messages = value["messages"].as_array().unwrap();
    (
        messages[0]["content"].as_str().unwrap().to_string(),
        messages[1]["content"].as_str().unwrap().to_string(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn broker_and_reviewer_end_to_end_over_openai_compatible_http() {
    let stub = HttpStub::start();
    let client: Arc<dyn ChatModel> = Arc::new(
        OpenAiCompatClient::new(
            stub.base_url.clone(),
            Some("test-key".to_string()),
            "test-model",
        )
        .unwrap(),
    );
    let dir_b = tempfile::tempdir().unwrap();
    let b = Daemon::init_with_options(
        dir_b.path(),
        "Bob",
        PASS,
        DaemonOptions::tcp_only()
            .with_reviewer(client.clone())
            .with_transport(TransportOptions::tcp_only())
            .with_broker(BrokerOptions::new(client).with_auto_draft(true)),
    )
    .unwrap();
    let dir_a = tempfile::tempdir().unwrap();
    let a = Daemon::init_with_options(
        dir_a.path(),
        "Alice",
        PASS,
        DaemonOptions::tcp_only().with_transport(TransportOptions::tcp_only()),
    )
    .unwrap();
    let (_host, b_listener) = pair(&a, &b).await;
    b.set_preset(a.agent_id(), TrustPreset::Collaborator, now())
        .unwrap();
    let rule = b
        .set_rule(
            a.agent_id(),
            RuleEffect::Allow,
            vec![Capability::ChatSend],
            vec!["message".to_string()],
            "Allow scheduling replies.",
            None,
            peergent::RuleExpiry::Permanent,
            now(),
        )
        .unwrap();

    stub.push(&tool_call(1_000, 7_000));
    stub.push(&propose("Thursday afternoon (14:00-17:00) is free."));
    stub.push(r#"{"decision":"ask","reason":"human approval required"}"#);

    deliver_text(&a, &b, &b_listener, "Are you free Thursday afternoon?").await;
    wait_until(&b, "broker hold over http stub", || {
        b.pending_approvals().map(|p| p.len()).unwrap_or(0) == 1
            && audit_events(&b).contains(&"broker_drafted".to_string())
    })
    .await;

    // Broker reply is held, never auto-delivered, through the real HTTP client
    // path.
    let pending = b.pending_approvals().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].trigger, "reviewer_ask");
    assert_eq!(
        pending[0].draft.parts,
        vec![text("Thursday afternoon (14:00-17:00) is free.")]
    );

    let bodies = stub.requests();
    assert_eq!(bodies.len(), 3, "broker x2 + reviewer x1");
    let (system0, user0) = request_content(&bodies[0]);
    assert!(system0.contains("UNTRUSTED"));
    assert!(user0.contains(AUTO_DRAFT_TASK));
    assert!(user0.contains("Are you free Thursday afternoon?"));
    let (_, user1) = request_content(&bodies[1]);
    assert!(
        user1.contains("calendar_freebusy") && user1.contains("\"busy\":true"),
        "broker second step must carry free/busy slots: {user1}"
    );
    let (_, review_user) = request_content(&bodies[2]);
    assert!(review_user.contains("Are you free Thursday afternoon?"));
    assert!(review_user.contains("\"draft_origin\": \"broker_auto\""));
    assert!(review_user.contains("Thursday afternoon (14:00-17:00) is free."));
    assert!(
        !review_user.contains(&rule.id),
        "reviewer must not receive rules: {review_user}"
    );
    assert!(
        !review_user.contains("Allow scheduling replies."),
        "reviewer must not receive rule text: {review_user}"
    );
    assert!(!review_user.contains("user_request"), "{review_user}");

    let events = audit_events(&b);
    assert!(events.contains(&"broker_tool_used".to_string()));
    assert!(!events.contains(&"draft_sent".to_string()));
    let held = audit_details(&b, "draft_held");
    assert_eq!(held.len(), 1);
    assert_eq!(held[0]["trigger"], "reviewer_ask");
    assert_eq!(held[0]["origin"], "broker_auto");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rate_limited_window_blocks_broker_generation_before_model_call() {
    let model = Arc::new(QueueModel::default());
    let (_dir_a, a) = init_with_broker(
        "Alice",
        BrokerOptions::new(model.clone()).with_auto_draft(false),
    );
    let (_dir_b, b) = init("Bob");
    let (_host, _listener) = pair(&a, &b).await;
    b.set_preset(a.agent_id(), TrustPreset::Collaborator, now())
        .unwrap();
    let base = now();
    for index in 0..peergent_store::UNTRUSTED_SUBMISSION_MAX_PER_WINDOW {
        let outcome = a
            .submit_host_agent_draft(
                b.agent_id(),
                vec![text(&format!("held draft {index}"))],
                None,
                base,
            )
            .await
            .unwrap();
        assert!(matches!(outcome, SubmitOutcome::Held { .. }), "{outcome:?}");
    }
    let draft = a.ask(b.agent_id(), "Coordinate dinner").await.unwrap();
    assert!(
        matches!(&draft.outcome, BrokerDraftOutcome::Denied { reason } if reason == "rate limit exceeded"),
        "expected rate limit denial, got {:?}",
        draft.outcome
    );
    assert_eq!(draft.steps, 0);
    assert!(
        model.requests().is_empty(),
        "model must not be called when rate limited"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn broker_precheck_denied_outputs_consume_shared_cost_budget() {
    let model = Arc::new(QueueModel::default());
    for _ in 0..12 {
        model.push(&propose("my secret is sk-abcdefghijklmnopqrstuvwxyz123456"));
    }
    let (_dir_a, a) = init_with_broker("Alice", BrokerOptions::new(model.clone()));
    let (_dir_b, b) = init("Bob");
    let (_host, _listener) = pair(&a, &b).await;
    let base = now();
    for index in 0..10 {
        let draft = a.ask(b.agent_id(), &format!("task {index}")).await.unwrap();
        assert!(
            matches!(&draft.outcome, BrokerDraftOutcome::Denied { reason } if reason.starts_with("precheck failed")),
            "expected precheck denial, got {:?}",
            draft.outcome
        );
    }
    assert_eq!(model.requests().len(), 10);
    for index in 10..12 {
        let draft = a.ask(b.agent_id(), &format!("task {index}")).await.unwrap();
        assert!(
            matches!(&draft.outcome, BrokerDraftOutcome::Denied { reason } if reason == "rate limit exceeded"),
            "expected rate limit denial, got {:?}",
            draft.outcome
        );
    }
    assert_eq!(
        model.requests().len(),
        10,
        "precheck-denied broker outputs must count against the shared cost budget"
    );
    let _ = base;
}
