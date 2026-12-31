use std::{
    collections::VecDeque,
    sync::{Arc, Condvar, Mutex},
    time::Duration,
};

use peergent::{
    AcpAgentSpec, AcpRuntime, ApprovalDecision, BrokerDraftOutcome, BrokerOptions, Daemon,
    DaemonError, DaemonOptions, MessageDirection, PairingHost, ResolveOutcome, StoredMessage,
    SubmitOutcome, TransportListener, TransportOptions,
};
use peergent_core::{Capability, Part, RelationshipMode, RuleEffect, TrustPreset};
use peergent_llm::{ChatModel, ChatRequest, LlmError};
use tempfile::TempDir;

const PASS: &str = "direct-flow-test-passphrase";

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

/// Blocks inside `complete` until released, recording that it started.
struct GatedModel {
    started: Arc<(Mutex<bool>, Condvar)>,
    release: Arc<(Mutex<bool>, Condvar)>,
    response: String,
}

impl ChatModel for GatedModel {
    fn complete(&self, _request: &ChatRequest) -> Result<String, LlmError> {
        {
            let (lock, cv) = &*self.started;
            *lock.lock().unwrap() = true;
            cv.notify_all();
        }
        {
            let (lock, cv) = &*self.release;
            let mut released = lock.lock().unwrap();
            while !*released {
                released = cv.wait(released).unwrap();
            }
        }
        Ok(self.response.clone())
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

fn init_with_reviewer(name: &str, reviewer: Arc<dyn ChatModel>) -> (TempDir, Daemon) {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::init_with_options(
        dir.path(),
        name,
        PASS,
        DaemonOptions::tcp_only()
            .with_reviewer(reviewer)
            .with_transport(TransportOptions::tcp_only()),
    )
    .unwrap();
    (dir, daemon)
}

#[cfg(unix)]
fn init_with_acp(name: &str, acp: AcpRuntime) -> (TempDir, Daemon) {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::init_with_options(
        dir.path(),
        name,
        PASS,
        DaemonOptions::tcp_only()
            .with_acp(acp)
            .with_transport(TransportOptions::tcp_only()),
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

fn outbound_messages(daemon: &Daemon, peer: &str) -> Vec<StoredMessage> {
    daemon
        .messages(peer)
        .unwrap()
        .into_iter()
        .filter(|message| message.direction == MessageDirection::Outbound)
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

fn assert_draft_audits_have_no_mode(daemon: &Daemon) {
    for entry in daemon.audit_events().unwrap() {
        if !matches!(
            entry.event.as_str(),
            "draft_sent"
                | "draft_queued"
                | "draft_held"
                | "draft_blocked"
                | "draft_denied"
                | "draft_delivery_failed"
                | "approval_approved"
                | "draft_coalesced"
        ) {
            continue;
        }
        let detail: serde_json::Value = serde_json::from_str(&entry.detail_json).unwrap();
        assert!(
            detail.get("mode").is_none(),
            "{} must not carry mode: {detail}",
            entry.event
        );
        assert_ne!(
            detail["trigger"].as_str(),
            Some("direct"),
            "{} must not use direct trigger: {detail}",
            entry.event
        );
        assert_ne!(
            detail["trigger"].as_str(),
            Some("reviewer_allow"),
            "{} must not use reviewer_allow trigger: {detail}",
            entry.event
        );
        assert!(
            !detail
                .as_object()
                .is_some_and(|object| object.values().any(|value| value == "direct")),
            "{} must not mention direct mode: {detail}",
            entry.event
        );
    }
}

fn propose(body: &str) -> String {
    format!(
        r#"{{"action":"propose_reply","parts":[{{"type":"text","text":{}}}]}}"#,
        serde_json::to_string(body).unwrap()
    )
}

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

#[cfg(unix)]
fn fake_acp_agent_script(dir: &std::path::Path) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;

    let script_path = dir.join("fake-acp-agent.py");
    let script = r#"#!/usr/bin/env python3
import json
import sys

def send(payload):
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        request = json.loads(line)
    except Exception:
        continue
    method = request.get("method")
    request_id = request.get("id")
    if method == "initialize":
        send({
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "protocolVersion": 1,
                "agentCapabilities": {},
                "agentInfo": {"name": "fake-acp", "version": "1.0"},
            },
        })
    elif method == "session/new":
        send({
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {"sessionId": "sess-1"},
        })
    elif method == "session/prompt":
        send({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": "sess-1",
                "update": {
                    "sessionUpdate": "agent_message_chunk",
                    "content": {"type": "text", "text": "ACP draft never auto-send"},
                },
            },
        })
        send({
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {"stopReason": "end_turn"},
        })
    elif request_id is not None:
        send({"jsonrpc": "2.0", "id": request_id, "result": {}})
"#;
    std::fs::write(&script_path, script).unwrap();
    let mut permissions = std::fs::metadata(&script_path).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&script_path, permissions).unwrap();
    script_path
}

#[tokio::test]
async fn set_mode_is_storage_only_audited_idempotent_and_rejects_unknown_or_revoked() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let (_host, _listener) = pair(&a, &b).await;

    let before = b.peer(a.agent_id()).unwrap();
    assert_eq!(before.relationship.mode, RelationshipMode::Mediated);

    let updated = b
        .set_mode(a.agent_id(), RelationshipMode::Direct, 20_000)
        .unwrap();
    assert_eq!(updated.relationship.mode, RelationshipMode::Direct);
    assert!(updated.relationship.revision > before.relationship.revision);
    assert_eq!(updated.relationship.updated_at_ms, 20_000);
    assert_eq!(updated.relationship.preset, before.relationship.preset);
    let events = audit_details(&b, "relationship_mode_changed");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["old_mode"], "mediated");
    assert_eq!(events[0]["new_mode"], "direct");
    assert_eq!(events[0]["rel_id"], updated.relationship.id);
    assert_eq!(events[0]["peer_agent_id"], a.agent_id());
    // Deprecated storage API only: switching mode sends/queues/holds nothing.
    assert!(b.messages(a.agent_id()).unwrap().is_empty());
    assert!(outbound_messages(&b, a.agent_id()).is_empty());
    assert!(b.pending_approvals().unwrap().is_empty());
    assert!(audit_details(&b, "draft_sent").is_empty());
    assert!(audit_details(&b, "draft_held").is_empty());
    assert!(audit_details(&b, "draft_queued").is_empty());

    // Idempotent: same mode does not bump revision or add another audit row.
    let same = b
        .set_mode(a.agent_id(), RelationshipMode::Direct, 20_100)
        .unwrap();
    assert_eq!(same.relationship.revision, updated.relationship.revision);
    assert_eq!(audit_details(&b, "relationship_mode_changed").len(), 1);

    // Unknown peer.
    assert!(matches!(
        b.set_mode("prg_missing", RelationshipMode::Direct, 20_200)
            .unwrap_err(),
        DaemonError::RelationshipNotFound(_)
    ));

    // Revoked relationships cannot change stored mode.
    b.revoke(a.agent_id(), 21_000).unwrap();
    assert!(matches!(
        b.set_mode(a.agent_id(), RelationshipMode::Mediated, 21_100)
            .unwrap_err(),
        DaemonError::RelationshipNotActive
    ));
    assert_eq!(
        b.peer(a.agent_id()).unwrap().relationship.mode,
        RelationshipMode::Direct
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_mode_does_not_autosend_host_draft_and_local_send_works_in_any_mode() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let (_host, b_listener) = pair(&a, &b).await;
    let b_listener = Arc::new(b_listener);
    a.set_mode(b.agent_id(), RelationshipMode::Direct, now())
        .unwrap();
    b.set_mode(a.agent_id(), RelationshipMode::Direct, now())
        .unwrap();

    let held = a
        .submit_host_agent_draft(b.agent_id(), vec![text("host draft")], None, now())
        .await
        .unwrap();
    let approval_id = match held {
        SubmitOutcome::Held {
            approval_id,
            code,
            reason,
        } => {
            assert_eq!(code, "human_approval_required");
            assert_eq!(reason, "Human approval required before sending.");
            approval_id
        }
        other => panic!("expected Held under Direct, got {other:?}"),
    };
    assert_eq!(a.pending_approvals().unwrap().len(), 1);
    assert_eq!(a.pending_approvals().unwrap()[0].id, approval_id);
    assert_eq!(
        a.pending_approvals().unwrap()[0].trigger,
        "human_approval_required"
    );
    assert!(b.messages(a.agent_id()).unwrap().is_empty());
    assert!(audit_details(&a, "draft_sent").is_empty());

    // A local human send works regardless of the stored mode.
    let accept = tokio::spawn({
        let b = b.clone();
        let listener = b_listener.clone();
        async move { b.accept_inbound(&listener, Duration::from_secs(3)).await }
    });
    let sent = a
        .submit_local_draft(b.agent_id(), vec![text("local while direct")], now())
        .await
        .unwrap();
    assert!(matches!(sent, SubmitOutcome::Sent { .. }));
    accept.await.unwrap().unwrap();
    assert_eq!(b.messages(a.agent_id()).unwrap().len(), 1);
    assert_eq!(a.pending_approvals().unwrap().len(), 1);

    a.set_mode(b.agent_id(), RelationshipMode::Mediated, now())
        .unwrap();
    let accept = tokio::spawn({
        let b = b.clone();
        let listener = b_listener.clone();
        async move { b.accept_inbound(&listener, Duration::from_secs(3)).await }
    });
    let sent = a
        .submit_local_draft(b.agent_id(), vec![text("local while mediated")], now())
        .await
        .unwrap();
    assert!(matches!(sent, SubmitOutcome::Sent { .. }));
    accept.await.unwrap().unwrap();
    assert_eq!(b.messages(a.agent_id()).unwrap().len(), 2);
    assert_eq!(a.pending_approvals().unwrap().len(), 1);
    assert_eq!(outbound_messages(&a, b.agent_id()).len(), 2);
    let sent_audits = audit_details(&a, "draft_sent");
    assert_eq!(sent_audits.len(), 2);
    assert!(
        sent_audits
            .iter()
            .all(|detail| detail["trigger"] == "local_interactive")
    );
    assert_draft_audits_have_no_mode(&a);
}

#[tokio::test]
async fn direct_mode_never_bypasses_reviewer_triage() {
    let reviewer = Arc::new(QueueModel::default());
    let (_da, a) = init_with_reviewer("Alice", reviewer.clone());
    let (_db, b) = init("Bob");
    let (_host, b_listener) = pair(&a, &b).await;
    a.set_mode(b.agent_id(), RelationshipMode::Direct, now())
        .unwrap();
    b.set_mode(a.agent_id(), RelationshipMode::Direct, now())
        .unwrap();

    reviewer.push(
        r#"{"decision":"allow","cited_rule_ids":["rule_fake"],"says_nothing_about_user":false,"reason":"covered","redactions":[]}"#,
    );
    let held = a
        .submit_host_agent_draft(b.agent_id(), vec![text("first")], None, now())
        .await
        .unwrap();
    match held {
        SubmitOutcome::Held {
            approval_id,
            code,
            reason,
        } => {
            assert_eq!(code, "reviewer_error");
            assert_eq!(reason, "Reviewer triage failed; human approval required.");
            assert_eq!(
                a.approval(&approval_id).unwrap().unwrap().trigger,
                "reviewer_error"
            );
        }
        other => panic!("expected Held reviewer_error, got {other:?}"),
    }
    assert_eq!(reviewer.requests().len(), 1);
    assert!(b.messages(a.agent_id()).unwrap().is_empty());

    reviewer.push(r#"{"decision":"deny","reason":"MODEL_PROSE_DIRECT"}"#);
    let denied = a
        .submit_host_agent_draft(b.agent_id(), vec![text("second")], None, now())
        .await
        .unwrap();
    match denied {
        SubmitOutcome::Denied { code, reason } => {
            assert_eq!(code, "reviewer_deny");
            assert_eq!(reason, "reviewer triage denied the draft");
        }
        other => panic!("expected Denied, got {other:?}"),
    }
    assert_eq!(reviewer.requests().len(), 2);
    assert_eq!(a.pending_approvals().unwrap().len(), 1);
    assert!(b.messages(a.agent_id()).unwrap().is_empty());
    assert!(audit_details(&a, "draft_sent").is_empty());
    let denied_detail = audit_details(&a, "draft_denied").pop().unwrap();
    assert_eq!(denied_detail["kind"], "reviewer_deny");
    assert_eq!(denied_detail["origin"], "host_agent_mcp");
    assert!(denied_detail.get("mode").is_none());

    // Local human sends still bypass reviewer and hold, even in stored Direct mode.
    let accept = tokio::spawn({
        let b = b.clone();
        async move { b.accept_inbound(&b_listener, Duration::from_secs(3)).await }
    });
    let sent = a
        .submit_local_draft(b.agent_id(), vec![text("human direct")], now())
        .await
        .unwrap();
    assert!(matches!(sent, SubmitOutcome::Sent { .. }));
    accept.await.unwrap().unwrap();
    assert_eq!(reviewer.requests().len(), 2);
    assert_eq!(b.messages(a.agent_id()).unwrap().len(), 1);
    let sent_audits = audit_details(&a, "draft_sent");
    assert_eq!(sent_audits.len(), 1);
    assert_eq!(sent_audits[0]["trigger"], "local_interactive");
    assert!(
        a.audit_events()
            .unwrap()
            .iter()
            .all(|entry| !entry.detail_json.contains("MODEL_PROSE_DIRECT"))
    );
    assert_draft_audits_have_no_mode(&a);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_mode_manual_broker_ask_holds_and_requires_human_approval() {
    let model = Arc::new(QueueModel::default());
    model.push(&propose("Yes, Thursday works"));
    let (_da, a) = init("Alice");
    let (_db, b) = init_with_broker("Bob", BrokerOptions::new(model.clone()));
    let (host, b_listener) = pair(&a, &b).await;
    a.set_mode(b.agent_id(), RelationshipMode::Direct, now())
        .unwrap();
    b.set_mode(a.agent_id(), RelationshipMode::Direct, now())
        .unwrap();

    // A sends one message to B so B has latest-inbound broker context.
    let accept = tokio::spawn({
        let b = b.clone();
        async move { b.accept_inbound(&b_listener, Duration::from_secs(3)).await }
    });
    let sent = a
        .submit_local_draft(b.agent_id(), vec![text("Are you free Thursday?")], now())
        .await
        .unwrap();
    assert!(matches!(sent, SubmitOutcome::Sent { .. }));
    accept.await.unwrap().unwrap();

    // B asks the broker under stored Direct mode: it must hold, never send.
    let draft = b.ask(a.agent_id(), "Reply yes").await.unwrap();
    let approval_id = match draft.outcome {
        BrokerDraftOutcome::Held { approval_id, .. } => approval_id,
        other => panic!("expected Held broker outcome under Direct, got {other:?}"),
    };
    assert!(b.pending_approvals().unwrap().len() == 1);
    assert_eq!(
        b.pending_approvals().unwrap()[0].trigger,
        "human_approval_required"
    );
    assert_eq!(model.requests().len(), 1);
    assert!(outbound_messages(&b, a.agent_id()).is_empty());
    assert!(a.messages(b.agent_id()).unwrap().len() == 1);
    assert!(audit_details(&b, "draft_sent").is_empty());
    let drafted = audit_details(&b, "broker_drafted");
    assert_eq!(drafted.last().unwrap()["outcome"], "held");

    // Human approval is still the only way to deliver it.
    let accept_a = tokio::spawn({
        let a = a.clone();
        async move {
            a.accept_inbound(host.listener(), Duration::from_secs(3))
                .await
        }
    });
    let resolved = b
        .resolve_approval(&approval_id, ApprovalDecision::Approve, Some("ok"), now())
        .await
        .unwrap();
    assert!(matches!(resolved, ResolveOutcome::Sent { .. }));
    let inbound = accept_a.await.unwrap().unwrap();
    assert_eq!(inbound.envelope.parts, vec![text("Yes, Thursday works")]);
    assert!(b.pending_approvals().unwrap().is_empty());
    assert_eq!(outbound_messages(&b, a.agent_id()).len(), 1);
    let sent_audits = audit_details(&b, "draft_sent");
    assert_eq!(sent_audits.len(), 1);
    assert_eq!(sent_audits[0]["trigger"], "human_approval");
    assert_eq!(sent_audits[0]["approval_id"], approval_id);
    assert_draft_audits_have_no_mode(&b);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_mode_auto_draft_is_not_suppressed_and_holds() {
    let model = Arc::new(QueueModel::default());
    model.push(&propose("auto reply"));
    let (_da, a) = init("Alice");
    let (_db, b) = init_with_broker(
        "Bob",
        BrokerOptions::new(model.clone()).with_auto_draft(true),
    );
    let (_host, b_listener) = pair(&a, &b).await;
    a.set_mode(b.agent_id(), RelationshipMode::Direct, now())
        .unwrap();
    b.set_mode(a.agent_id(), RelationshipMode::Direct, now())
        .unwrap();

    let accept = tokio::spawn({
        let b = b.clone();
        async move { b.accept_inbound(&b_listener, Duration::from_secs(3)).await }
    });
    let sent = a
        .submit_local_draft(b.agent_id(), vec![text("hello")], now())
        .await
        .unwrap();
    assert!(matches!(sent, SubmitOutcome::Sent { .. }));
    accept.await.unwrap().unwrap();

    wait_until(&b, "broker auto draft held", || {
        b.pending_approvals().map(|p| p.len()).unwrap_or(0) == 1
            && audit_details(&b, "broker_drafted").len() == 1
    })
    .await;
    assert_eq!(model.requests().len(), 1, "auto-draft must still run");
    let pending = b.pending_approvals().unwrap();
    assert_eq!(pending[0].draft.parts, vec![text("auto reply")]);
    assert_eq!(pending[0].trigger, "human_approval_required");
    assert!(outbound_messages(&b, a.agent_id()).is_empty());
    assert!(audit_details(&b, "draft_sent").is_empty());
    let drafted = audit_details(&b, "broker_drafted");
    assert_eq!(drafted[0]["source"], "auto");
    assert_eq!(drafted[0]["outcome"], "held");
    let suppressed = audit_details(&b, "broker_suppressed");
    assert!(
        suppressed
            .iter()
            .all(|detail| detail["reason"] != "direct_mode"),
        "{suppressed:?}"
    );
    let held_detail = audit_details(&b, "draft_held").pop().unwrap();
    assert_eq!(held_detail["origin"], "broker_auto");
    assert_eq!(held_detail["trigger"], "human_approval_required");
    assert!(held_detail.get("mode").is_none());
    assert_eq!(outbound_messages(&a, b.agent_id()).len(), 1);
    assert_draft_audits_have_no_mode(&b);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mode_switch_during_inflight_broker_still_holds_and_never_sends() {
    let started = Arc::new((Mutex::new(false), Condvar::new()));
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let model = Arc::new(GatedModel {
        started: started.clone(),
        release: release.clone(),
        response: propose("auto reply"),
    });
    let (_da, a) = init("Alice");
    let (_db, b) = init_with_broker("Bob", BrokerOptions::new(model).with_auto_draft(true));
    let (_host, b_listener) = pair(&a, &b).await;
    a.set_mode(b.agent_id(), RelationshipMode::Direct, now())
        .unwrap();

    let accept = tokio::spawn({
        let b = b.clone();
        async move { b.accept_inbound(&b_listener, Duration::from_secs(3)).await }
    });
    let sent = a
        .submit_local_draft(b.agent_id(), vec![text("trigger auto draft")], now())
        .await
        .unwrap();
    assert!(matches!(sent, SubmitOutcome::Sent { .. }));
    accept.await.unwrap().unwrap();

    {
        let (lock, cv) = &*started;
        let mut started_flag = lock.lock().unwrap();
        while !*started_flag {
            started_flag = cv.wait(started_flag).unwrap();
        }
    }
    b.set_mode(a.agent_id(), RelationshipMode::Direct, now())
        .unwrap();
    {
        let (lock, cv) = &*release;
        *lock.lock().unwrap() = true;
        cv.notify_all();
    }

    wait_until(&b, "auto-draft pipeline to finish", || {
        !audit_details(&b, "broker_drafted").is_empty()
            || !audit_details(&b, "broker_failed").is_empty()
    })
    .await;
    let drafted = audit_details(&b, "broker_drafted");
    assert_eq!(drafted.last().unwrap()["outcome"], "held");
    assert!(b.pending_approvals().unwrap().len() == 1);
    assert_eq!(
        b.pending_approvals().unwrap()[0].trigger,
        "human_approval_required"
    );
    assert!(outbound_messages(&b, a.agent_id()).is_empty());
    assert!(audit_details(&b, "draft_sent").is_empty());
    let blocked = audit_details(&b, "draft_blocked");
    assert!(
        blocked
            .iter()
            .all(|detail| detail["kind"] != "direct_mode" && detail["mode"] != "direct"),
        "{blocked:?}"
    );
    assert_eq!(outbound_messages(&a, b.agent_id()).len(), 1);
    assert_draft_audits_have_no_mode(&b);
}

#[tokio::test]
async fn direct_mode_precheck_still_blocks_local_and_host_drafts_without_mode_audit() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let (_host, _listener) = pair(&a, &b).await;
    a.set_mode(b.agent_id(), RelationshipMode::Direct, now())
        .unwrap();

    let secret = "sk-abcdefghijklmnopqrstuvwxyz012345";
    let outcome = a
        .submit_local_draft(b.agent_id(), vec![text(secret)], now())
        .await
        .unwrap();
    match outcome {
        SubmitOutcome::Denied { code, reason } => {
            assert_eq!(code, "precheck");
            assert!(reason.starts_with("precheck failed"), "{reason}");
        }
        other => panic!("expected Denied, got {other:?}"),
    }
    let host_outcome = a
        .submit_host_agent_draft(
            b.agent_id(),
            vec![text("my key sk-zyxwvutsrqponmlkjihgfedcba654321")],
            None,
            now(),
        )
        .await
        .unwrap();
    match host_outcome {
        SubmitOutcome::Denied { code, reason } => {
            assert_eq!(code, "precheck");
            assert!(reason.starts_with("precheck failed"), "{reason}");
        }
        other => panic!("expected Denied, got {other:?}"),
    }
    let blocked = audit_details(&a, "draft_blocked");
    assert_eq!(blocked.len(), 2);
    let last = &blocked[0];
    assert_eq!(last["kind"], "precheck");
    assert_eq!(last["origin"], "local_interactive");
    assert_eq!(last["reason"], "precheck failed");
    assert!(last.get("mode").is_none());
    assert!(
        last["violation_count"]
            .as_u64()
            .is_some_and(|count| count > 0)
    );
    assert_eq!(blocked[1]["origin"], "host_agent_mcp");
    assert_eq!(blocked[1]["reason"], "precheck failed");
    assert!(blocked[1].get("mode").is_none());
    assert!(a.messages(b.agent_id()).unwrap().is_empty());
    assert!(b.messages(a.agent_id()).unwrap().is_empty());
    assert!(a.pending_approvals().unwrap().is_empty());
    assert!(audit_details(&a, "draft_sent").is_empty());
    assert_draft_audits_have_no_mode(&a);
}

#[tokio::test]
async fn direct_mode_space_only_relationship_fails_closed() {
    let (dir_a, a) = init("Alice");
    let (_db, b) = init("Bob");
    let (_host, _listener) = pair(&a, &b).await;
    {
        let mut store = peergent_store::Store::open(&dir_a.path().join("peergent.sqlite")).unwrap();
        let mut stored = store
            .get_relationship_by_agent(b.agent_id())
            .unwrap()
            .unwrap();
        stored.relationship.space_only = true;
        store.upsert_relationship(&stored).unwrap();
    }
    assert!(a.peer(b.agent_id()).unwrap().relationship.space_only);
    a.set_mode(b.agent_id(), RelationshipMode::Direct, now())
        .unwrap();
    let err = a
        .submit_local_draft(b.agent_id(), vec![text("hi")], now())
        .await
        .unwrap_err();
    assert!(
        matches!(&err, DaemonError::InvalidRequest(msg) if msg.contains("chat.send")),
        "unexpected local error: {err:?}"
    );
    let host_err = a
        .submit_host_agent_draft(b.agent_id(), vec![text("hello")], None, now())
        .await
        .unwrap_err();
    assert!(
        matches!(&host_err, DaemonError::InvalidRequest(msg) if msg.contains("chat.send")),
        "unexpected host error: {host_err:?}"
    );
    assert!(outbound_messages(&a, b.agent_id()).is_empty());
    assert!(a.pending_approvals().unwrap().is_empty());
    assert!(audit_details(&a, "draft_sent").is_empty());
    assert!(audit_details(&a, "draft_held").is_empty());
    assert_draft_audits_have_no_mode(&a);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_mode_revoke_fails_closed_and_repair_restores_local_send() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let (_host, b_listener) = pair(&a, &b).await;
    a.set_mode(b.agent_id(), RelationshipMode::Direct, now())
        .unwrap();

    let accept = tokio::spawn({
        let b = b.clone();
        async move { b.accept_inbound(&b_listener, Duration::from_secs(3)).await }
    });
    let sent = a
        .submit_local_draft(b.agent_id(), vec![text("before revoke")], now())
        .await
        .unwrap();
    assert!(matches!(sent, SubmitOutcome::Sent { .. }));
    accept.await.unwrap().unwrap();

    a.revoke(b.agent_id(), now()).unwrap();
    let err = a
        .submit_local_draft(b.agent_id(), vec![text("after revoke")], now())
        .await
        .unwrap_err();
    assert!(matches!(err, DaemonError::RelationshipNotActive));
    let host_err = a
        .submit_host_agent_draft(b.agent_id(), vec![text("after revoke host")], None, now())
        .await
        .unwrap_err();
    assert!(matches!(host_err, DaemonError::RelationshipNotActive));
    assert_eq!(outbound_messages(&a, b.agent_id()).len(), 1);
    assert!(a.pending_approvals().unwrap().is_empty());

    // Re-pairing supersedes the old link; local human send works again immediately
    // regardless of the fresh relationship's stored (default) mode.
    let (_host2, b_listener2) = pair(&a, &b).await;
    let fresh = a.peer(b.agent_id()).unwrap();
    assert_eq!(fresh.relationship.mode, RelationshipMode::Mediated);
    assert_eq!(
        b.peer(a.agent_id()).unwrap().relationship.mode,
        RelationshipMode::Mediated
    );
    let accept2 = tokio::spawn({
        let b = b.clone();
        async move { b.accept_inbound(&b_listener2, Duration::from_secs(3)).await }
    });
    let sent = a
        .submit_local_draft(b.agent_id(), vec![text("after repair")], now())
        .await
        .unwrap();
    assert!(matches!(sent, SubmitOutcome::Sent { .. }));
    accept2.await.unwrap().unwrap();
    assert_eq!(b.messages(a.agent_id()).unwrap().len(), 1);
    let sent_audits = audit_details(&a, "draft_sent");
    assert_eq!(sent_audits.len(), 2);
    assert!(
        sent_audits
            .iter()
            .all(|detail| detail["trigger"] == "local_interactive")
    );
    assert_draft_audits_have_no_mode(&a);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_mode_pause_fails_closed_for_sends_and_pending_approval() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let (_host, b_listener) = pair(&a, &b).await;
    a.set_mode(b.agent_id(), RelationshipMode::Direct, now())
        .unwrap();

    let approval_id = match a
        .submit_host_agent_draft(b.agent_id(), vec![text("held draft")], None, now())
        .await
        .unwrap()
    {
        SubmitOutcome::Held { approval_id, .. } => approval_id,
        other => panic!("expected Held, got {other:?}"),
    };
    a.pause_relationship(b.agent_id(), now()).unwrap();
    assert!(matches!(
        a.submit_local_draft(b.agent_id(), vec![text("while paused")], now())
            .await,
        Err(DaemonError::RelationshipNotActive)
    ));
    assert!(matches!(
        a.submit_host_agent_draft(b.agent_id(), vec![text("host paused")], None, now())
            .await,
        Err(DaemonError::RelationshipNotActive)
    ));
    assert!(matches!(
        a.resolve_approval(&approval_id, ApprovalDecision::Approve, Some("ok"), now())
            .await,
        Err(DaemonError::RelationshipNotActive)
    ));
    assert_eq!(
        a.approval(&approval_id).unwrap().unwrap().status,
        peergent_core::ApprovalStatus::Pending
    );
    assert!(b.messages(a.agent_id()).unwrap().is_empty());
    assert!(audit_details(&a, "draft_sent").is_empty());

    a.resume_relationship(b.agent_id(), now()).unwrap();
    let accept = tokio::spawn({
        let b = b.clone();
        async move { b.accept_inbound(&b_listener, Duration::from_secs(3)).await }
    });
    let resolved = a
        .resolve_approval(&approval_id, ApprovalDecision::Approve, Some("ok"), now())
        .await
        .unwrap();
    assert!(matches!(resolved, ResolveOutcome::Sent { .. }));
    accept.await.unwrap().unwrap();
    assert_eq!(b.messages(a.agent_id()).unwrap().len(), 1);
    assert!(a.pending_approvals().unwrap().is_empty());
    let sent_audits = audit_details(&a, "draft_sent");
    assert_eq!(sent_audits.len(), 1);
    assert_eq!(sent_audits[0]["trigger"], "human_approval");
    assert_draft_audits_have_no_mode(&a);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_approval_stays_inert_across_mode_switch() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let (_host, b_listener) = pair(&a, &b).await;
    let b_listener = Arc::new(b_listener);

    let approval_id = match a
        .submit_host_agent_draft(b.agent_id(), vec![text("held draft")], None, now())
        .await
        .unwrap()
    {
        SubmitOutcome::Held { approval_id, .. } => approval_id,
        other => panic!("expected Held, got {other:?}"),
    };

    // Switching stored mode to Direct must not auto-send or alter the pending approval.
    a.set_mode(b.agent_id(), RelationshipMode::Direct, now())
        .unwrap();
    assert_eq!(a.pending_approvals().unwrap().len(), 1);
    assert!(b.messages(a.agent_id()).unwrap().is_empty());

    // A local send works while the old approval remains pending.
    let accept = tokio::spawn({
        let b = b.clone();
        let listener = b_listener.clone();
        async move { b.accept_inbound(&listener, Duration::from_secs(3)).await }
    });
    let sent = a
        .submit_local_draft(b.agent_id(), vec![text("local draft")], now())
        .await
        .unwrap();
    assert!(matches!(sent, SubmitOutcome::Sent { .. }));
    accept.await.unwrap().unwrap();
    assert_eq!(a.pending_approvals().unwrap().len(), 1);

    let accept = tokio::spawn({
        let b = b.clone();
        let listener = b_listener.clone();
        async move { b.accept_inbound(&listener, Duration::from_secs(3)).await }
    });
    let resolved = a
        .resolve_approval(&approval_id, ApprovalDecision::Approve, Some("ok"), now())
        .await
        .unwrap();
    assert!(matches!(resolved, ResolveOutcome::Sent { .. }));
    accept.await.unwrap().unwrap();
    assert!(a.pending_approvals().unwrap().is_empty());
    assert_eq!(b.messages(a.agent_id()).unwrap().len(), 2);
    let sent_audits = audit_details(&a, "draft_sent");
    assert_eq!(sent_audits.len(), 2);
    assert_eq!(sent_audits[0]["trigger"], "local_interactive");
    assert_eq!(sent_audits[1]["trigger"], "human_approval");
    assert_eq!(sent_audits[1]["approval_id"], approval_id);
    assert_draft_audits_have_no_mode(&a);
}

#[tokio::test]
async fn set_mode_preserves_preset_and_rules_without_authorizing_sends() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let (_host, _listener) = pair(&a, &b).await;
    let before = a.peer(b.agent_id()).unwrap();
    assert_eq!(before.relationship.preset, TrustPreset::Restricted);
    assert!(a.list_rules(b.agent_id()).unwrap().is_empty());
    let rule = a
        .set_rule(
            b.agent_id(),
            RuleEffect::Allow,
            vec![Capability::ChatSend],
            vec!["message".to_string()],
            "Allow chat messages.",
            None,
            peergent::RuleExpiry::Permanent,
            now(),
        )
        .unwrap();

    a.set_mode(b.agent_id(), RelationshipMode::Direct, now())
        .unwrap();
    let after = a.peer(b.agent_id()).unwrap();
    assert_eq!(after.relationship.preset, before.relationship.preset);
    assert_eq!(a.list_rules(b.agent_id()).unwrap(), vec![rule]);
    assert_eq!(after.relationship.mode, RelationshipMode::Direct);
    assert!(a.messages(b.agent_id()).unwrap().is_empty());
    assert!(audit_details(&a, "draft_sent").is_empty());
    assert_draft_audits_have_no_mode(&a);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_delivery_failure_audits_without_mode_or_direct_trigger() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let (_host, b_listener) = pair(&a, &b).await;
    a.set_mode(b.agent_id(), RelationshipMode::Direct, now())
        .unwrap();
    drop(b_listener);
    let err = a
        .submit_local_draft(b.agent_id(), vec![text("unreachable")], now())
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            DaemonError::Transport(_) | DaemonError::Io(_) | DaemonError::Timeout
        ),
        "unexpected error: {err:?}"
    );
    assert!(outbound_messages(&a, b.agent_id()).is_empty());
    assert!(a.pending_approvals().unwrap().is_empty());
    assert!(audit_details(&a, "draft_sent").is_empty());
    let failed = audit_details(&a, "draft_delivery_failed");
    let last = failed.last().unwrap();
    assert_eq!(last["trigger"], "local_interactive");
    assert!(last.get("mode").is_none());
    assert!(last.get("origin").is_none());
    assert!(last.get("error").is_none());
    assert!(last["error_code"].as_str().is_some_and(|e| !e.is_empty()));
    assert_draft_audits_have_no_mode(&a);
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_mode_does_not_autosend_acp_draft() {
    let script_dir = tempfile::tempdir().unwrap();
    let script = fake_acp_agent_script(script_dir.path());
    let runtime = AcpRuntime::new_unsandboxed_for_tests(AcpAgentSpec::new(
        "custom",
        script.to_string_lossy().to_string(),
        Vec::<String>::new(),
    ))
    .with_timeout(Duration::from_secs(10));
    let (_da, a) = init("Alice");
    let (_db, b) = init_with_acp("Bob", runtime);
    let (_host, b_listener) = pair(&a, &b).await;
    a.set_mode(b.agent_id(), RelationshipMode::Direct, now())
        .unwrap();
    b.set_mode(a.agent_id(), RelationshipMode::Direct, now())
        .unwrap();

    let accept = tokio::spawn({
        let b = b.clone();
        async move { b.accept_inbound(&b_listener, Duration::from_secs(3)).await }
    });
    let sent = a
        .submit_local_draft(b.agent_id(), vec![text("Can you confirm dinner?")], now())
        .await
        .unwrap();
    assert!(matches!(sent, SubmitOutcome::Sent { .. }));
    accept.await.unwrap().unwrap();

    let ask = b
        .ask_acp(a.agent_id(), "Reply to the peer")
        .await
        .expect("ACP fake should complete");
    assert_eq!(ask.agent, "custom");
    match ask.outcome {
        BrokerDraftOutcome::Held { approval_id, .. } => {
            let pending = b.pending_approvals().unwrap();
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].id, approval_id);
            assert_eq!(pending[0].trigger, "human_approval_required");
            assert_eq!(
                pending[0].draft.parts,
                vec![text("ACP draft never auto-send")]
            );
        }
        other => panic!("expected Held ACP outcome under Direct, got {other:?}"),
    }
    assert_eq!(outbound_messages(&b, a.agent_id()).len(), 0);
    assert_eq!(a.messages(b.agent_id()).unwrap().len(), 1);
    assert!(audit_details(&b, "draft_sent").is_empty());
    let drafted = audit_details(&b, "acp_drafted");
    assert_eq!(drafted.len(), 1);
    assert_eq!(drafted[0]["outcome"], "held");
    assert!(drafted[0].get("mode").is_none());
    let held = audit_details(&b, "draft_held");
    assert_eq!(held.len(), 1);
    assert_eq!(held[0]["origin"], "acp_ask");
    assert_eq!(held[0]["trigger"], "human_approval_required");
    assert!(held[0].get("mode").is_none());
    assert_draft_audits_have_no_mode(&b);
}
