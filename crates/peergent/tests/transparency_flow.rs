use std::{
    collections::VecDeque,
    os::unix::fs::PermissionsExt,
    sync::{Arc, Mutex},
    time::Duration,
};

use peergent::{
    BrokerDraftOutcome, BrokerOptions, ConnectorRuntime, Daemon, DaemonOptions, PairingHost,
    SubmitOutcome, TransportListener, TransportOptions,
};
use peergent_connector::{
    CALENDAR_HTTP_KIND, ConnectorActionClient, ConnectorError, ConnectorErrorCode,
    PlannedConnectorAction, WorkerPing, link_account, vault_path,
};
use peergent_core::{ConnectorAction, Part, TrustPreset};
use peergent_llm::{ChatModel, ChatRequest, LlmError};

const PASS: &str = "transparency-flow-test-passphrase";
const VAULT_PASS: &str = "transparency-vault-passphrase-123";
const PEER_CANARY: &str = "PEER_TEXT_CANARY_8f2c1d";
const DRAFT_CANARY: &str = "HELD_DRAFT_CANARY_7a91bc";
const TEMPLATE_CANARY: &str = "TEMPLATE_TEXT_CANARY_4d22ee";
const SECRET_CANARY: &str = "CONNECTOR_SECRET_CANARY_91ab77";

fn now() -> u64 {
    peergent::util::now_ms()
}

fn text(body: &str) -> Part {
    Part::Text {
        text: body.to_string(),
    }
}

#[derive(Default)]
struct QueueModel {
    responses: Mutex<VecDeque<String>>,
    requests: Mutex<Vec<ChatRequest>>,
}

impl QueueModel {
    fn push(&self, raw: &str) {
        self.responses.lock().unwrap().push_back(raw.to_string());
    }
}

impl ChatModel for QueueModel {
    fn complete(&self, request: &ChatRequest) -> Result<String, LlmError> {
        self.requests.lock().unwrap().push(request.clone());
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .map(Ok)
            .unwrap_or_else(|| Err(LlmError::Model("no scripted response".to_string())))
    }
}

#[derive(Default)]
struct NoopConnector;

impl ConnectorActionClient for NoopConnector {
    fn ping(&self) -> Result<WorkerPing, ConnectorError> {
        Ok(WorkerPing {
            version: 1,
            accounts: 1,
        })
    }

    fn plan(
        &self,
        _account_handle: &str,
        _action: &ConnectorAction,
    ) -> Result<PlannedConnectorAction, ConnectorError> {
        Err(ConnectorError::new(ConnectorErrorCode::WorkerUnavailable))
    }

    fn execute(
        &self,
        _account_handle: &str,
        _planned: &PlannedConnectorAction,
    ) -> Result<Vec<peergent_llm::FreeBusySlot>, ConnectorError> {
        Err(ConnectorError::new(ConnectorErrorCode::WorkerUnavailable))
    }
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

fn setup_vault(data_dir: &std::path::Path) -> (std::path::PathBuf, String) {
    let connectors = data_dir.join("connectors");
    std::fs::create_dir_all(&connectors).unwrap();
    std::fs::set_permissions(&connectors, std::fs::Permissions::from_mode(0o700)).unwrap();
    let pass = connectors.join("passphrase");
    std::fs::write(&pass, format!("{VAULT_PASS}\n")).unwrap();
    std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).unwrap();
    let vault = vault_path(data_dir);
    let meta = link_account(
        &vault,
        VAULT_PASS,
        CALENDAR_HTTP_KIND,
        "Work calendar",
        "https://calendar.example.com/freebusy",
        SECRET_CANARY,
        1_000,
    )
    .unwrap();
    (vault, meta.account_handle)
}

fn assert_absent(label: &str, haystack: &str, needles: &[&str]) {
    for needle in needles {
        assert!(
            !haystack.contains(needle),
            "{label} leaked forbidden canary {needle}: {haystack}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparency_canary_sweep_allowed_human_vs_forbidden_surfaces() {
    let model = Arc::new(QueueModel::default());
    let dir_a = tempfile::tempdir().unwrap();
    let a = Daemon::init(dir_a.path(), "Alice", PASS).unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let runtime = ConnectorRuntime::new(
        Arc::new(NoopConnector),
        vault_path(dir_b.path()),
        dir_b.path().join("connectors").join("passphrase"),
    );
    let b = Daemon::init_with_options(
        dir_b.path(),
        "Bob",
        PASS,
        DaemonOptions::tcp_only()
            .with_transport(TransportOptions::tcp_only())
            .with_broker(BrokerOptions::new(model.clone()))
            .with_connector(Arc::new(runtime)),
    )
    .unwrap();
    let (_vault, account_handle) = setup_vault(dir_b.path());
    let (_host, b_listener) = pair(&a, &b).await;
    b.set_preset(a.agent_id(), TrustPreset::Collaborator, now())
        .unwrap();

    // Template text is allowed on the MCP template listing by design.
    let t = now();
    let preview = b
        .preview_quick_reply_template(a.agent_id(), "Ack", TEMPLATE_CANARY, 1, t + 3_600_000, t)
        .unwrap();
    b.create_quick_reply_template(
        a.agent_id(),
        "Ack",
        TEMPLATE_CANARY,
        1,
        t + 3_600_000,
        &preview.template_hash,
        t,
    )
    .unwrap();

    // Peer message is stored/transcript-visible to the human; free-text draft is held.
    let (sent, inbound) = tokio::join!(
        a.submit_local_draft(b.agent_id(), vec![text(PEER_CANARY)], now()),
        b.accept_inbound(&b_listener, Duration::from_secs(10))
    );
    assert!(matches!(sent.unwrap(), SubmitOutcome::Sent { .. }));
    inbound.unwrap();
    model.push(&format!(
        r#"{{"action":"propose_reply","parts":[{{"type":"text","text":{}}}]}}"#,
        serde_json::to_string(DRAFT_CANARY).unwrap()
    ));
    let draft = b.ask(a.agent_id(), "Draft a reply").await.unwrap();
    assert!(matches!(draft.outcome, BrokerDraftOutcome::Held { .. }));

    // Allowed human approval surface carries the exact held draft text.
    let pending = b.pending_approvals().unwrap();
    assert_eq!(pending.len(), 1);
    assert!(
        pending[0]
            .draft
            .parts
            .iter()
            .filter_map(Part::text)
            .any(|body| body == DRAFT_CANARY)
    );

    // MCP-restricted AgentHandle: content-free pending metadata, status counts only,
    // template text intentionally listed (not a secret), never peer/draft/secret.
    let handle = peergent::AgentHandle::new(b.clone());
    let mcp_pending = serde_json::to_string(&handle.pending_approvals().unwrap()).unwrap();
    assert_absent(
        "mcp pending metadata",
        &mcp_pending,
        &[
            PEER_CANARY,
            DRAFT_CANARY,
            TEMPLATE_CANARY,
            SECRET_CANARY,
            VAULT_PASS,
        ],
    );
    assert!(mcp_pending.contains("approval_id"));
    let mcp_templates =
        serde_json::to_string(&handle.list_quick_reply_templates().unwrap()).unwrap();
    assert!(
        mcp_templates.contains(TEMPLATE_CANARY),
        "template text is intentionally visible to host agent selection"
    );
    assert_absent(
        "mcp templates",
        &mcp_templates,
        &[PEER_CANARY, DRAFT_CANARY, SECRET_CANARY, VAULT_PASS],
    );
    let mcp_status = serde_json::to_string(&handle.connector_status().unwrap()).unwrap();
    assert_absent(
        "mcp connector status",
        &mcp_status,
        &[
            PEER_CANARY,
            DRAFT_CANARY,
            TEMPLATE_CANARY,
            SECRET_CANARY,
            VAULT_PASS,
        ],
    );
    // Every other read-only AgentHandle accessor (the same data MCP status /
    // list_peers / audit_verify expose) stays free of content/secret canaries.
    let mcp_meta = format!(
        "{}|{}|{}|{}|{}|{}|{}|{:?}|{}|{:?}|{}",
        handle.agent_id(),
        handle.display_name(),
        handle.key_generation(),
        handle.postbox_enabled(),
        handle.has_reviewer(),
        handle.broker_mode(),
        handle.acp_agent().unwrap_or("off"),
        handle.list_peers().unwrap(),
        serde_json::to_string(&handle.quick_reply_policy_status().unwrap()).unwrap(),
        handle.postbox_outbox_counts().unwrap(),
        handle.audit_verify().unwrap(),
    );
    assert_absent(
        "mcp status/peers/audit metadata",
        &mcp_meta,
        &[
            PEER_CANARY,
            DRAFT_CANARY,
            TEMPLATE_CANARY,
            SECRET_CANARY,
            VAULT_PASS,
            &account_handle,
        ],
    );

    // Closed diagnostics: counts/flags only; no paths, secrets, or account lists.
    let diagnostics = serde_json::to_string(&b.connector_diagnostics()).unwrap();
    assert_absent(
        "connector diagnostics",
        &diagnostics,
        &[
            PEER_CANARY,
            DRAFT_CANARY,
            TEMPLATE_CANARY,
            SECRET_CANARY,
            VAULT_PASS,
            &account_handle,
            dir_b.path().to_str().unwrap(),
        ],
    );
    assert!(diagnostics.contains("\"vault_present\":true"));
    assert!(diagnostics.contains("\"catalog_accounts\":1"));

    // Audit JSON never stores peer text, held draft text, template text, connector
    // secret, vault passphrase, or local paths.
    let audit = b
        .audit_events()
        .unwrap()
        .into_iter()
        .map(|entry| format!("{} {}", entry.event, entry.detail_json))
        .collect::<Vec<_>>()
        .join("\n");
    assert_absent(
        "audit",
        &audit,
        &[
            PEER_CANARY,
            DRAFT_CANARY,
            TEMPLATE_CANARY,
            SECRET_CANARY,
            VAULT_PASS,
            &account_handle,
            dir_b.path().to_str().unwrap(),
        ],
    );

    // Peer transcript/message surface is allowed for the local human.
    let transcript = b
        .messages(a.agent_id())
        .unwrap()
        .into_iter()
        .map(|m| serde_json::to_string(&m.envelope.parts()).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(transcript.contains(PEER_CANARY));
}
