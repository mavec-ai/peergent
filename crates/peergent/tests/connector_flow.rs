use std::{
    collections::VecDeque,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use peergent::{
    BrokerDraftOutcome, BrokerOptions, ConnectorRuntime, Daemon, DaemonError, DaemonOptions,
    PairingHost, TransportListener, TransportOptions,
};
use peergent_connector::{
    CALENDAR_HTTP_KIND, ConnectorActionClient, ConnectorError, ConnectorErrorCode,
    PlannedConnectorAction, WorkerPing, link_account, vault_path,
};
use peergent_core::{CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ, ConnectorAction, Part, TrustPreset};
use peergent_llm::{ChatModel, ChatRequest, FreeBusyProvider, FreeBusySlot, LlmError};

const PASS: &str = "connector-flow-test-passphrase";
const VAULT_PASS: &str = "connector-vault-passphrase 123";
const CANARY_SECRET: &str = "canary-secret-TOKEN-9f3a2b1c";

fn now() -> u64 {
    peergent::util::now_ms()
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
            .map(Ok)
            .unwrap_or_else(|| Err(LlmError::Model("no scripted response".to_string())))
    }
}

struct PanicFreeBusy;

impl FreeBusyProvider for PanicFreeBusy {
    fn query(&self, _start_ms: u64, _end_ms: u64) -> Result<Vec<FreeBusySlot>, LlmError> {
        panic!("legacy free/busy provider must not be used when connector mode is active");
    }
}

struct MockConnectorClient {
    plan_calls: AtomicUsize,
    execute_calls: AtomicUsize,
    fail_plan: AtomicBool,
    fail_execute: AtomicBool,
}

impl MockConnectorClient {
    fn new() -> Self {
        Self {
            plan_calls: AtomicUsize::new(0),
            execute_calls: AtomicUsize::new(0),
            fail_plan: AtomicBool::new(false),
            fail_execute: AtomicBool::new(false),
        }
    }
}

impl ConnectorActionClient for MockConnectorClient {
    fn ping(&self) -> Result<WorkerPing, ConnectorError> {
        Ok(WorkerPing {
            version: 1,
            accounts: 1,
        })
    }

    fn plan(
        &self,
        account_handle: &str,
        action: &ConnectorAction,
    ) -> Result<PlannedConnectorAction, ConnectorError> {
        self.plan_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_plan.load(Ordering::SeqCst) {
            return Err(ConnectorError::new(ConnectorErrorCode::WorkerUnavailable));
        }
        let ConnectorAction::CalendarFreebusyRead { start_ms, end_ms } = action else {
            return Err(ConnectorError::new(ConnectorErrorCode::ActionNotAllowed));
        };
        let hash =
            peergent_connector::protocol::valid_planned_hash(&format!("sha256:{}", "0".repeat(64)));
        let _ = hash;
        let _ = account_handle;
        let _ = (start_ms, end_ms);
        Ok(PlannedConnectorAction {
            worker_action_id: "act_0123456789abcdef0123456789abcdef".to_string(),
            planned_hash: format!("sha256:{}", "a".repeat(64)),
            expires_at_ms: now() + 30_000,
        })
    }

    fn execute(
        &self,
        _account_handle: &str,
        _planned: &PlannedConnectorAction,
    ) -> Result<Vec<FreeBusySlot>, ConnectorError> {
        self.execute_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_execute.load(Ordering::SeqCst) {
            return Err(ConnectorError::new(ConnectorErrorCode::ProviderUnreachable));
        }
        // Distinct slot canary inside the 1000..7000 request window: audit may
        // carry request bounds + slot count, never slot bounds/busy contents.
        Ok(vec![FreeBusySlot {
            start_ms: 1_501,
            end_ms: 2_502,
            busy: true,
        }])
    }
}

fn text(body: &str) -> Part {
    Part::Text {
        text: body.to_string(),
    }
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

async fn deliver_text(from: &Daemon, to: &Daemon, to_listener: &TransportListener, body: &str) {
    let (sent, inbound) = tokio::join!(
        from.submit_local_draft(to.agent_id(), vec![text(body)], now()),
        to.accept_inbound(to_listener, Duration::from_secs(10))
    );
    sent.unwrap();
    inbound.unwrap();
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

fn audit_text(daemon: &Daemon) -> String {
    daemon
        .audit_events()
        .unwrap()
        .into_iter()
        .map(|entry| format!("{} {}", entry.event, entry.detail_json))
        .collect::<Vec<_>>()
        .join("\n")
}

fn setup_connector_files(data_dir: &Path) -> (String, std::path::PathBuf, std::path::PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let connectors = data_dir.join("connectors");
    std::fs::create_dir_all(&connectors).unwrap();
    std::fs::set_permissions(&connectors, std::fs::Permissions::from_mode(0o700)).unwrap();
    let passphrase_file = connectors.join("passphrase");
    std::fs::write(&passphrase_file, format!("{VAULT_PASS}\n")).unwrap();
    std::fs::set_permissions(&passphrase_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let vault = vault_path(data_dir);
    let meta = link_account(
        &vault,
        VAULT_PASS,
        CALENDAR_HTTP_KIND,
        "Work calendar",
        "https://calendar.example.com/freebusy",
        CANARY_SECRET,
        1_000,
    )
    .unwrap();
    (meta.account_handle, vault, passphrase_file)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connector_grants_gate_broker_tool_and_consume_uses() {
    let model = Arc::new(QueueModel::default());
    let mock = Arc::new(MockConnectorClient::new());
    let dir_a = tempfile::tempdir().unwrap();
    let a = Daemon::init(dir_a.path(), "Alice", PASS).unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let vault_file = vault_path(dir_b.path());
    let passphrase_file = dir_b.path().join("connectors").join("passphrase");
    let runtime = ConnectorRuntime::new(mock.clone(), vault_file, passphrase_file);
    let b = Daemon::init_with_options(
        dir_b.path(),
        "Bob",
        PASS,
        DaemonOptions::tcp_only()
            .with_transport(TransportOptions::tcp_only())
            .with_broker(BrokerOptions::new(model.clone()).with_freebusy(Arc::new(PanicFreeBusy)))
            .with_connector(Arc::new(runtime)),
    )
    .unwrap();
    let (_host, b_listener) = pair(&a, &b).await;
    b.set_preset(a.agent_id(), TrustPreset::Collaborator, now())
        .unwrap();

    // Long-lived daemon starts with connector mode off, then flips on once the
    // vault/passphrase files appear (no snapshot stub/provider).
    assert_eq!(b.connector_mode(), "off");
    let (account, _vault, _pass) = setup_connector_files(dir_b.path());
    assert_eq!(b.connector_mode(), "vault_worker");
    let diagnostics = b.connector_diagnostics();
    assert_eq!(diagnostics.mode, "vault_worker");
    assert!(diagnostics.vault_present);
    assert!(diagnostics.passphrase_present);
    assert_eq!(diagnostics.catalog_state, "ok");
    assert_eq!(diagnostics.catalog_accounts, 1);
    assert_eq!(diagnostics.grants_active, 0);

    // No grant yet: broker calendar tool is denied with closed code; raw
    // provider is never used and the worker is never planned.
    model.push(&tool_call(1_000, 7_000));
    let err = b.ask(a.agent_id(), "Find a slot").await.unwrap_err();
    assert!(
        matches!(err, DaemonError::Llm(LlmError::ToolDenied(ref msg)) if msg == "grant_required"),
        "{err:?}"
    );
    assert_eq!(mock.plan_calls.load(Ordering::SeqCst), 0);
    assert_eq!(mock.execute_calls.load(Ordering::SeqCst), 0);
    let denied = audit_details(&b, "connector_action_denied");
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0]["reason"], "grant_required");
    assert_eq!(
        denied[0]["action_id"],
        CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ
    );

    // Preview/create grant.
    let t = now();
    let expires = t + 3_600_000;
    let preview = b
        .preview_connector_grant(
            a.agent_id(),
            &account,
            CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ,
            3_600_000,
            3,
            expires,
            t,
        )
        .unwrap();
    assert!(preview.replaces.is_none());
    assert_eq!(preview.account_label, "Work calendar");
    assert_eq!(preview.endpoint_host, "calendar.example.com");
    assert_eq!(preview.action_class, "read");
    assert!(preview.warnings.iter().any(|w| w == "worker_unchecked"));
    let grant = b
        .create_connector_grant(
            a.agent_id(),
            &preview.grant_id,
            &account,
            CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ,
            3_600_000,
            3,
            preview.created_at_ms,
            preview.expires_at_ms,
            &preview.grant_hash,
            None,
            t + 1,
        )
        .unwrap();
    assert_eq!(grant.uses_count, 0);
    assert_eq!(grant.max_uses, 3);
    let listed = b.list_connector_grants(a.agent_id(), t + 1).unwrap();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].usable);
    assert_eq!(listed[0].status, "active");

    // Supersede: stale expected active grant is rejected; matching id succeeds.
    let t2 = now();
    let preview2 = b
        .preview_connector_grant(
            a.agent_id(),
            &account,
            CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ,
            7_200_000,
            3,
            t2 + 7_200_000,
            t2,
        )
        .unwrap();
    assert_eq!(
        preview2.replaces.as_ref().map(|g| g.grant_id.as_str()),
        Some(grant.grant_id.as_str())
    );
    let stale = b.create_connector_grant(
        a.agent_id(),
        &preview2.grant_id,
        &account,
        CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ,
        7_200_000,
        3,
        preview2.created_at_ms,
        preview2.expires_at_ms,
        &preview2.grant_hash,
        None,
        t2 + 1,
    );
    assert!(matches!(stale, Err(DaemonError::ConnectorGrantStale)));
    let replaced = b
        .create_connector_grant(
            a.agent_id(),
            &preview2.grant_id,
            &account,
            CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ,
            7_200_000,
            3,
            preview2.created_at_ms,
            preview2.expires_at_ms,
            &preview2.grant_hash,
            Some(&grant.grant_id),
            t2 + 2,
        )
        .unwrap();
    let all = b.list_all_connector_grants(t2 + 2).unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(
        all.iter().filter(|g| g.usable).count(),
        1,
        "exactly one active grant per action"
    );
    let old = all
        .iter()
        .find(|g| g.grant_id == grant.grant_id)
        .expect("superseded grant listed");
    assert_eq!(old.revoke_reason.as_deref(), Some("superseded"));

    // Ask with grant: worker plan/execute used, one use consumed, slot reaches
    // model, audit records closed fields and no secret/passphrase canary.
    model.push(&tool_call(1_000, 7_000));
    model.push(&propose("Thursday works."));
    let draft = b.ask(a.agent_id(), "Find a slot").await.unwrap();
    assert!(matches!(draft.outcome, BrokerDraftOutcome::Held { .. }));
    assert_eq!(mock.plan_calls.load(Ordering::SeqCst), 1);
    assert_eq!(mock.execute_calls.load(Ordering::SeqCst), 1);
    assert!(
        model
            .requests()
            .last()
            .unwrap()
            .user
            .contains("\"busy\":true"),
        "executed slots must reach the broker prompt"
    );
    let used = audit_details(&b, "connector_action_used");
    assert_eq!(used.len(), 1);
    assert_eq!(used[0]["grant_id"], replaced.grant_id.as_str());
    assert_eq!(
        used[0]["action_id"],
        CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ
    );
    assert_eq!(used[0]["account_handle"], account.as_str());
    assert_eq!(used[0]["start_ms"], 1_000);
    assert_eq!(used[0]["end_ms"], 7_000);
    assert_eq!(used[0]["slots"], 1);
    assert_eq!(audit_details(&b, "broker_tool_used").len(), 1);
    let after_use = b
        .list_connector_grants(a.agent_id(), now())
        .unwrap()
        .into_iter()
        .find(|g| g.grant_id == replaced.grant_id)
        .unwrap();
    assert_eq!(after_use.uses_count, 1);
    assert_eq!(after_use.remaining_uses, 2);

    // Worker failure consumes the use (never refunded) and fails closed.
    mock.fail_execute.store(true, Ordering::SeqCst);
    model.push(&tool_call(1_000, 7_000));
    let err = b.ask(a.agent_id(), "Find another slot").await.unwrap_err();
    assert!(
        matches!(err, DaemonError::Llm(LlmError::ToolDenied(ref msg)) if msg == "provider_unreachable"),
        "{err:?}"
    );
    mock.fail_execute.store(false, Ordering::SeqCst);
    let failed = audit_details(&b, "connector_action_failed");
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0]["error_code"], "provider_unreachable");
    let after_fail = b
        .list_connector_grants(a.agent_id(), now())
        .unwrap()
        .into_iter()
        .find(|g| g.grant_id == replaced.grant_id)
        .unwrap();
    assert_eq!(after_fail.uses_count, 2, "failed use is not refunded");

    // Exhaust the last use, then the next call is denied grant_exhausted.
    mock.fail_execute.store(false, Ordering::SeqCst);
    model.push(&tool_call(1_000, 7_000));
    model.push(&propose("Last slot."));
    let ok = b.ask(a.agent_id(), "One more slot").await.unwrap();
    assert!(matches!(ok.outcome, BrokerDraftOutcome::Held { .. }));
    let before_calls = model.requests().len();
    model.push(&tool_call(1_000, 7_000));
    let err = b.ask(a.agent_id(), "Exhausted slot").await.unwrap_err();
    assert!(
        matches!(err, DaemonError::Llm(LlmError::ToolDenied(ref msg)) if msg == "grant_exhausted"),
        "{err:?}"
    );
    assert_eq!(model.requests().len(), before_calls + 1);
    assert_eq!(
        audit_details(&b, "connector_action_denied")
            .iter()
            .filter(|d| d["reason"] == "grant_exhausted")
            .count(),
        1
    );

    // Account revoke revokes all remaining grants and audits counts only.
    let revoked = b
        .revoke_connector_grants_for_account(&account, now())
        .unwrap();
    assert_eq!(revoked, vec![replaced.grant_id.clone()]);
    assert_eq!(b.connector_grants_active(now()).unwrap(), 0);
    let handle = peergent::AgentHandle::new(b.clone());
    let agent_status = handle.connector_status().unwrap();
    assert_eq!(agent_status.mode, "vault_worker");
    assert_eq!(agent_status.grants_active, 0);
    let audit = audit_text(&b);
    assert!(!audit.contains(CANARY_SECRET));
    assert!(!audit.contains(VAULT_PASS));
    assert!(
        !audit.contains("\"start_ms\":1501") && !audit.contains("\"end_ms\":2502"),
        "audit must not contain returned slot bounds: {audit}"
    );
    assert!(
        !audit.contains("\"busy\":"),
        "audit must not contain slot busy contents: {audit}"
    );
    let _ = b_listener;
    let _ = deliver_text;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connector_grant_usable_and_active_count_follow_relationship_capability() {
    let model = Arc::new(QueueModel::default());
    let mock = Arc::new(MockConnectorClient::new());
    let dir_a = tempfile::tempdir().unwrap();
    let a = Daemon::init(dir_a.path(), "Alice", PASS).unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let runtime = ConnectorRuntime::new(
        mock.clone(),
        vault_path(dir_b.path()),
        dir_b.path().join("connectors").join("passphrase"),
    );
    let b = Daemon::init_with_options(
        dir_b.path(),
        "Bob",
        PASS,
        DaemonOptions::tcp_only()
            .with_transport(TransportOptions::tcp_only())
            .with_broker(BrokerOptions::new(model.clone()).with_freebusy(Arc::new(PanicFreeBusy)))
            .with_connector(Arc::new(runtime)),
    )
    .unwrap();
    let (_host, _b_listener) = pair(&a, &b).await;
    b.set_preset(a.agent_id(), TrustPreset::Collaborator, now())
        .unwrap();
    let (account, _vault, _pass) = setup_connector_files(dir_b.path());
    let t = now();
    let preview = b
        .preview_connector_grant(
            a.agent_id(),
            &account,
            CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ,
            3_600_000,
            1,
            t + 3_600_000,
            t,
        )
        .unwrap();
    b.create_connector_grant(
        a.agent_id(),
        &preview.grant_id,
        &account,
        CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ,
        3_600_000,
        1,
        preview.created_at_ms,
        preview.expires_at_ms,
        &preview.grant_hash,
        None,
        t + 1,
    )
    .unwrap();
    let before = b.list_connector_grants(a.agent_id(), now()).unwrap();
    assert_eq!(before.len(), 1);
    assert!(before[0].usable, "collaborator grant should be usable");
    assert_eq!(before[0].status, "active");
    assert_eq!(b.connector_grants_active(now()).unwrap(), 1);
    assert_eq!(b.connector_diagnostics().grants_active, 1);

    b.set_preset(a.agent_id(), TrustPreset::Restricted, now())
        .unwrap();
    let after = b.list_connector_grants(a.agent_id(), now()).unwrap();
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].status, "active");
    assert!(
        !after[0].usable,
        "grant must not report usable after relationship capability removal"
    );
    let all = b.list_all_connector_grants(now()).unwrap();
    assert_eq!(all.len(), 1);
    assert!(!all[0].usable);
    assert_eq!(
        b.connector_grants_active(now()).unwrap(),
        0,
        "status active count must exclude capability-removed grants"
    );
    assert_eq!(b.connector_diagnostics().grants_active, 0);

    model.push(&tool_call(1_000, 7_000));
    let err = b.ask(a.agent_id(), "Find a slot").await.unwrap_err();
    assert!(
        matches!(
            err,
            DaemonError::Llm(LlmError::ToolDenied(ref msg))
                if msg == "capability calendar.freebusy.read is not granted by the relationship preset"
        ),
        "{err:?}"
    );
    assert_eq!(mock.plan_calls.load(Ordering::SeqCst), 0);
    assert_eq!(mock.execute_calls.load(Ordering::SeqCst), 0);
}

fn setup_caldav_connector_files(
    data_dir: &Path,
) -> (String, std::path::PathBuf, std::path::PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let connectors = data_dir.join("connectors");
    std::fs::create_dir_all(&connectors).unwrap();
    std::fs::set_permissions(&connectors, std::fs::Permissions::from_mode(0o700)).unwrap();
    let passphrase_file = connectors.join("passphrase");
    std::fs::write(&passphrase_file, format!("{VAULT_PASS}\n")).unwrap();
    std::fs::set_permissions(&passphrase_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let vault = vault_path(data_dir);
    let meta = link_account(
        &vault,
        VAULT_PASS,
        peergent_connector::CALENDAR_CALDAV_KIND,
        "Work CalDAV",
        "https://dav.example.com/calendars/work/",
        "caldav-user-canary-7f3a:caldav-pass-canary-9b2c",
        1_000,
    )
    .unwrap();
    (meta.account_handle, vault, passphrase_file)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn caldav_catalog_account_supports_daemon_grant_lifecycle_without_secret_leak() {
    let model = Arc::new(QueueModel::default());
    let mock = Arc::new(MockConnectorClient::new());
    let dir_a = tempfile::tempdir().unwrap();
    let a = Daemon::init(dir_a.path(), "Alice", PASS).unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let vault_file = vault_path(dir_b.path());
    let passphrase_file = dir_b.path().join("connectors").join("passphrase");
    let runtime = ConnectorRuntime::new(mock.clone(), vault_file, passphrase_file);
    let b = Daemon::init_with_options(
        dir_b.path(),
        "Bob",
        PASS,
        DaemonOptions::tcp_only()
            .with_transport(TransportOptions::tcp_only())
            .with_broker(BrokerOptions::new(model.clone()).with_freebusy(Arc::new(PanicFreeBusy)))
            .with_connector(Arc::new(runtime)),
    )
    .unwrap();
    let (_host, _b_listener) = pair(&a, &b).await;
    b.set_preset(a.agent_id(), TrustPreset::Collaborator, now())
        .unwrap();
    let (account, _vault, _pass) = setup_caldav_connector_files(dir_b.path());
    assert_eq!(b.connector_mode(), "vault_worker");
    let diagnostics = b.connector_diagnostics();
    assert_eq!(diagnostics.mode, "vault_worker");
    assert_eq!(diagnostics.catalog_state, "ok");
    assert_eq!(diagnostics.catalog_accounts, 1);

    let t = now();
    let preview = b
        .preview_connector_grant(
            a.agent_id(),
            &account,
            CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ,
            3_600_000,
            2,
            t + 3_600_000,
            t,
        )
        .unwrap();
    assert_eq!(preview.account_label, "Work CalDAV");
    assert_eq!(preview.endpoint_host, "dav.example.com");
    assert!(preview.replaces.is_none());
    let grant = b
        .create_connector_grant(
            a.agent_id(),
            &preview.grant_id,
            &account,
            CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ,
            3_600_000,
            2,
            preview.created_at_ms,
            preview.expires_at_ms,
            &preview.grant_hash,
            None,
            t + 1,
        )
        .unwrap();
    assert_eq!(grant.account_handle, account);
    let listed = b.list_connector_grants(a.agent_id(), t + 1).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].grant_id, grant.grant_id);
    assert_eq!(listed[0].status, "active");
    assert!(listed[0].usable);
    assert_eq!(b.connector_diagnostics().grants_active, 1);

    let (revoked, newly_revoked) = b.revoke_connector_grant(&grant.grant_id, t + 2).unwrap();
    assert!(newly_revoked);
    assert_eq!(revoked.grant_id, grant.grant_id);
    let after = b.list_connector_grants(a.agent_id(), t + 2).unwrap();
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].status, "revoked");
    assert!(!after[0].usable);
    assert_eq!(b.connector_diagnostics().grants_active, 0);

    let audit = audit_text(&b);
    assert!(!audit.contains("caldav-user-canary-7f3a"));
    assert!(!audit.contains("caldav-pass-canary-9b2c"));
    assert!(!audit.contains("/calendars/work/"));
    assert!(!audit.contains("Y2FsZGF2LXVzZXItY2FuYXJ5"));
}
