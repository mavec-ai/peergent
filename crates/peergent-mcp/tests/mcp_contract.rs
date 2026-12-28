use peergent::{Daemon, MessageDirection, PairingHost};
use peergent_core::RelationshipMode;
use peergent_mcp::McpServer;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::BufReader;

const PASS: &str = "mcp-test-passphrase";

fn init(name: &str) -> (TempDir, Daemon) {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::init(dir.path(), name, PASS).unwrap();
    (dir, daemon)
}

async fn pair(a: &Daemon, b: &Daemon) -> TempDir {
    let host = PairingHost::start(
        a,
        "127.0.0.1:0",
        "Alice",
        60_000,
        peergent::util::now_ms(),
        false,
    )
    .await
    .unwrap();
    let code = host.invite_code().to_string();
    let b_listener = b.secure_listener("127.0.0.1:0").await.unwrap();
    let b_addr = b_listener.tcp_local_addr().unwrap().to_string();
    let (h, j) = tokio::join!(
        host.wait_for_peer(|_| true),
        b.join_invite(&code, &b_addr, |_| true)
    );
    h.unwrap();
    j.unwrap();
    // Keep the host's listener alive until the caller drops this guard.
    let dir = tempfile::tempdir().unwrap();
    drop(b_listener);
    drop(host);
    dir
}

async fn call(server: &McpServer, line: Value) -> Value {
    let response = server
        .handle_line(&line.to_string())
        .await
        .expect("request must produce a response");
    serde_json::from_str(&response).unwrap()
}

fn tool_text(response: &Value) -> String {
    response["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("missing tool text in {response}"))
        .to_string()
}

#[tokio::test]
async fn initialize_list_and_protocol_errors() {
    let (_dir, a) = init("Alice");
    let server = McpServer::new(a.clone());

    let init = call(
        &server,
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
    )
    .await;
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    assert!(init["result"]["capabilities"]["tools"].is_object());
    assert_eq!(init["result"]["serverInfo"]["name"], "peergent");

    assert!(
        server
            .handle_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .await
            .is_none()
    );

    let tools = call(
        &server,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
    )
    .await;
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names.len(),
        6,
        "MCP tool set must stay at six tools: {names:?}"
    );
    for expected in [
        "peergent_status",
        "peergent_list_peers",
        "peergent_list_rules",
        "peergent_send_draft",
        "peergent_pending",
        "peergent_audit_verify",
    ] {
        assert!(names.contains(&expected), "missing tool {expected}");
    }
    // The host agent must never be able to approve its own drafts, mutate
    // rules, or read raw peer messages through MCP.
    for forbidden in [
        "peergent_resolve",
        "peergent_approve",
        "peergent_set_rule",
        "peergent_delete_rule",
        "peergent_set_mode",
        "peergent_inbox",
        "peergent_record_user_message",
        "peergent_confirm_rule",
        "peergent_confirm_rule_proposal",
        "peergent_resolve_approval",
        "peergent_drop",
        "peergent_create_job",
        "peergent_cancel_job",
    ] {
        assert!(
            !names.contains(&forbidden),
            "forbidden tool exposed: {forbidden}"
        );
    }

    let ping = call(&server, json!({"jsonrpc":"2.0","id":3,"method":"ping"})).await;
    assert_eq!(ping["result"], json!({}));

    let unknown = call(
        &server,
        json!({"jsonrpc":"2.0","id":4,"method":"does/not/exist"}),
    )
    .await;
    assert_eq!(unknown["error"]["code"], -32601);

    let parse_error: Value =
        serde_json::from_str(&server.handle_line("not json at all").await.unwrap()).unwrap();
    assert_eq!(parse_error["error"]["code"], -32700);
    assert!(parse_error["id"].is_null());
}

#[tokio::test]
async fn send_draft_is_held_and_cannot_be_resolved_via_mcp() {
    let (_dir_a, a) = init("Alice");
    let (_dir_b, b) = init("Bob");
    let _guard = pair(&a, &b).await;
    let server = McpServer::new(a.clone());

    let status = call(
        &server,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"peergent_status","arguments":{}}}),
    )
    .await;
    assert_eq!(status["result"]["isError"], false);
    let status_body: Value = serde_json::from_str(&tool_text(&status)).unwrap();
    assert_eq!(status_body["agent_id"], a.agent_id());
    assert_eq!(status_body["peers"], 1);
    assert_eq!(status_body["review_mode"], "strict");
    assert_eq!(status_body["broker_mode"], "off");
    assert_eq!(status_body["acp_mode"], "off");
    assert_eq!(status_body["postbox_mode"], "off");
    assert_eq!(status_body["postbox_outbox_pending"], 0);
    assert_eq!(status_body["direct_peers"], 0);
    assert_eq!(status_body["protocol_version"], 3);

    let peers = call(
        &server,
        json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"peergent_list_peers","arguments":{}}}),
    )
    .await;
    let peers_body: Value = serde_json::from_str(&tool_text(&peers)).unwrap();
    let peer_items = peers_body["peers"].as_array().unwrap();
    assert_eq!(peer_items.len(), 1);
    assert_eq!(peer_items[0]["mode"], "mediated");
    assert_eq!(peer_items[0]["lower_security_tier"], false);
    assert_eq!(peer_items[0]["key_state"], "v3");
    assert_eq!(peer_items[0]["legacy_v2"], false);
    assert_eq!(peer_items[0]["endpoints"][0]["transport"], "tcp");
    assert!(
        peer_items[0]["listen_addr"]
            .as_str()
            .is_some_and(|addr| addr.starts_with("127.0.0.1:"))
    );

    let sent = call(
        &server,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"peergent_send_draft","arguments":{"peer": b.agent_id(), "text": "Which evenings work next week?", "request": "Coordinate dinner with Bob"}}}),
    )
    .await;
    assert_eq!(sent["result"]["isError"], false);
    let outcome: Value = serde_json::from_str(&tool_text(&sent)).unwrap();
    assert_eq!(outcome["status"], "held");
    let approval_id = outcome["approval_id"].as_str().unwrap().to_string();

    let pending = call(
        &server,
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"peergent_pending","arguments":{}}}),
    )
    .await;
    let pending_body: Value = serde_json::from_str(&tool_text(&pending)).unwrap();
    assert_eq!(pending_body["approvals"].as_array().unwrap().len(), 1);
    assert_eq!(pending_body["approvals"][0]["approval_id"], approval_id);

    // peergent_pending is strictly read-only: no approval, rule, user message,
    // or job state changes or is created through it.
    let rules_before = a.list_rules(b.agent_id()).unwrap();
    let messages_before = a.user_messages(b.agent_id()).unwrap();
    let jobs_before = a.list_ongoing_jobs(b.agent_id()).unwrap();
    let pending_again = call(
        &server,
        json!({"jsonrpc":"2.0","id":30,"method":"tools/call","params":{"name":"peergent_pending","arguments":{}}}),
    )
    .await;
    assert_eq!(pending_again["result"]["isError"], false);
    assert_eq!(
        a.approval(&approval_id).unwrap().unwrap().status,
        peergent_core::ApprovalStatus::Pending
    );
    assert_eq!(a.pending_approvals().unwrap().len(), 1);
    assert_eq!(a.list_rules(b.agent_id()).unwrap(), rules_before);
    assert_eq!(a.user_messages(b.agent_id()).unwrap(), messages_before);
    assert_eq!(a.list_ongoing_jobs(b.agent_id()).unwrap(), jobs_before);

    // Task 3 mutation names are not exposed as MCP tools.
    for forbidden_call in [
        "peergent_record_user_message",
        "peergent_confirm_rule",
        "peergent_resolve_approval",
        "peergent_create_job",
    ] {
        let response = call(
            &server,
            json!({"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name": forbidden_call, "arguments":{}}}),
        )
        .await;
        assert_eq!(
            response["error"]["code"], -32602,
            "{forbidden_call}: {response}"
        );
    }

    // Unknown tools are protocol errors.
    let unknown_tool = call(
        &server,
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"peergent_resolve","arguments":{"approval_id": approval_id, "approve": true}}}),
    )
    .await;
    assert_eq!(unknown_tool["error"]["code"], -32602);

    // Invalid arguments are tool errors, never panics.
    let missing_text = call(
        &server,
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"peergent_send_draft","arguments":{"peer": b.agent_id()}}}),
    )
    .await;
    assert_eq!(missing_text["result"]["isError"], true);

    let unknown_peer = call(
        &server,
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"peergent_list_rules","arguments":{"peer": "prg_nobody"}}}),
    )
    .await;
    assert_eq!(unknown_peer["result"]["isError"], true);

    // The approval is still pending: MCP could not resolve it.
    assert_eq!(a.pending_approvals().unwrap().len(), 1);
}

#[tokio::test]
async fn stdio_loop_emits_only_jsonrpc_lines() {
    let (_dir, a) = init("Alice");
    let server = McpServer::new(a);
    let input = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n",
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
        "not json\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n"
    );
    let mut reader = BufReader::new(input.as_bytes());
    let mut output: Vec<u8> = Vec::new();
    peergent_mcp::serve_stdio(&server, &mut reader, &mut output)
        .await
        .unwrap();
    let text = String::from_utf8(output).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines.len(),
        3,
        "notifications must not produce output lines: {lines:?}"
    );
    for line in &lines {
        let value: Value = serde_json::from_str(line).expect("every stdout line must be JSON");
        assert_eq!(value["jsonrpc"], "2.0");
    }
    let first: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(first["id"], 1);
    let second: Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(second["error"]["code"], -32700);
    let third: Value = serde_json::from_str(lines[2]).unwrap();
    assert_eq!(third["id"], 2);
    assert!(third["result"]["tools"].is_array());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_mode_is_exposed_and_mcp_send_draft_delivers_directly() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let host = PairingHost::start(
        &a,
        "127.0.0.1:0",
        "Alice",
        60_000,
        peergent::util::now_ms(),
        false,
    )
    .await
    .unwrap();
    let code = host.invite_code().to_string();
    let b_listener = b.secure_listener("127.0.0.1:0").await.unwrap();
    let b_addr = b_listener.tcp_local_addr().unwrap().to_string();
    let (h, j) = tokio::join!(
        host.wait_for_peer(|_| true),
        b.join_invite(&code, &b_addr, |_| true)
    );
    h.unwrap();
    j.unwrap();
    let server = McpServer::new(a.clone());

    let status = call(
        &server,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"peergent_status","arguments":{}}}),
    )
    .await;
    let status_body: Value = serde_json::from_str(&tool_text(&status)).unwrap();
    assert_eq!(status_body["direct_peers"], 0);

    a.set_mode(
        b.agent_id(),
        RelationshipMode::Direct,
        peergent::util::now_ms(),
    )
    .unwrap();

    let status = call(
        &server,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"peergent_status","arguments":{}}}),
    )
    .await;
    let status_body: Value = serde_json::from_str(&tool_text(&status)).unwrap();
    assert_eq!(status_body["direct_peers"], 1);

    let peers = call(
        &server,
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"peergent_list_peers","arguments":{}}}),
    )
    .await;
    let peers_body: Value = serde_json::from_str(&tool_text(&peers)).unwrap();
    let peer = &peers_body["peers"][0];
    assert_eq!(peer["mode"], "direct");
    assert_eq!(peer["lower_security_tier"], true);

    // MCP cannot change modes: no such tool exists.
    let set_mode = call(
        &server,
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"peergent_set_mode","arguments":{"peer": b.agent_id(), "mode": "mediated"}}}),
    )
    .await;
    assert_eq!(set_mode["error"]["code"], -32602);

    // A draft submitted via MCP to a Direct peer is delivered directly (no hold).
    let accept = tokio::spawn({
        let b = b.clone();
        async move {
            b.accept_inbound(&b_listener, std::time::Duration::from_secs(3))
                .await
        }
    });
    let sent = call(
        &server,
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"peergent_send_draft","arguments":{"peer": b.agent_id(), "text": "hello direct", "request": "say hi"}}}),
    )
    .await;
    assert_eq!(sent["result"]["isError"], false);
    let outcome: Value = serde_json::from_str(&tool_text(&sent)).unwrap();
    assert_eq!(outcome["status"], "sent");
    let message_id = outcome["message_id"].as_str().unwrap().to_string();
    let inbound = accept.await.unwrap().unwrap();
    assert_eq!(inbound.envelope.id, message_id);
    assert!(a.pending_approvals().unwrap().is_empty());
    let b_messages = b.messages(a.agent_id()).unwrap();
    assert_eq!(b_messages.len(), 1);
    assert_eq!(b_messages[0].direction, MessageDirection::Inbound);
    let a_outbound = a.messages(b.agent_id()).unwrap();
    assert_eq!(a_outbound.len(), 1);
    assert_eq!(a_outbound[0].direction, MessageDirection::Outbound);

    // Revoked Direct rows no longer count as live direct peers.
    a.revoke(b.agent_id(), peergent::util::now_ms()).unwrap();
    let status = call(
        &server,
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"peergent_status","arguments":{}}}),
    )
    .await;
    let status_body: Value = serde_json::from_str(&tool_text(&status)).unwrap();
    assert_eq!(status_body["direct_peers"], 0);
    drop(host);
}

#[tokio::test]
async fn postbox_status_and_queued_send_draft_over_mcp() {
    use std::sync::Arc;

    use peergent::{DaemonOptions, PostboxClientConfig, PostboxEndpoint, TcpPostboxClient};
    use tokio::net::TcpListener;

    // Reserve then drop a local port so the relay endpoint is closed/offline.
    let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = tmp.local_addr().unwrap();
    drop(tmp);
    let endpoint = PostboxEndpoint::parse(&format!("tcp://{relay_addr}")).unwrap();
    let client = Arc::new(TcpPostboxClient::new(
        endpoint,
        PostboxClientConfig { io_timeout_ms: 300 },
    ));
    let dir_a = tempfile::tempdir().unwrap();
    let a = Daemon::init_with_options(
        dir_a.path(),
        "Alice",
        PASS,
        DaemonOptions::tcp_only().with_postbox(client),
    )
    .unwrap();
    let (_dir_b, b) = init("Bob");
    let _guard = pair(&a, &b).await;
    a.set_mode(
        b.agent_id(),
        RelationshipMode::Direct,
        peergent::util::now_ms(),
    )
    .unwrap();
    let server = McpServer::new(a.clone());

    let status = call(
        &server,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"peergent_status","arguments":{}}}),
    )
    .await;
    assert_eq!(status["result"]["isError"], false);
    let body: Value = serde_json::from_str(&tool_text(&status)).unwrap();
    assert_eq!(body["postbox_mode"], "on");
    assert_eq!(body["postbox_outbox_pending"], 0);

    let sent = call(
        &server,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"peergent_send_draft","arguments":{"peer": b.agent_id(), "text": "Offline queued draft via MCP", "request": "test"}}}),
    )
    .await;
    assert_eq!(sent["result"]["isError"], false);
    let queued: Value = serde_json::from_str(&tool_text(&sent)).unwrap();
    assert_eq!(queued["status"], "queued");
    assert!(
        queued["message_id"]
            .as_str()
            .is_some_and(|id| !id.is_empty())
    );
    assert!(queued["expires_at_ms"].as_u64().is_some());

    let status = call(
        &server,
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"peergent_status","arguments":{}}}),
    )
    .await;
    let body: Value = serde_json::from_str(&tool_text(&status)).unwrap();
    assert_eq!(body["postbox_mode"], "on");
    assert_eq!(body["postbox_outbox_pending"], 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_peers_exposes_key_state_for_v3_legacy_and_corrupt_rows() {
    use peergent_core::{Relationship, RelationshipState, TrustPreset};
    use peergent_crypto::{Identity, b64url_encode};
    use peergent_store::{Store, StoredRelationship};

    let dir = tempfile::tempdir().unwrap();
    let pass = "mcp-key-state-pass";
    drop(Daemon::init(dir.path(), "Alice", pass).unwrap());

    let active = |id: &str, peer: &Identity, with_dsa: bool, with_kem: bool| {
        let mut rel =
            Relationship::new(id, peer.agent_id(), "Peer", TrustPreset::Collaborator, 100);
        rel.transition(RelationshipState::Accepted, 100).unwrap();
        rel.transition(RelationshipState::Connecting, 100).unwrap();
        rel.transition(RelationshipState::Active, 100).unwrap();
        StoredRelationship {
            relationship: rel,
            peer_ed25519_pub: b64url_encode(peer.ed25519_public()),
            peer_x25519_pub: b64url_encode(peer.x25519_public()),
            peer_ml_dsa_pub: if with_dsa {
                b64url_encode(peer.ml_dsa_public())
            } else {
                String::new()
            },
            peer_ml_kem_pub: if with_kem {
                b64url_encode(peer.ml_kem_public())
            } else {
                String::new()
            },
            peer_endpoints: Vec::new(),
            peer_key_generation: 0,
            peer_root_ed25519_pub: if with_dsa && with_kem {
                b64url_encode(peer.ed25519_public())
            } else {
                String::new()
            },
            peer_root_x25519_pub: if with_dsa && with_kem {
                b64url_encode(peer.x25519_public())
            } else {
                String::new()
            },
            peer_root_ml_dsa_pub: if with_dsa && with_kem {
                b64url_encode(peer.ml_dsa_public())
            } else {
                String::new()
            },
        }
    };
    let legacy_peer = Identity::generate();
    let corrupt_peer = Identity::generate();
    {
        let mut store = Store::open(&dir.path().join("peergent.sqlite")).unwrap();
        store
            .upsert_relationship(&active("rel-legacy", &legacy_peer, false, false))
            .unwrap();
        store
            .upsert_relationship(&active("rel-corrupt", &corrupt_peer, true, false))
            .unwrap();
    }
    let daemon = Daemon::open(dir.path(), pass).unwrap();
    let server = McpServer::new(daemon);
    let status = call(
        &server,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"peergent_status","arguments":{}}}),
    )
    .await;
    let status_body: Value = serde_json::from_str(&tool_text(&status)).unwrap();
    assert_eq!(status_body["protocol_version"], 3);
    assert_eq!(status_body["peers"], 2);

    let peers = call(
        &server,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"peergent_list_peers","arguments":{}}}),
    )
    .await;
    let peers_body: Value = serde_json::from_str(&tool_text(&peers)).unwrap();
    let items = peers_body["peers"].as_array().unwrap();
    let find = |agent_id: &str| {
        items
            .iter()
            .find(|item| item["agent_id"] == agent_id)
            .unwrap()
            .clone()
    };
    let legacy = find(legacy_peer.agent_id());
    assert_eq!(legacy["key_state"], "legacy_v2");
    assert_eq!(legacy["legacy_v2"], true);
    let corrupt = find(corrupt_peer.agent_id());
    assert_eq!(corrupt["key_state"], "corrupt");
    assert_eq!(corrupt["legacy_v2"], false);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_status_and_peers_expose_key_generation_without_new_tools() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::init(dir.path(), "Alice", PASS).unwrap();
    let b_dir = tempfile::tempdir().unwrap();
    let b = Daemon::init(b_dir.path(), "Bob", PASS).unwrap();
    pair(&daemon, &b).await;
    let (rotated, outcome) = daemon.rotate_identity(PASS, 1_000).unwrap();
    assert_eq!(outcome.new_generation, 1);
    let server = McpServer::new(rotated);

    let status = call(
        &server,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"peergent_status","arguments":{}}}),
    )
    .await;
    let status_body: Value = serde_json::from_str(&tool_text(&status)).unwrap();
    assert_eq!(status_body["key_generation"], 1);
    assert_eq!(status_body["protocol_version"], 3);

    let peers = call(
        &server,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"peergent_list_peers","arguments":{}}}),
    )
    .await;
    let peers_body: Value = serde_json::from_str(&tool_text(&peers)).unwrap();
    let items = peers_body["peers"].as_array().unwrap();
    assert!(!items.is_empty());
    for peer in items {
        assert_eq!(peer["peer_key_generation"], 0);
    }

    let listed = call(
        &server,
        json!({"jsonrpc":"2.0","id":3,"method":"tools/list"}),
    )
    .await;
    let tools = listed["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 6);
    assert!(!tools.iter().any(|tool| {
        let name = tool["name"].as_str().unwrap_or("");
        name.contains("identity") || name.contains("device") || name.contains("rotate")
    }));
}
