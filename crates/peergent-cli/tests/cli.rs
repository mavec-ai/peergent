use std::{
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

use peergent::{Daemon, PairingHost};
use serde_json::Value;

const PASS: &str = "cli-test-passphrase";

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_peergent")
}

fn configured_command(dir: &Path, pass: &str, args: &[&str]) -> Command {
    let mut command = Command::new(bin());
    command
        .args(args)
        .arg("--data-dir")
        .arg(dir)
        .env("PEERGENT_PASSPHRASE", pass);
    for var in [
        "PEERGENT_REVIEWER_BASE_URL",
        "PEERGENT_REVIEWER_MODEL",
        "PEERGENT_REVIEWER_API_KEY",
        "PEERGENT_REVIEWER_MAX_TOKENS",
        "PEERGENT_LLM_EXTRA_HEADERS",
        "PEERGENT_BROKER_BASE_URL",
        "PEERGENT_BROKER_MODEL",
        "PEERGENT_BROKER_API_KEY",
        "PEERGENT_BROKER_MAX_TOKENS",
        "PEERGENT_AUTO_DRAFT",
        "PEERGENT_ACP_AGENT",
        "PEERGENT_ACP_COMMAND",
        "PEERGENT_ACP_TIMEOUT_SECS",
        "PEERGENT_ACP_ALLOWED_HOSTS",
        "PEERGENT_ACP_AUTH_PROVIDERS",
        "PEERGENT_ACP_MODEL",
        "PEERGENT_ACP_CPU_PERCENT",
        "PEERGENT_ACP_MEMORY_MIB",
        "PEERGENT_ACP_TASKS_MAX",
        "PEERGENT_ACP_WORKSPACE_MIB",
        "PEERGENT_ACP_FILE_MIB",
        "PEERGENT_POSTBOX_URL",
        "PEERGENT_POSTBOX_POLL_SECS",
        "PEERGENT_CONNECTOR_PASSPHRASE_FILE",
        "PEERGENT_CONNECTOR_TIMEOUT_SECS",
    ] {
        command.env_remove(var);
    }
    command
}

fn run(dir: &Path, pass: &str, args: &[&str]) -> std::process::Output {
    configured_command(dir, pass, args)
        .output()
        .expect("failed to run peergent")
}

fn run_env(dir: &Path, pass: &str, args: &[&str], envs: &[(&str, &str)]) -> std::process::Output {
    let mut command = configured_command(dir, pass, args);
    for (key, value) in envs {
        command.env(key, value);
    }
    command.output().expect("failed to run peergent")
}

fn stdout_json(output: &std::process::Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout is not JSON ({e}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

#[test]
fn init_status_audit_doctor_setup_and_errors() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();

    let init = run(path, PASS, &["init", "--name", "Alice"]);
    assert!(
        init.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let init_json = stdout_json(&init);
    assert_eq!(init_json["initialized"], true);
    assert_eq!(init_json["display_name"], "Alice");
    let agent_id = init_json["agent_id"].as_str().unwrap().to_string();
    assert!(agent_id.starts_with("prg_"));
    assert_eq!(agent_id.len(), 30);

    let second_init = run(path, PASS, &["init", "--name", "Alice"]);
    assert!(!second_init.status.success());

    let status = run(path, PASS, &["status"]);
    assert!(status.status.success());
    let status_json = stdout_json(&status);
    assert_eq!(status_json["agent_id"], agent_id);
    assert_eq!(status_json["display_name"], "Alice");
    assert_eq!(status_json["protocol_version"], 3);
    assert_eq!(status_json["outbound_policy"], "quick_replies_only");
    assert_eq!(
        status_json["outbound_policy_detail"],
        serde_json::json!({
            "free_text": "hold_for_human_approval",
            "quick_replies": "auto_send_if_unflagged",
            "flagged_inbound": "hold_for_human_approval",
            "acp_quick_replies": "forbidden"
        })
    );
    assert_eq!(status_json["quick_replies_active"], 0);
    assert_eq!(status_json["review_mode"], "strict");
    assert_eq!(status_json["broker_mode"], "off");
    assert_eq!(status_json["acp_mode"], "off");
    assert_eq!(status_json["postbox_mode"], "off");
    assert_eq!(
        status_json["postbox_outbox"],
        serde_json::json!({"pending": 0, "deposited": 0, "withdraw_pending": 0})
    );
    assert_eq!(status_json["peers"].as_array().unwrap().len(), 0);
    assert!(status_json.get("direct_peers").is_none());
    assert_eq!(status_json["pending_approvals"], 0);
    assert_eq!(status_json["audit_entries"], 1);

    let wrong = run(path, "wrong passphrase", &["status"]);
    assert!(!wrong.status.success());
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("error:"));

    let audit = run(path, PASS, &["audit", "verify"]);
    assert!(audit.status.success());
    let audit_json = stdout_json(&audit);
    assert_eq!(audit_json["ok"], true);
    assert_eq!(audit_json["entries"], 1);

    let audit_list = run(path, PASS, &["audit", "list", "--json", "--limit", "5"]);
    assert!(
        audit_list.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&audit_list.stderr)
    );
    let audit_list_json = stdout_json(&audit_list);
    assert!(audit_list_json.as_array().is_some_and(|a| a.len() == 1));
    let audit_lines = run(path, PASS, &["audit", "list", "--limit", "5"]);
    assert!(audit_lines.status.success());
    let audit_text = String::from_utf8_lossy(&audit_lines.stdout);
    assert!(audit_text.contains("#1"));
    assert!(audit_text.contains("identity_created"));
    let bad_limit = run(path, PASS, &["audit", "list", "--limit", "0"]);
    assert!(!bad_limit.status.success());

    let doctor = run(path, PASS, &["doctor"]);
    assert!(doctor.status.success());
    let doctor_json = stdout_json(&doctor);
    assert_eq!(doctor_json["audit_ok"], true);
    assert_eq!(doctor_json["keystore"], true);
    assert!(doctor_json.get("direct_peers").is_none());
    assert_eq!(doctor_json["outbound_policy"], "quick_replies_only");
    assert_eq!(
        doctor_json["outbound_policy_detail"]["acp_quick_replies"],
        "forbidden"
    );
    assert_eq!(doctor_json["quick_replies_active"], 0);
    assert_eq!(doctor_json["postbox_mode"], "off");
    assert_eq!(
        doctor_json["postbox_outbox"],
        serde_json::json!({"pending": 0, "deposited": 0, "withdraw_pending": 0})
    );

    let peers = run(path, PASS, &["peers", "list"]);
    assert!(peers.status.success());
    assert_eq!(stdout_json(&peers), serde_json::json!([]));

    let pending = run(path, PASS, &["pending", "--json"]);
    assert!(pending.status.success());
    assert_eq!(stdout_json(&pending), serde_json::json!([]));
    let pending_cards = run(path, PASS, &["pending"]);
    assert!(pending_cards.status.success());
    assert!(String::from_utf8_lossy(&pending_cards.stdout).contains("0 pending approval(s)"));

    let rules = run(path, PASS, &["rules", "list", "--peer", "prg_missing"]);
    assert!(!rules.status.success());

    let send = run(
        path,
        PASS,
        &["send", "--peer", "prg_missing", "--text", "hi"],
    );
    assert!(!send.status.success());

    let setup_codex = run(path, PASS, &["setup", "codex", "--print"]);
    assert!(setup_codex.status.success());
    assert!(String::from_utf8_lossy(&setup_codex.stdout).contains("[mcp_servers.peergent]"));

    let setup_claude = run(path, PASS, &["setup", "claude-code", "--print"]);
    assert!(String::from_utf8_lossy(&setup_claude.stdout).contains("mcpServers"));

    let setup_opencode = run(path, PASS, &["setup", "opencode", "--print"]);
    assert!(String::from_utf8_lossy(&setup_opencode.stdout).contains("\"mcp\""));

    let setup_gemini = run(path, PASS, &["setup", "gemini", "--print"]);
    assert!(String::from_utf8_lossy(&setup_gemini.stdout).contains("mcpServers"));

    let setup_antigravity = run(path, PASS, &["setup", "antigravity", "--print"]);
    assert!(String::from_utf8_lossy(&setup_antigravity.stdout).contains("mcp_config.json"));

    let setup_mcp = run(path, PASS, &["setup", "mcp", "--print"]);
    assert!(String::from_utf8_lossy(&setup_mcp.stdout).contains("peergent"));
}

#[test]
fn init_requires_passphrase_env() {
    let dir = tempfile::tempdir().unwrap();
    let output = Command::new(bin())
        .args(["init", "--name", "Alice", "--data-dir"])
        .arg(dir.path())
        .env_remove("PEERGENT_PASSPHRASE")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("PEERGENT_PASSPHRASE"));
}

#[test]
fn mcp_command_speaks_jsonrpc_over_stdio() {
    let dir = tempfile::tempdir().unwrap();
    let init = run(dir.path(), PASS, &["init", "--name", "Alice"]);
    assert!(init.status.success());

    let mut child = configured_command(dir.path(), PASS, &["mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-06-18"}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
        )
        .unwrap();
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":2,"method":"ping"}}"#).unwrap();
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "expected 2 responses, got: {lines:?}");
    let first: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(first["id"], 1);
    assert_eq!(first["result"]["serverInfo"]["name"], "peergent");
    let second: Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(second["id"], 2);
    assert_eq!(second["result"], serde_json::json!({}));
}

#[test]
fn sensitive_commands_require_terminal_and_zero_durations_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();

    for args in [
        vec!["approve", "appr_x"],
        vec!["deny", "appr_x"],
        vec!["drop", "appr_x"],
        vec!["chat", "--peer", "prg_x"],
        vec!["rules", "confirm", "rprop_x"],
        vec!["jobs", "cancel", "job_x"],
        vec![
            "jobs",
            "create",
            "--peer",
            "prg_x",
            "--max-triggers",
            "2",
            "--expires-in-hours",
            "24",
        ],
        vec!["revoke", "--peer", "prg_x"],
        vec!["inbox", "--peer", "prg_x"],
        vec!["send", "--peer", "prg_x", "--text", "hi"],
        vec!["serve", "--listen", "127.0.0.1:0"],
        vec!["pair", "host"],
        vec!["pair", "join", "peergent://pair#prg1.invalid.invalid"],
        vec!["rules", "delete", "rule_x"],
        vec![
            "peers",
            "set-preset",
            "--peer",
            "prg_x",
            "--preset",
            "collaborator",
        ],
        vec![
            "rules",
            "set",
            "--peer",
            "prg_x",
            "--effect",
            "allow",
            "--capability",
            "chat.send",
            "--text",
            "hello",
        ],
        vec![
            "templates",
            "create",
            "--peer",
            "prg_x",
            "--label",
            "Ack",
            "--text",
            "Exact reply",
        ],
        vec![
            "templates",
            "revoke",
            "tpl_0123456789abcdef0123456789abcdef",
        ],
        vec!["flags", "clear", "--peer", "prg_x"],
    ] {
        let output = run(path, PASS, &args);
        assert!(
            !output.status.success(),
            "args {args:?} must fail without a TTY"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("interactive terminal"),
            "args {args:?}: {stderr}"
        );
    }

    let zero_ttl = run(path, PASS, &["pair", "host", "--ttl-hours", "0"]);
    assert!(!zero_ttl.status.success());
    assert!(
        String::from_utf8_lossy(&zero_ttl.stderr).contains("--ttl-hours must be greater than 0")
    );

    // --no-iroh is a global flag and keeps offline/TCP-only commands working.
    let init = run(path, PASS, &["init", "--name", "Tcp Only"]);
    assert!(
        init.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let status_tcp_only = run(path, PASS, &["status", "--no-iroh"]);
    assert!(
        status_tcp_only.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&status_tcp_only.stderr)
    );
    let pair_no_iroh = run(path, PASS, &["pair", "host", "--no-iroh"]);
    assert!(!pair_no_iroh.status.success());
    assert!(
        String::from_utf8_lossy(&pair_no_iroh.stderr).contains("interactive terminal"),
        "stderr: {}",
        String::from_utf8_lossy(&pair_no_iroh.stderr)
    );

    let zero_rule = run(
        path,
        PASS,
        &[
            "rules",
            "set",
            "--peer",
            "prg_x",
            "--effect",
            "allow",
            "--capability",
            "chat.send",
            "--text",
            "hello",
            "--expires-in-hours",
            "0",
        ],
    );
    assert!(!zero_rule.status.success());
    assert!(
        String::from_utf8_lossy(&zero_rule.stderr)
            .contains("--expires-in-hours must be greater than 0")
    );
}

#[test]
fn broker_env_configuration_and_ask_errors() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let init = run(path, PASS, &["init", "--name", "Alice"]);
    assert!(init.status.success());

    // ask without a broker configured fails clearly before touching the peer.
    let ask = run(
        path,
        PASS,
        &["ask", "--peer", "prg_missing", "--request", "hi"],
    );
    assert!(!ask.status.success());
    let stderr = String::from_utf8_lossy(&ask.stderr);
    assert!(stderr.contains("broker error"), "stderr: {stderr}");
    assert!(stderr.contains("not configured"), "stderr: {stderr}");

    // PEERGENT_AUTO_DRAFT requires a broker model.
    let auto_only = run_env(path, PASS, &["status"], &[("PEERGENT_AUTO_DRAFT", "1")]);
    assert!(!auto_only.status.success());
    let stderr = String::from_utf8_lossy(&auto_only.stderr);
    assert!(stderr.contains("PEERGENT_AUTO_DRAFT"), "stderr: {stderr}");
    assert!(stderr.contains("no broker model"), "stderr: {stderr}");

    // Invalid boolean value is a configuration error.
    let bad_bool = run_env(path, PASS, &["status"], &[("PEERGENT_AUTO_DRAFT", "maybe")]);
    assert!(!bad_bool.status.success());
    assert!(
        String::from_utf8_lossy(&bad_bool.stderr).contains("not a boolean"),
        "stderr: {}",
        String::from_utf8_lossy(&bad_bool.stderr)
    );

    // Broker base URL without a model is rejected (same validation as reviewer).
    let no_model = run_env(
        path,
        PASS,
        &["status"],
        &[("PEERGENT_BROKER_BASE_URL", "http://127.0.0.1:9")],
    );
    assert!(!no_model.status.success());
    assert!(
        String::from_utf8_lossy(&no_model.stderr)
            .contains("PEERGENT_BROKER_MODEL is required when PEERGENT_BROKER_BASE_URL is set"),
        "stderr: {}",
        String::from_utf8_lossy(&no_model.stderr)
    );

    // Orphan broker model / API key without a base URL are rejected instead
    // of silently falling back to the reviewer model.
    for (var, expected) in [
        (
            "PEERGENT_BROKER_MODEL",
            "PEERGENT_BROKER_BASE_URL is missing",
        ),
        (
            "PEERGENT_BROKER_API_KEY",
            "PEERGENT_BROKER_BASE_URL is missing",
        ),
    ] {
        let orphan = run_env(path, PASS, &["status"], &[(var, "value")]);
        assert!(!orphan.status.success(), "{var} must fail without base URL");
        assert!(
            String::from_utf8_lossy(&orphan.stderr).contains(expected),
            "stderr: {}",
            String::from_utf8_lossy(&orphan.stderr)
        );
    }

    // Reviewer-only config reuses the reviewer model for the broker in manual mode.
    let reviewer_only = run_env(
        path,
        PASS,
        &["status"],
        &[
            ("PEERGENT_REVIEWER_BASE_URL", "http://127.0.0.1:9"),
            ("PEERGENT_REVIEWER_MODEL", "test-model"),
        ],
    );
    assert!(
        reviewer_only.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&reviewer_only.stderr)
    );
    let status = stdout_json(&reviewer_only);
    assert_eq!(status["review_mode"], "reviewer");
    assert_eq!(status["broker_mode"], "manual");

    // Reviewer fallback + PEERGENT_AUTO_DRAFT=yes enables auto mode.
    let reviewer_auto = run_env(
        path,
        PASS,
        &["status"],
        &[
            ("PEERGENT_REVIEWER_BASE_URL", "http://127.0.0.1:9"),
            ("PEERGENT_REVIEWER_MODEL", "test-model"),
            ("PEERGENT_AUTO_DRAFT", " YES "),
        ],
    );
    assert!(
        reviewer_auto.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&reviewer_auto.stderr)
    );
    assert_eq!(stdout_json(&reviewer_auto)["broker_mode"], "auto");

    // Dedicated broker config works without a reviewer; auto-draft off = manual.
    let broker_only = run_env(
        path,
        PASS,
        &["status"],
        &[
            ("PEERGENT_BROKER_BASE_URL", "http://127.0.0.1:9"),
            ("PEERGENT_BROKER_MODEL", "broker-model"),
            ("PEERGENT_BROKER_API_KEY", "secret"),
            ("PEERGENT_AUTO_DRAFT", "off"),
        ],
    );
    assert!(
        broker_only.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&broker_only.stderr)
    );
    let status = stdout_json(&broker_only);
    assert_eq!(status["review_mode"], "strict");
    assert_eq!(status["broker_mode"], "manual");
}

#[test]
fn peers_set_mode_command_is_removed() {
    let dir = tempfile::tempdir().unwrap();
    let output = run(
        dir.path(),
        PASS,
        &["peers", "set-mode", "--peer", "prg_x", "--mode", "direct"],
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("unrecognized subcommand") || stderr.contains("unexpected argument"),
        "stderr: {stderr}"
    );
}

#[test]
fn peers_set_preset_validates_preset_before_tty_gate() {
    let dir = tempfile::tempdir().unwrap();
    let output = run(
        dir.path(),
        PASS,
        &["peers", "set-preset", "--peer", "prg_x", "--preset", "boss"],
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("invalid preset 'boss'"), "stderr: {stderr}");
}

#[test]
fn acp_env_configuration_and_ask_runtime_errors() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let init = run(path, PASS, &["init", "--name", "Alice"]);
    assert!(init.status.success());

    // ACP unconfigured: `ask --runtime acp` fails clearly before touching the peer.
    let unconfigured = run(
        path,
        PASS,
        &[
            "ask",
            "--peer",
            "prg_missing",
            "--request",
            "hi",
            "--runtime",
            "acp",
        ],
    );
    assert!(!unconfigured.status.success());
    let stderr = String::from_utf8_lossy(&unconfigured.stderr);
    assert!(stderr.contains("acp error"), "stderr: {stderr}");
    assert!(
        stderr.contains("ACP runtime is not configured"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("PEERGENT_ACP_AGENT"), "stderr: {stderr}");

    // Preset configuration appears in status as the agent label.
    let preset = run_env(
        path,
        PASS,
        &["status"],
        &[("PEERGENT_ACP_AGENT", "  OpenCode ")],
    );
    assert!(
        preset.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&preset.stderr)
    );
    assert_eq!(stdout_json(&preset)["acp_mode"], "opencode");

    // Timeout and the safe default allowlist are accepted for the opencode preset.
    let timed = run_env(
        path,
        PASS,
        &["status"],
        &[
            ("PEERGENT_ACP_AGENT", "opencode"),
            ("PEERGENT_ACP_TIMEOUT_SECS", " 45 "),
        ],
    );
    assert!(
        timed.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&timed.stderr)
    );
    assert_eq!(stdout_json(&timed)["acp_mode"], "opencode");

    // Custom commands fail closed in Phase 1.
    let custom = run_env(
        path,
        PASS,
        &["status"],
        &[("PEERGENT_ACP_COMMAND", "my-agent --flag \"two words\"")],
    );
    assert!(!custom.status.success());
    assert!(
        String::from_utf8_lossy(&custom.stderr)
            .contains("PEERGENT_ACP_COMMAND is not supported in Phase 1"),
        "stderr: {}",
        String::from_utf8_lossy(&custom.stderr)
    );

    // Configured ACP + unknown peer: env parses, then peer lookup fails.
    let unknown_peer = run_env(
        path,
        PASS,
        &[
            "ask",
            "--peer",
            "prg_missing",
            "--request",
            "hi",
            "--runtime",
            "acp",
        ],
        &[("PEERGENT_ACP_AGENT", "opencode")],
    );
    assert!(!unknown_peer.status.success());
    let stderr = String::from_utf8_lossy(&unknown_peer.stderr);
    assert!(
        !stderr.contains("ACP runtime is not configured"),
        "stderr: {stderr}"
    );
    assert!(
        !stderr.contains("PEERGENT_ACP"),
        "stderr should be a relationship error: {stderr}"
    );

    // Empty values count as unset.
    let empty = run_env(
        path,
        PASS,
        &["status"],
        &[
            ("PEERGENT_ACP_AGENT", "  "),
            ("PEERGENT_ACP_COMMAND", ""),
            ("PEERGENT_ACP_TIMEOUT_SECS", " "),
        ],
    );
    assert!(empty.status.success());
    assert_eq!(stdout_json(&empty)["acp_mode"], "off");

    // Invalid configurations fail at daemon open with clear messages.
    for (envs, expected) in [
        (
            vec![("PEERGENT_ACP_AGENT", "bogus")],
            "not supported in Phase 1",
        ),
        (
            vec![("PEERGENT_ACP_AGENT", "claude")],
            "not supported in Phase 1",
        ),
        (
            vec![
                ("PEERGENT_ACP_AGENT", "opencode"),
                ("PEERGENT_ACP_COMMAND", "opencode acp"),
            ],
            "PEERGENT_ACP_COMMAND is not supported in Phase 1",
        ),
        (
            vec![("PEERGENT_ACP_COMMAND", "agent 'unterminated")],
            "PEERGENT_ACP_COMMAND is not supported in Phase 1",
        ),
        (
            vec![("PEERGENT_ACP_TIMEOUT_SECS", "10")],
            "is set but no ACP agent is configured",
        ),
        (
            vec![("PEERGENT_ACP_ALLOWED_HOSTS", "opencode.ai")],
            "is set but no ACP agent is configured",
        ),
        (
            vec![("PEERGENT_ACP_AUTH_PROVIDERS", "opencode-go")],
            "is set but no ACP agent is configured",
        ),
        (
            vec![("PEERGENT_ACP_MODEL", "opencode-go/deepseek-v4.1-flash")],
            "is set but no ACP agent is configured",
        ),
        (
            vec![
                ("PEERGENT_ACP_AGENT", "opencode"),
                ("PEERGENT_ACP_TIMEOUT_SECS", "0"),
            ],
            "between 1 and 3600",
        ),
        (
            vec![
                ("PEERGENT_ACP_AGENT", "opencode"),
                ("PEERGENT_ACP_TIMEOUT_SECS", "3601"),
            ],
            "between 1 and 3600",
        ),
        (
            vec![
                ("PEERGENT_ACP_AGENT", "opencode"),
                ("PEERGENT_ACP_TIMEOUT_SECS", "abc"),
            ],
            "not an integer",
        ),
        (
            vec![
                ("PEERGENT_ACP_AGENT", "opencode"),
                ("PEERGENT_ACP_ALLOWED_HOSTS", "*.example.com"),
            ],
            "invalid ACP egress allowlist",
        ),
        (
            vec![
                ("PEERGENT_ACP_AGENT", "opencode"),
                ("PEERGENT_ACP_AUTH_PROVIDERS", "opencode-go,"),
            ],
            "invalid PEERGENT_ACP_AUTH_PROVIDERS",
        ),
        (
            vec![
                ("PEERGENT_ACP_AGENT", "opencode"),
                ("PEERGENT_ACP_AUTH_PROVIDERS", "openrouter"),
            ],
            "PEERGENT_ACP_ALLOWED_HOSTS must be set explicitly",
        ),
        (
            vec![
                ("PEERGENT_ACP_AGENT", "opencode"),
                ("PEERGENT_ACP_MODEL", "openrouter/x"),
            ],
            "invalid PEERGENT_ACP_MODEL",
        ),
        (
            vec![("PEERGENT_ACP_CPU_PERCENT", "100")],
            "PEERGENT_ACP_CPU_PERCENT is set but no ACP agent is configured",
        ),
        (
            vec![("PEERGENT_ACP_MEMORY_MIB", "1024")],
            "PEERGENT_ACP_MEMORY_MIB is set but no ACP agent is configured",
        ),
        (
            vec![("PEERGENT_ACP_TASKS_MAX", "128")],
            "PEERGENT_ACP_TASKS_MAX is set but no ACP agent is configured",
        ),
        (
            vec![("PEERGENT_ACP_WORKSPACE_MIB", "256")],
            "PEERGENT_ACP_WORKSPACE_MIB is set but no ACP agent is configured",
        ),
        (
            vec![("PEERGENT_ACP_FILE_MIB", "64")],
            "PEERGENT_ACP_FILE_MIB is set but no ACP agent is configured",
        ),
        (
            vec![
                ("PEERGENT_ACP_AGENT", "opencode"),
                ("PEERGENT_ACP_CPU_PERCENT", "24"),
            ],
            "CPU limit must be between 25 and 400",
        ),
        (
            vec![
                ("PEERGENT_ACP_AGENT", "opencode"),
                ("PEERGENT_ACP_CPU_PERCENT", "abc"),
            ],
            "PEERGENT_ACP_CPU_PERCENT='abc' is not an integer",
        ),
        (
            vec![
                ("PEERGENT_ACP_AGENT", "opencode"),
                ("PEERGENT_ACP_MEMORY_MIB", "767"),
            ],
            "memory limit must be between 768 and 8192",
        ),
        (
            vec![
                ("PEERGENT_ACP_AGENT", "opencode"),
                ("PEERGENT_ACP_TASKS_MAX", "95"),
            ],
            "task limit must be between 96 and 1024",
        ),
        (
            vec![
                ("PEERGENT_ACP_AGENT", "opencode"),
                ("PEERGENT_ACP_WORKSPACE_MIB", "15"),
            ],
            "workspace limit must be between 16 and 2048",
        ),
        (
            vec![
                ("PEERGENT_ACP_AGENT", "opencode"),
                ("PEERGENT_ACP_FILE_MIB", "0"),
            ],
            "file limit must be at least 1 MiB",
        ),
        (
            vec![
                ("PEERGENT_ACP_AGENT", "opencode"),
                ("PEERGENT_ACP_MEMORY_MIB", "768"),
                ("PEERGENT_ACP_WORKSPACE_MIB", "512"),
            ],
            "process headroom",
        ),
        (
            vec![
                ("PEERGENT_ACP_AGENT", "opencode"),
                ("PEERGENT_ACP_FILE_MIB", "257"),
            ],
            "no larger than the workspace limit",
        ),
    ] {
        let output = run_env(path, PASS, &["status"], &envs);
        assert!(!output.status.success(), "envs {envs:?} must fail");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(expected),
            "envs {envs:?}: expected '{expected}' in stderr: {stderr}"
        );
    }

    // Valid limit overrides parse; empty/whitespace values count as unset;
    // a small workspace defaults the per-file cap to min(64, workspace).
    for envs in [
        vec![
            ("PEERGENT_ACP_AGENT", "opencode"),
            ("PEERGENT_ACP_CPU_PERCENT", " 200 "),
            ("PEERGENT_ACP_MEMORY_MIB", "2048"),
            ("PEERGENT_ACP_TASKS_MAX", "256"),
            ("PEERGENT_ACP_WORKSPACE_MIB", "512"),
            ("PEERGENT_ACP_FILE_MIB", "128"),
        ],
        vec![
            ("PEERGENT_ACP_AGENT", "opencode"),
            ("PEERGENT_ACP_CPU_PERCENT", " "),
            ("PEERGENT_ACP_MEMORY_MIB", ""),
            ("PEERGENT_ACP_TASKS_MAX", " "),
            ("PEERGENT_ACP_WORKSPACE_MIB", "16"),
            ("PEERGENT_ACP_FILE_MIB", " "),
        ],
    ] {
        let output = run_env(path, PASS, &["status"], &envs);
        assert!(
            output.status.success(),
            "envs {envs:?} should be valid: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    // Doctor must fail closed on invalid limit env, never silently default.
    let invalid_doctor = run_env(
        path,
        PASS,
        &["doctor"],
        &[
            ("PEERGENT_ACP_AGENT", "opencode"),
            ("PEERGENT_ACP_MEMORY_MIB", "99999"),
        ],
    );
    assert!(!invalid_doctor.status.success());
    let stderr = String::from_utf8_lossy(&invalid_doctor.stderr);
    assert!(stderr.contains("invalid ACP resource limits"), "{stderr}");
    assert!(
        !String::from_utf8_lossy(&invalid_doctor.stdout).contains("acp_sandbox"),
        "doctor must not emit a defaulted sandbox JSON on invalid ACP env"
    );

    // Invalid --runtime value is a CLI parse error.
    let bad_runtime = run(
        path,
        PASS,
        &[
            "ask",
            "--peer",
            "prg_x",
            "--request",
            "hi",
            "--runtime",
            "bogus",
        ],
    );
    assert!(!bad_runtime.status.success());
    assert!(String::from_utf8_lossy(&bad_runtime.stderr).contains("invalid value"));

    // Broker ask output now includes the runtime field.
    let broker_unconfigured = run(
        path,
        PASS,
        &["ask", "--peer", "prg_missing", "--request", "hi"],
    );
    assert!(!broker_unconfigured.status.success());
    assert!(String::from_utf8_lossy(&broker_unconfigured.stderr).contains("broker error"));
}

#[test]
fn doctor_reports_acp_sandbox_and_credential_store_without_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let init = run(path, PASS, &["init", "--name", "Alice"]);
    assert!(init.status.success());

    let doctor = run_env(
        path,
        PASS,
        &["doctor"],
        &[
            ("PEERGENT_ACP_AGENT", "opencode"),
            ("HOME", path.to_str().unwrap()),
            ("XDG_DATA_HOME", path.join("data").to_str().unwrap()),
            ("XDG_CONFIG_HOME", path.join("cfg").to_str().unwrap()),
        ],
    );
    assert!(
        doctor.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&doctor.stderr)
    );
    let json = stdout_json(&doctor);
    let sandbox = &json["acp_sandbox"];
    assert!(sandbox["available"].is_boolean(), "{sandbox}");
    assert!(sandbox["backend"].is_string(), "{sandbox}");
    assert!(sandbox["reason"].is_string(), "{sandbox}");
    assert!(sandbox.get("remediation").is_some(), "{sandbox}");
    assert_eq!(
        sandbox["configured_providers"],
        serde_json::json!(["opencode-go"])
    );
    assert_eq!(sandbox["allowed_hosts"], serde_json::json!(["opencode.ai"]));
    assert_eq!(sandbox["credential_store"]["kind"], "missing");
    assert!(sandbox["opencode_binary"].is_null() || sandbox["opencode_binary"].is_string());
    assert!(sandbox["opencode_version"].is_null() || sandbox["opencode_version"].is_string());
    assert_eq!(
        sandbox["credential_store"]["missing_providers"],
        serde_json::json!(["opencode-go"])
    );
    let warnings = json["warnings"].as_array().unwrap();
    assert!(
        warnings.iter().any(|warning| warning
            .as_str()
            .unwrap_or("")
            .contains("credential store was not found")),
        "{warnings:?}"
    );
    if cfg!(target_os = "macos") {
        assert_eq!(sandbox["available"], false);
        assert_eq!(sandbox["reason"], "opencode_loopback_incompatible");
        // Fail-closed platforms never run the host OpenCode version probe.
        assert!(sandbox["opencode_binary"].is_null());
        assert!(sandbox["opencode_version"].is_null());
        assert!(sandbox.get("containment").is_none());
        assert!(
            warnings.iter().any(|warning| warning
                .as_str()
                .unwrap_or("")
                .contains("ACP sandbox is unavailable")),
            "{warnings:?}"
        );
    }
    if cfg!(target_os = "linux") && sandbox["available"] == true {
        assert_eq!(sandbox["reason"], "ok");
        assert!(
            matches!(
                sandbox["apparmor_bwrap_profile"].as_str(),
                Some("not_applicable" | "absent" | "disabled" | "present")
            ),
            "unexpected apparmor state: {sandbox}"
        );
        assert_eq!(sandbox["containment"]["backend"], "systemd_user_scope");
        assert_eq!(sandbox["containment"]["enforced"], true);
        assert_eq!(sandbox["containment"]["reason"], "ok");
        assert_eq!(sandbox["containment"]["limits"]["memory_mib"], 1024);
        assert_eq!(sandbox["containment"]["runtime_max_secs"], 125);
    }

    // Effective limit overrides are parsed and shown by doctor; invalid values
    // fail closed before emitting a defaulted sandbox JSON (tested elsewhere).
    let overridden = run_env(
        path,
        PASS,
        &["doctor"],
        &[
            ("PEERGENT_ACP_AGENT", "opencode"),
            ("HOME", path.to_str().unwrap()),
            ("XDG_DATA_HOME", path.join("data").to_str().unwrap()),
            ("XDG_CONFIG_HOME", path.join("cfg").to_str().unwrap()),
            ("PEERGENT_ACP_CPU_PERCENT", "200"),
            ("PEERGENT_ACP_MEMORY_MIB", "2048"),
            ("PEERGENT_ACP_TASKS_MAX", "256"),
            ("PEERGENT_ACP_WORKSPACE_MIB", "512"),
            ("PEERGENT_ACP_FILE_MIB", "128"),
        ],
    );
    assert!(
        overridden.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&overridden.stderr)
    );
    let overridden_json = stdout_json(&overridden);
    if let Some(containment) = overridden_json["acp_sandbox"]["containment"].as_object() {
        assert_eq!(containment["limits"]["cpu_percent"], 200);
        assert_eq!(containment["limits"]["memory_mib"], 2048);
        assert_eq!(containment["limits"]["tasks_max"], 256);
        assert_eq!(containment["limits"]["workspace_mib"], 512);
        assert_eq!(containment["limits"]["file_mib"], 128);
        assert_eq!(containment["runtime_max_secs"], 125);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_peers_and_doctor_omit_removed_mode_fields() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let a = Daemon::init(dir_a.path(), "Alice", PASS).unwrap();
    let b = Daemon::init(dir_b.path(), "Bob", PASS).unwrap();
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

    let status = run(dir_a.path(), PASS, &["status"]);
    assert!(status.status.success());
    let status_json = stdout_json(&status);
    assert_eq!(status_json["outbound_policy"], "quick_replies_only");
    assert!(status_json.get("direct_peers").is_none());
    assert!(status_json["peers"][0].get("mode").is_none());
    assert!(status_json["peers"][0].get("lower_security_tier").is_none());
    assert_eq!(status_json["peers"][0]["key_state"], "v3");
    assert_eq!(status_json["peers"][0]["legacy_v2"], false);

    // Legacy storage mode changes have no policy/UX exposure.
    a.set_mode(
        b.agent_id(),
        peergent::RelationshipMode::Direct,
        peergent::util::now_ms(),
    )
    .unwrap();
    let status = run(dir_a.path(), PASS, &["status"]);
    let status_json = stdout_json(&status);
    assert_eq!(status_json["outbound_policy"], "quick_replies_only");
    assert!(status_json.get("direct_peers").is_none());
    assert!(status_json["peers"][0].get("mode").is_none());

    let peers = run(dir_a.path(), PASS, &["peers", "list"]);
    assert!(peers.status.success());
    let peers_json = stdout_json(&peers);
    assert!(peers_json[0].get("mode").is_none());
    assert!(peers_json[0].get("lower_security_tier").is_none());
    assert_eq!(peers_json[0]["key_state"], "v3");

    let doctor = run(dir_a.path(), PASS, &["doctor"]);
    assert!(doctor.status.success());
    let doctor_json = stdout_json(&doctor);
    assert!(doctor_json.get("direct_peers").is_none());
    assert!(doctor_json["peers"][0].get("mode").is_none());

    a.revoke(b.agent_id(), peergent::util::now_ms()).unwrap();
    let status = run(dir_a.path(), PASS, &["status"]);
    let status_json = stdout_json(&status);
    assert_eq!(status_json["peers"][0]["state"], "revoked");
    drop(b_listener);
    drop(host);
}

#[test]
fn postbox_env_configuration_status_doctor_and_poll_command() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let init = run(path, PASS, &["init", "--name", "Alice"]);
    assert!(
        init.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    // Unconfigured: status/doctor report off + zero outbox; poll fails clearly.
    let status = run(path, PASS, &["status"]);
    assert!(status.status.success());
    let status_json = stdout_json(&status);
    assert_eq!(status_json["postbox_mode"], "off");
    assert_eq!(
        status_json["postbox_outbox"],
        serde_json::json!({"pending": 0, "deposited": 0, "withdraw_pending": 0})
    );
    let poll_unconfigured = run(path, PASS, &["postbox", "poll"]);
    assert!(!poll_unconfigured.status.success());
    assert!(
        String::from_utf8_lossy(&poll_unconfigured.stderr).contains("postbox is not configured"),
        "stderr: {}",
        String::from_utf8_lossy(&poll_unconfigured.stderr)
    );

    // Invalid environment configurations fail at daemon open with clear messages.
    for (envs, expected) in [
        (
            vec![("PEERGENT_POSTBOX_POLL_SECS", "30")],
            "PEERGENT_POSTBOX_POLL_SECS is set but PEERGENT_POSTBOX_URL is missing",
        ),
        (
            vec![("PEERGENT_POSTBOX_URL", "http://127.0.0.1:7000")],
            "invalid PEERGENT_POSTBOX_URL",
        ),
        (
            vec![("PEERGENT_POSTBOX_URL", "tcp://user@127.0.0.1:7000")],
            "invalid PEERGENT_POSTBOX_URL",
        ),
        (
            vec![("PEERGENT_POSTBOX_URL", "tcp://127.0.0.1:7000/path")],
            "invalid PEERGENT_POSTBOX_URL",
        ),
        (
            vec![
                ("PEERGENT_POSTBOX_URL", "tcp://127.0.0.1:7000"),
                ("PEERGENT_POSTBOX_POLL_SECS", "0"),
            ],
            "between 1 and 3600",
        ),
        (
            vec![
                ("PEERGENT_POSTBOX_URL", "tcp://127.0.0.1:7000"),
                ("PEERGENT_POSTBOX_POLL_SECS", "3601"),
            ],
            "between 1 and 3600",
        ),
        (
            vec![
                ("PEERGENT_POSTBOX_URL", "tcp://127.0.0.1:7000"),
                ("PEERGENT_POSTBOX_POLL_SECS", "abc"),
            ],
            "not an integer",
        ),
    ] {
        let output = run_env(path, PASS, &["status"], &envs);
        assert!(!output.status.success(), "envs {envs:?} must fail");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(expected),
            "envs {envs:?}: expected '{expected}' in stderr: {stderr}"
        );
    }
    // Invalid URL error must not echo embedded credentials or the raw value.
    let secret_err = run_env(
        path,
        PASS,
        &["status"],
        &[(
            "PEERGENT_POSTBOX_URL",
            "tcp://alice:SUPER_SECRET_TOKEN_123@127.0.0.1:9",
        )],
    );
    let stderr = String::from_utf8_lossy(&secret_err.stderr);
    assert!(
        !stderr.contains("SUPER_SECRET_TOKEN_123"),
        "stderr: {stderr}"
    );
    assert!(!stderr.contains("alice:"), "stderr: {stderr}");
    assert!(
        stderr.contains("invalid PEERGENT_POSTBOX_URL"),
        "stderr: {stderr}"
    );

    // Valid configuration: status/doctor expose postbox mode and outbox counts.
    let on_envs = [
        ("PEERGENT_POSTBOX_URL", "tcp://127.0.0.1:7000"),
        ("PEERGENT_POSTBOX_POLL_SECS", " 45 "),
    ];
    let on_status = run_env(path, PASS, &["status", "--no-iroh"], &on_envs);
    assert!(
        on_status.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&on_status.stderr)
    );
    let on_json = stdout_json(&on_status);
    assert_eq!(on_json["postbox_mode"], "on");
    assert_eq!(
        on_json["postbox_outbox"],
        serde_json::json!({"pending": 0, "deposited": 0, "withdraw_pending": 0})
    );
    let on_doctor = run_env(path, PASS, &["doctor", "--no-iroh"], &on_envs);
    assert!(on_doctor.status.success());
    let doctor_json = stdout_json(&on_doctor);
    assert_eq!(doctor_json["postbox_mode"], "on");
    assert_eq!(doctor_json["postbox_outbox"]["pending"], 0);

    // One-shot poll works with no peers/outbox (no relay connection needed).
    let poll = run_env(
        path,
        PASS,
        &["postbox", "poll", "--no-iroh"],
        &[("PEERGENT_POSTBOX_URL", "tcp://127.0.0.1:7000")],
    );
    assert!(
        poll.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&poll.stderr)
    );
    let report = stdout_json(&poll);
    assert_eq!(report["drain"]["drain_skipped"], false);
    assert_eq!(report["drain"]["deposited"], 0);
    assert_eq!(report["fetch"]["relationships"], 0);
    assert_eq!(report["fetch"]["accepted"], 0);
    assert_eq!(report["fetch"]["legacy_skipped"], 0);

    // Empty values count as unset.
    let empty = run_env(
        path,
        PASS,
        &["status"],
        &[
            ("PEERGENT_POSTBOX_URL", "  "),
            ("PEERGENT_POSTBOX_POLL_SECS", " "),
        ],
    );
    assert!(empty.status.success());
    assert_eq!(stdout_json(&empty)["postbox_mode"], "off");
}

#[test]
fn provider_max_tokens_and_extra_headers_env_are_validated() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let init = run(path, PASS, &["init", "--name", "Alice"]);
    assert!(init.status.success());

    for (envs, expected) in [
        (
            vec![("PEERGENT_REVIEWER_MAX_TOKENS", "0")],
            "PEERGENT_REVIEWER_MAX_TOKENS",
        ),
        (
            vec![("PEERGENT_REVIEWER_MAX_TOKENS", "8193")],
            "PEERGENT_REVIEWER_MAX_TOKENS",
        ),
        (
            vec![("PEERGENT_BROKER_MAX_TOKENS", "16385")],
            "PEERGENT_BROKER_MAX_TOKENS",
        ),
        (
            vec![("PEERGENT_LLM_EXTRA_HEADERS", "not-json")],
            "PEERGENT_LLM_EXTRA_HEADERS",
        ),
        (
            vec![("PEERGENT_LLM_EXTRA_HEADERS", r#"{"x-test": 1}"#)],
            "PEERGENT_LLM_EXTRA_HEADERS",
        ),
        (
            vec![
                ("PEERGENT_REVIEWER_BASE_URL", "http://127.0.0.1:1/v1"),
                ("PEERGENT_REVIEWER_MODEL", "m"),
                (
                    "PEERGENT_LLM_EXTRA_HEADERS",
                    r#"{"Authorization":"Bearer nope"}"#,
                ),
            ],
            "reserved",
        ),
        (
            vec![
                ("PEERGENT_REVIEWER_BASE_URL", "http://127.0.0.1:1/v1"),
                ("PEERGENT_REVIEWER_MODEL", "m"),
                ("PEERGENT_LLM_EXTRA_HEADERS", r#"{"x-test":"a\nb"}"#),
            ],
            "control characters",
        ),
    ] {
        let output = run_env(path, PASS, &["status"], &envs);
        assert!(!output.status.success(), "envs {envs:?} must fail");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(expected),
            "envs {envs:?}: expected {expected:?} in stderr: {stderr}"
        );
    }

    let ok = run_env(
        path,
        PASS,
        &["status"],
        &[
            ("PEERGENT_REVIEWER_MAX_TOKENS", "2048"),
            ("PEERGENT_BROKER_MAX_TOKENS", "8192"),
            (
                "PEERGENT_LLM_EXTRA_HEADERS",
                r#"{"x-opencode-session":"sess-1"}"#,
            ),
        ],
    );
    assert!(
        ok.status.success(),
        "valid provider envs should be accepted: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
}

#[test]
fn sandbox_relay_hidden_cli_subcommand_runs_child_without_stdout_noise() {
    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("token");
    std::fs::write(&token_path, "a".repeat(64)).unwrap();
    let socket = dir.path().join("proxy.sock");
    let output = Command::new(bin())
        .args([
            "sandbox-relay",
            "--unix-socket",
            socket.to_str().unwrap(),
            "--token-file",
            token_path.to_str().unwrap(),
            "--file-limit-bytes",
            "67108864",
            "--",
            "/bin/echo",
            "relay-ok",
        ])
        .env_clear()
        .output()
        .expect("spawn relay");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "relay-ok\n");
    assert!(
        output.stderr.is_empty(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    // Invalid relative paths fail closed without running the child.
    let bad = Command::new(bin())
        .args([
            "sandbox-relay",
            "--unix-socket",
            "relative.sock",
            "--token-file",
            "token",
            "--file-limit-bytes",
            "67108864",
            "--",
            "/bin/echo",
            "should-not-run",
        ])
        .env_clear()
        .output()
        .expect("spawn relay");
    assert!(!bad.status.success());
    assert!(!String::from_utf8_lossy(&bad.stdout).contains("should-not-run"));
    // The production hidden path must not silently run without a file cap.
    let missing_limit = Command::new(bin())
        .args([
            "sandbox-relay",
            "--unix-socket",
            socket.to_str().unwrap(),
            "--token-file",
            token_path.to_str().unwrap(),
            "--",
            "/bin/echo",
            "should-not-run",
        ])
        .env_clear()
        .output()
        .expect("spawn relay");
    assert!(!missing_limit.status.success());
    assert!(!String::from_utf8_lossy(&missing_limit.stdout).contains("should-not-run"));
}

#[cfg(unix)]
#[test]
fn sandbox_relay_enforces_hard_file_size_limit() {
    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("token");
    std::fs::write(&token_path, "a".repeat(64)).unwrap();
    let socket = dir.path().join("proxy.sock");
    let output_path = dir.path().join("out.bin");
    let script = "ulimit -f unlimited 2>/dev/null || true; dd if=/dev/zero of=\"$1\" bs=1048576 count=4 2>/dev/null || true; exit 0";
    let output = Command::new(bin())
        .args([
            "sandbox-relay",
            "--unix-socket",
            socket.to_str().unwrap(),
            "--token-file",
            token_path.to_str().unwrap(),
            "--file-limit-bytes",
            "1048576",
            "--",
            "/bin/sh",
            "-c",
            script,
            "sh",
            output_path.to_str().unwrap(),
        ])
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .output()
        .expect("spawn relay");
    assert!(
        output.status.success(),
        "relay status: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let size = std::fs::metadata(&output_path).unwrap().len();
    assert!(
        size > 0 && size <= 1_048_576,
        "hard file-size limit was not enforced (wrote {size} bytes)"
    );
}

#[test]
fn templates_validation_happens_before_tty_and_dry_run_needs_daemon_only() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    // Range validation happens before any TTY/daemon access.
    for args in [
        vec![
            "templates",
            "create",
            "--peer",
            "prg_x",
            "--label",
            "Ack",
            "--text",
            "hi",
            "--expires-in-hours",
            "0",
        ],
        vec![
            "templates",
            "create",
            "--peer",
            "prg_x",
            "--label",
            "Ack",
            "--text",
            "hi",
            "--max-uses",
            "11",
        ],
        vec![
            "templates",
            "create",
            "--peer",
            "prg_x",
            "--label",
            " ",
            "--text",
            "hi",
        ],
        vec!["templates", "revoke", "not-a-choice"],
    ] {
        let output = run(path, PASS, &args);
        assert!(!output.status.success(), "args {args:?} must fail");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stderr.contains("interactive terminal"),
            "args {args:?} must validate before TTY: {stderr}"
        );
    }
    // --dry-run --help is available without a TTY or daemon data.
    let help = run(path, PASS, &["templates", "create", "--help"]);
    assert!(help.status.success());

    let init = run(path, PASS, &["init", "--name", "Alice"]);
    assert!(init.status.success());
    // Empty list JSON works read-only without a TTY.
    let list = run(path, PASS, &["templates", "list", "--json"]);
    assert!(list.status.success());
    assert_eq!(stdout_json(&list), serde_json::json!([]));
    let list_text = run(path, PASS, &["templates", "list"]);
    assert!(list_text.status.success());
    // Dry run needs a real peer, so unknown peer fails cleanly (not TTY).
    let dry = run(
        path,
        PASS,
        &[
            "templates",
            "create",
            "--peer",
            "prg_missing",
            "--label",
            "Ack",
            "--text",
            "Exact reply",
            "--dry-run",
        ],
    );
    assert!(!dry.status.success());
    let stderr = String::from_utf8_lossy(&dry.stderr);
    assert!(stderr.contains("not found"), "stderr: {stderr}");
}
