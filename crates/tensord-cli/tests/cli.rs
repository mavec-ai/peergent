use std::{
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

use serde_json::Value;

const PASS: &str = "cli-test-passphrase";

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_tensord")
}

fn run(dir: &Path, pass: &str, args: &[&str]) -> std::process::Output {
    Command::new(bin())
        .args(args)
        .arg("--data-dir")
        .arg(dir)
        .env("TENSORD_PASSPHRASE", pass)
        .env_remove("TENSORD_REVIEWER_BASE_URL")
        .env_remove("TENSORD_REVIEWER_MODEL")
        .env_remove("TENSORD_REVIEWER_API_KEY")
        .output()
        .expect("failed to run tensord")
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
    assert!(agent_id.starts_with("td_"));
    assert_eq!(agent_id.len(), 29);

    let second_init = run(path, PASS, &["init", "--name", "Alice"]);
    assert!(!second_init.status.success());

    let status = run(path, PASS, &["status"]);
    assert!(status.status.success());
    let status_json = stdout_json(&status);
    assert_eq!(status_json["agent_id"], agent_id);
    assert_eq!(status_json["display_name"], "Alice");
    assert_eq!(status_json["review_mode"], "strict");
    assert_eq!(status_json["peers"].as_array().unwrap().len(), 0);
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

    let doctor = run(path, PASS, &["doctor"]);
    assert!(doctor.status.success());
    let doctor_json = stdout_json(&doctor);
    assert_eq!(doctor_json["audit_ok"], true);
    assert_eq!(doctor_json["keystore"], true);

    let peers = run(path, PASS, &["peers", "list"]);
    assert!(peers.status.success());
    assert_eq!(stdout_json(&peers), serde_json::json!([]));

    let pending = run(path, PASS, &["pending"]);
    assert!(pending.status.success());
    assert_eq!(stdout_json(&pending), serde_json::json!([]));

    let rules = run(path, PASS, &["rules", "list", "--peer", "td_missing"]);
    assert!(!rules.status.success());

    let send = run(
        path,
        PASS,
        &["send", "--peer", "td_missing", "--text", "hi"],
    );
    assert!(!send.status.success());

    let setup_codex = run(path, PASS, &["setup", "codex"]);
    assert!(setup_codex.status.success());
    assert!(String::from_utf8_lossy(&setup_codex.stdout).contains("[mcp_servers.tensord]"));

    let setup_claude = run(path, PASS, &["setup", "claude-code"]);
    assert!(String::from_utf8_lossy(&setup_claude.stdout).contains("mcpServers"));

    let setup_opencode = run(path, PASS, &["setup", "opencode"]);
    assert!(String::from_utf8_lossy(&setup_opencode.stdout).contains("\"mcp\""));

    let setup_gemini = run(path, PASS, &["setup", "gemini"]);
    assert!(String::from_utf8_lossy(&setup_gemini.stdout).contains("mcpServers"));

    let setup_mcp = run(path, PASS, &["setup", "mcp"]);
    assert!(String::from_utf8_lossy(&setup_mcp.stdout).contains("tensord"));
}

#[test]
fn init_requires_passphrase_env() {
    let dir = tempfile::tempdir().unwrap();
    let output = Command::new(bin())
        .args(["init", "--name", "Alice", "--data-dir"])
        .arg(dir.path())
        .env_remove("TENSORD_PASSPHRASE")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("TENSORD_PASSPHRASE"));
}

#[test]
fn mcp_command_speaks_jsonrpc_over_stdio() {
    let dir = tempfile::tempdir().unwrap();
    let init = run(dir.path(), PASS, &["init", "--name", "Alice"]);
    assert!(init.status.success());

    let mut child = Command::new(bin())
        .args(["mcp", "--data-dir"])
        .arg(dir.path())
        .env("TENSORD_PASSPHRASE", PASS)
        .env_remove("TENSORD_REVIEWER_BASE_URL")
        .env_remove("TENSORD_REVIEWER_MODEL")
        .env_remove("TENSORD_REVIEWER_API_KEY")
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
    assert_eq!(first["result"]["serverInfo"]["name"], "tensord");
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
        vec!["revoke", "--peer", "td_x"],
        vec!["inbox", "--peer", "td_x"],
        vec!["serve", "--listen", "127.0.0.1:0"],
        vec!["pair", "host"],
        vec!["pair", "join", "tensord://pair#tsd1.invalid.invalid"],
        vec!["rules", "delete", "rule_x"],
        vec![
            "rules",
            "set",
            "--peer",
            "td_x",
            "--effect",
            "allow",
            "--capability",
            "chat.send",
            "--text",
            "hello",
        ],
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
            "td_x",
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
