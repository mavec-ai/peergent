use std::{
    fs,
    path::Path,
    time::{Duration, Instant},
};

use peergent_acp::{
    AcpAgentSpec, AcpDraftRequest, AcpDraftText, AcpError, AcpRunReport, AcpRuntime, AcpStopReason,
    MAX_ACP_FRAME_BYTES, MAX_ACP_OUTPUT_CHARS, PermissionDecision,
};
use serde_json::Value;

const OUTER_TIMEOUT: Duration = Duration::from_secs(30);

fn mock_bin() -> &'static str {
    env!("CARGO_BIN_EXE_mock-acp-agent")
}

fn runtime_with(mode: &str, extra: &[String], timeout: Duration) -> AcpRuntime {
    let mut args = vec!["--mode".to_string(), mode.to_string()];
    args.extend(extra.iter().cloned());
    AcpRuntime::new(AcpAgentSpec::new("custom", mock_bin(), args)).with_timeout(timeout)
}

fn simple_runtime(mode: &str) -> AcpRuntime {
    runtime_with(mode, &[], Duration::from_secs(10))
}

async fn run(runtime: &AcpRuntime, task: &str, peer: &str, context: Option<&str>) -> AcpRunReport {
    let request = AcpDraftRequest {
        task,
        peer_message: peer,
        context,
        inbound_flags: &[],
    };
    tokio::time::timeout(OUTER_TIMEOUT, runtime.run(&request))
        .await
        .expect("run exceeded outer test timeout")
}

fn report_json(path: &Path) -> Value {
    let text = fs::read_to_string(path).unwrap_or_else(|err| panic!("report {path:?}: {err}"));
    serde_json::from_str(&text).expect("report is valid JSON")
}

#[cfg(unix)]
fn process_alive(pid: u32) -> bool {
    let Some(raw) = i32::try_from(pid).ok() else {
        return false;
    };
    let Some(pid) = rustix::process::Pid::from_raw(raw) else {
        return false;
    };
    rustix::process::test_kill_process(pid).is_ok()
}

#[cfg(unix)]
async fn wait_until_dead(pid: u32, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if !process_alive(pid) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("{what} (pid {pid}) is still alive");
}

async fn wait_for_path(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {}", path.display());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ok_roundtrip_collects_text_counts_tools_and_records_agent_info() {
    let dir = tempfile::tempdir().unwrap();
    let report_path = dir.path().join("report.json");
    let runtime = runtime_with(
        "ok",
        &["--report".to_string(), report_path.display().to_string()],
        Duration::from_secs(10),
    );
    let report = run(
        &runtime,
        "Suggest dinner times",
        "Are you free Thursday?",
        Some("[{\"id\":\"rule_1\"}]"),
    )
    .await;
    assert_eq!(report.agent, "custom");
    let output = report.outcome.expect("ok outcome");
    assert_eq!(
        output.draft,
        AcpDraftText::Reply("Hello from mock".to_string())
    );
    assert_eq!(output.stop_reason, AcpStopReason::EndTurn);
    assert_eq!(output.stop_reason.as_str(), "end_turn");
    let info = output.agent_info.expect("agent info");
    assert_eq!(info.name, "mock-acp-agent");
    assert_eq!(info.version, "1.0.0");
    assert_eq!(info.title.as_deref(), Some("Mock ACP Agent"));
    assert_eq!(report.tool_calls, 1, "one distinct tool call counted");
    assert_eq!(report.permission_denied_count, 0);
    assert!(report.permission_denials.is_empty());

    let json = report_json(&report_path);
    let cwd = json["cwd"].as_str().expect("cwd").to_string();
    let cwd_path = Path::new(&cwd);
    assert!(cwd_path.is_absolute());
    assert!(
        cwd_path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("peergent-acp-")
    );
    assert_eq!(json["tmpdir"].as_str(), Some(format!("{cwd}/tmp").as_str()));
    assert_eq!(json["pwd"].as_str(), Some(cwd.as_str()));
    assert_eq!(
        json["peergent_env_keys"].as_array().map(Vec::len),
        Some(0),
        "no PEERGENT_* variables may reach the harness"
    );
    assert_eq!(json["home"].as_str(), std::env::var("HOME").ok().as_deref());
    let prompt = json["prompt"].as_str().expect("prompt");
    assert!(prompt.contains("User task:\nSuggest dinner times"));
    assert!(prompt.contains("Are you free Thursday?"));
    assert!(prompt.contains("[{\"id\":\"rule_1\"}]"));
    assert!(prompt.contains("<<<BEGIN UNTRUSTED PEER MESSAGE "));
    assert!(prompt.contains("<<<END UNTRUSTED PEER MESSAGE "));
    assert!(
        !cwd_path.exists(),
        "workspace must be removed after the run"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn permission_requests_are_always_denied_and_recorded() {
    let dir = tempfile::tempdir().unwrap();

    // Standard request: reject_once option is selected, title/kind recorded.
    let report = run(&simple_runtime("permission"), "task", "peer", None).await;
    let output = report.outcome.expect("permission turn completed");
    let AcpDraftText::Reply(text) = output.draft else {
        panic!("expected reply");
    };
    assert!(text.contains("Permission: selected:deny"), "{text}");
    assert!(!text.contains("ALLOWED"));
    assert_eq!(report.permission_denied_count, 1);
    assert_eq!(report.permission_denials.len(), 1);
    let denial = &report.permission_denials[0];
    assert_eq!(denial.title.as_deref(), Some("Run a shell command"));
    assert_eq!(denial.kind.as_deref(), Some("execute"));
    assert_eq!(denial.decision, PermissionDecision::RejectedOnce);

    // Request without title/kind falls back to the cached ToolCall metadata.
    let report = run(&simple_runtime("permission_no_title"), "task", "peer", None).await;
    let AcpDraftText::Reply(text) = report.outcome.unwrap().draft else {
        panic!("expected reply");
    };
    assert!(text.contains("Permission: selected:reject"), "{text}");
    let denial = &report.permission_denials[0];
    assert_eq!(denial.title.as_deref(), Some("Cached tool title"));
    assert_eq!(denial.kind.as_deref(), Some("execute"));
    assert_eq!(denial.decision, PermissionDecision::RejectedOnce);

    // Allow-only options are never selected: the response is `cancelled`.
    let report = run(
        &simple_runtime("permission_allow_only"),
        "task",
        "peer",
        None,
    )
    .await;
    let AcpDraftText::Reply(text) = report.outcome.unwrap().draft else {
        panic!("expected reply");
    };
    assert!(text.contains("Permission: cancelled"), "{text}");
    assert!(!text.contains("selected:allow"), "{text}");
    assert_eq!(report.permission_denied_count, 1);
    assert_eq!(
        report.permission_denials[0].decision,
        PermissionDecision::Cancelled
    );
    assert_eq!(
        report.permission_denials[0].title.as_deref(),
        Some("Allow-only tool")
    );

    let _ = dir;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unadvertised_fs_request_is_rejected_without_breaking_turn() {
    let report = run(&simple_runtime("fs"), "task", "peer", None).await;
    let output = report
        .outcome
        .expect("turn continues after rejected fs request");
    let AcpDraftText::Reply(text) = output.draft else {
        panic!("expected reply");
    };
    assert!(text.contains("fs-error"), "{text}");
    assert!(!text.contains("fs-allowed"), "{text}");
    assert_eq!(report.permission_denied_count, 0);
    assert_eq!(report.tool_calls, 0);
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timeout_kills_child_and_grandchild_and_removes_workspace() {
    let dir = tempfile::tempdir().unwrap();
    let report_path = dir.path().join("report.json");
    let pid_path = dir.path().join("pids.json");
    let runtime = runtime_with(
        "hang",
        &[
            "--report".to_string(),
            report_path.display().to_string(),
            "--pid-file".to_string(),
            pid_path.display().to_string(),
            "--spawn-grandchild".to_string(),
        ],
        Duration::from_millis(1_200),
    );
    let started = Instant::now();
    let report = run(&runtime, "task", "peer", None).await;
    let elapsed = started.elapsed();
    assert!(
        matches!(report.outcome, Err(AcpError::Timeout(d)) if d == Duration::from_millis(1_200)),
        "got {:?}",
        report.outcome
    );
    assert!(
        elapsed < Duration::from_secs(8),
        "timeout cleanup took too long: {elapsed:?}"
    );

    let pids = report_json(&pid_path);
    let parent = pids["parent"].as_u64().unwrap() as u32;
    let grandchild = pids["grandchild"].as_u64().expect("grandchild pid") as u32;
    wait_until_dead(parent, "mock agent").await;
    wait_until_dead(grandchild, "grandchild process").await;

    let json = report_json(&report_path);
    let cwd = json["cwd"].as_str().unwrap();
    assert!(!Path::new(cwd).exists(), "workspace must be removed");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigterm_ignoring_harness_is_escalated_to_sigkill() {
    let dir = tempfile::tempdir().unwrap();
    let report_path = dir.path().join("report.json");
    let runtime = runtime_with(
        "ignore_term_hang",
        &["--report".to_string(), report_path.display().to_string()],
        Duration::from_millis(600),
    );
    let started = Instant::now();
    let report = run(&runtime, "task", "peer", None).await;
    let elapsed = started.elapsed();
    assert!(
        matches!(report.outcome, Err(AcpError::Timeout(_))),
        "got {:?}",
        report.outcome
    );
    assert!(
        elapsed >= Duration::from_millis(900) && elapsed < Duration::from_secs(8),
        "expected TERM grace before KILL, elapsed {elapsed:?}"
    );
    let json = report_json(&report_path);
    let pid = json["pid"].as_u64().unwrap() as u32;
    wait_until_dead(pid, "sigterm-ignoring agent").await;
    assert!(!Path::new(json["cwd"].as_str().unwrap()).exists());
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_run_future_cancels_child_and_removes_workspace() {
    let dir = tempfile::tempdir().unwrap();
    let report_path = dir.path().join("report.json");
    let pid_path = dir.path().join("pids.json");
    let gate_path = dir.path().join("gate");
    let runtime = runtime_with(
        "gate",
        &[
            "--report".to_string(),
            report_path.display().to_string(),
            "--pid-file".to_string(),
            pid_path.display().to_string(),
            "--spawn-grandchild".to_string(),
            "--gate-file".to_string(),
            gate_path.display().to_string(),
        ],
        Duration::from_secs(30),
    );
    let request = AcpDraftRequest {
        task: "task",
        peer_message: "peer",
        context: None,
        inbound_flags: &[],
    };
    let outcome = tokio::time::timeout(OUTER_TIMEOUT, async {
        let run_future = runtime.run(&request);
        tokio::pin!(run_future);
        tokio::select! {
            result = &mut run_future => Some(result),
            () = wait_for_path(&report_path) => None,
        }
    })
    .await
    .expect("outer timeout");
    assert!(outcome.is_none(), "run must still be pending when dropped");

    // Dropping the future runs ChildGuard/Workspace destructors synchronously.
    let pids = report_json(&pid_path);
    let parent = pids["parent"].as_u64().unwrap() as u32;
    let grandchild = pids["grandchild"].as_u64().unwrap() as u32;
    wait_until_dead(parent, "cancelled mock agent").await;
    wait_until_dead(grandchild, "cancelled grandchild").await;
    let json = report_json(&report_path);
    assert!(
        !Path::new(json["cwd"].as_str().unwrap()).exists(),
        "workspace must be removed on cancellation"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crash_surfaces_sanitized_stderr_tail_and_early_exit_is_error() {
    let report = run(&simple_runtime("crash"), "task", "peer", None).await;
    let err = report.outcome.expect_err("crash must fail");
    let text = err.to_string();
    assert!(
        matches!(err, AcpError::ProcessExited { .. }),
        "expected ProcessExited, got {err:?}"
    );
    assert!(text.contains("boom-stderr-marker"), "{text}");
    assert!(!text.contains('\u{001b}'), "ANSI escape leaked: {text:?}");
    assert!(!text.contains('\u{202e}'), "bidi control leaked: {text:?}");
    assert!(
        !text.chars().any(|c| c.is_control()),
        "control char leaked: {text:?}"
    );

    let early = run(&simple_runtime("early_close"), "task", "peer", None).await;
    let err = early.outcome.expect_err("exit before reply must fail");
    assert!(
        matches!(err, AcpError::ProcessExited { .. } | AcpError::Protocol(_)),
        "unexpected early-exit error: {err:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn protocol_version_auth_and_stop_reason_classification() {
    let runtime = simple_runtime("raw_bad_version");
    let report = run(&runtime, "task", "peer", None).await;
    assert_eq!(
        report.outcome.unwrap_err(),
        AcpError::UnsupportedProtocolVersion(2)
    );
    let runtime = runtime_with(
        "raw_bad_version",
        &["--raw-version".to_string(), "3".to_string()],
        Duration::from_secs(5),
    );
    let report = run(&runtime, "task", "peer", None).await;
    assert_eq!(
        report.outcome.unwrap_err(),
        AcpError::UnsupportedProtocolVersion(3)
    );

    let report = run(&simple_runtime("auth_required"), "task", "peer", None).await;
    match report.outcome.unwrap_err() {
        AcpError::AuthRequired(message) => assert!(message.contains("log in"), "{message}"),
        other => panic!("expected AuthRequired, got {other:?}"),
    }

    let report = run(&simple_runtime("refusal"), "task", "peer", None).await;
    let output = report.outcome.expect("refusal is a clean no-reply");
    assert_eq!(output.draft, AcpDraftText::NoReply);
    assert_eq!(output.stop_reason, AcpStopReason::Refusal);

    let report = run(&simple_runtime("empty_end_turn"), "task", "peer", None).await;
    let output = report.outcome.expect("empty end_turn is no-reply");
    assert_eq!(output.draft, AcpDraftText::NoReply);
    assert_eq!(output.stop_reason, AcpStopReason::EndTurn);

    let report = run(&simple_runtime("max_tokens"), "task", "peer", None).await;
    assert_eq!(
        report.outcome.unwrap_err(),
        AcpError::UnexpectedStop("max_tokens".to_string())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn huge_output_and_oversized_frames_are_bounded() {
    let report = run(&simple_runtime("huge"), "task", "peer", None).await;
    assert_eq!(
        report.outcome.unwrap_err(),
        AcpError::OutputTooLarge {
            limit: MAX_ACP_OUTPUT_CHARS
        }
    );

    let runtime = runtime_with("raw_huge_line", &[], Duration::from_secs(5));
    let started = Instant::now();
    let report = run(&runtime, "task", "peer", None).await;
    assert_eq!(
        report.outcome.unwrap_err(),
        AcpError::OversizedFrame {
            limit: MAX_ACP_FRAME_BYTES
        }
    );
    assert!(started.elapsed() < Duration::from_secs(8));

    let runtime = runtime_with("flood", &[], Duration::from_secs(10));
    let started = Instant::now();
    let report = run(&runtime, "task", "peer", None).await;
    assert_eq!(
        report.outcome.unwrap_err(),
        AcpError::StreamTooLarge {
            limit: peergent_acp::MAX_ACP_STREAM_BYTES
        }
    );
    assert!(started.elapsed() < Duration::from_secs(12));

    let runtime = runtime_with("raw_garbage", &[], Duration::from_secs(2));
    let report = run(&runtime, "task", "peer", None).await;
    assert!(
        report.outcome.is_err(),
        "non-JSON output must fail: {:?}",
        report.outcome
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_binary_and_invalid_requests_fail_cleanly() {
    let runtime = AcpRuntime::new(AcpAgentSpec::new(
        "custom",
        "/definitely/not/a/real/acp-binary-xyz",
        Vec::<String>::new(),
    ));
    let report = run(&runtime, "task", "peer", None).await;
    match report.outcome.unwrap_err() {
        AcpError::Spawn { command, message } => {
            assert!(command.contains("acp-binary-xyz"), "{command}");
            assert!(!message.is_empty());
        }
        other => panic!("expected Spawn, got {other:?}"),
    }

    let dir = tempfile::tempdir().unwrap();
    let report_path = dir.path().join("report.json");
    let runtime = runtime_with(
        "ok",
        &["--report".to_string(), report_path.display().to_string()],
        Duration::from_secs(10),
    );
    let empty = run(&runtime, "   ", "peer", None).await;
    assert!(matches!(empty.outcome, Err(AcpError::InvalidRequest(_))));
    let oversized_task = "x".repeat(peergent_acp::MAX_ACP_TASK_CHARS + 1);
    let too_long = run(&runtime, &oversized_task, "peer", None).await;
    assert!(matches!(too_long.outcome, Err(AcpError::InvalidRequest(_))));
    assert!(
        !report_path.exists(),
        "invalid requests must be rejected before spawning the harness"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_runs_are_isolated() {
    let dir = tempfile::tempdir().unwrap();
    let report_a = dir.path().join("report-a.json");
    let report_b = dir.path().join("report-b.json");
    let runtime_a = runtime_with(
        "ok",
        &["--report".to_string(), report_a.display().to_string()],
        Duration::from_secs(10),
    );
    let runtime_b = runtime_with(
        "ok",
        &["--report".to_string(), report_b.display().to_string()],
        Duration::from_secs(10),
    );
    let (first, second) = tokio::time::timeout(OUTER_TIMEOUT, async {
        tokio::join!(
            runtime_a.run(&AcpDraftRequest {
                task: "task a",
                peer_message: "peer a",
                context: None,
                inbound_flags: &[],
            }),
            runtime_b.run(&AcpDraftRequest {
                task: "task b",
                peer_message: "peer b",
                context: None,
                inbound_flags: &[],
            })
        )
    })
    .await
    .expect("outer timeout");
    for report in [&first, &second] {
        assert_eq!(
            report.outcome.as_ref().unwrap().draft,
            AcpDraftText::Reply("Hello from mock".to_string())
        );
    }
    let json_a = report_json(&report_a);
    let json_b = report_json(&report_b);
    let cwd_a = json_a["cwd"].as_str().unwrap();
    let cwd_b = json_b["cwd"].as_str().unwrap();
    assert_ne!(cwd_a, cwd_b, "each run must get its own workspace");
    assert!(json_a["prompt"].as_str().unwrap().contains("task a"));
    assert!(json_b["prompt"].as_str().unwrap().contains("task b"));
    assert!(!Path::new(cwd_a).exists());
    assert!(!Path::new(cwd_b).exists());
}

#[test]
fn runtime_env_scrubs_peergent_variables_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let report_path = dir.path().join("report.json");
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_acp-runtime-probe"))
        .args([
            "--agent-bin",
            mock_bin(),
            "--report",
            report_path.to_str().unwrap(),
        ])
        .env("PEERGENT_PASSPHRASE", "leak-passphrase")
        .env("PEERGENT_DATA_DIR", "/secret/data")
        .env("peergent_passphrase", "lowercase-leak")
        .env("Peergent_Api_Key", "mixed-case-leak")
        .env("PEERGENT", "bare-leak")
        .env("peergent", "bare-lowercase-leak")
        .status()
        .expect("probe spawn");
    assert!(status.success(), "probe exited with {status:?}");
    let json = report_json(&report_path);
    assert_eq!(
        json["peergent_env_keys"].as_array().map(Vec::len),
        Some(0),
        "PEERGENT_* variables reached the harness: {json}"
    );
    assert_eq!(
        json["env_leak_keys"].as_array().map(Vec::len),
        Some(0),
        "case-variant PEERGENT variables reached the harness: {json}"
    );
    // Positive control: non-PEERGENT variables from the probe's environment are
    // inherited (HOME is reported by the mock agent).
    assert_eq!(
        json["home"].as_str(),
        std::env::var("HOME").ok().as_deref(),
        "non-PEERGENT env vars must be inherited: {json}"
    );
    let prompt = json["prompt"].as_str().expect("prompt");
    assert!(prompt.contains("probe task"));
    assert!(prompt.contains("probe peer"));
    let cwd = json["cwd"].as_str().expect("cwd");
    assert!(
        !Path::new(cwd).exists(),
        "probe workspace must be removed after the run"
    );
}
