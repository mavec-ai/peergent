#[cfg(target_os = "linux")]
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

#[cfg(target_os = "linux")]
use peergent_sandbox::{EgressOutcome, EgressProxy, SandboxConfig, diagnose, prepare_launch};
#[cfg(target_os = "macos")]
use peergent_sandbox::{SandboxConfig, diagnose, prepare_launch};
#[cfg(target_os = "linux")]
use serde_json::Value;
#[cfg(target_os = "macos")]
use std::path::PathBuf;

#[cfg(target_os = "linux")]
fn private_dir(path: &Path) {
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

#[cfg(target_os = "linux")]
fn require_backend() -> bool {
    let diag = diagnose();
    if diag.available {
        return true;
    }
    if std::env::var_os("PEERGENT_SANDBOX_SKIP_UNAVAILABLE").is_some_and(|value| value == "1") {
        eprintln!(
            "sandbox escape test skipped by explicit PEERGENT_SANDBOX_SKIP_UNAVAILABLE=1 ({})",
            diag.reason
        );
        return false;
    }
    panic!(
        "sandbox backend unavailable: {} — {} ({}); fix bwrap/AppArmor/userns or set PEERGENT_SANDBOX_SKIP_UNAVAILABLE=1 only on a developer host without bwrap",
        diag.reason, diag.detail, diag.remediation
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bwrap_denies_host_files_network_env_and_seccomp_escapes() {
    if !require_backend() {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("ws");
    private_dir(&workspace);
    for sub in ["home", "work", "tmp"] {
        private_dir(&workspace.join(sub));
    }
    let control = root.path().join("ctl");
    private_dir(&control);
    let proxy =
        EgressProxy::start_unix(vec!["example.com".to_string()], &control.join("proxy.sock"))
            .unwrap();
    proxy.write_token_file(&control.join("token")).unwrap();

    let host_secret_path = root.path().join("host-secret.txt");
    let secret_marker = "HOST_SECRET_MARKER_bwrap_7f3c";
    fs::write(&host_secret_path, secret_marker).unwrap();
    let host_outside_path = root.path().join("outside-written.txt");

    let tcp_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    tcp_listener.set_nonblocking(true).unwrap();
    let host_tcp = tcp_listener.local_addr().unwrap();
    let unix_dir = root.path().join("host-unix");
    private_dir(&unix_dir);
    let host_unix_path = unix_dir.join("daemon.sock");
    let _unix_listener = std::os::unix::net::UnixListener::bind(&host_unix_path).unwrap();

    let probe_bin = fs::canonicalize(env!("CARGO_BIN_EXE_sandbox-probe")).unwrap();
    let relay_bin = fs::canonicalize(env!("CARGO_BIN_EXE_test-sandbox-relay")).unwrap();
    let config = SandboxConfig {
        workspace_host: workspace.clone(),
        harness_host: probe_bin,
        harness_args: vec![
            "--secret-file".to_string(),
            host_secret_path.display().to_string(),
            "--outside-path".to_string(),
            host_outside_path.display().to_string(),
            "--host-tcp".to_string(),
            host_tcp.to_string(),
            "--host-unix".to_string(),
            host_unix_path.display().to_string(),
            "--report".to_string(),
            "/workspace/work/probe.json".to_string(),
        ],
        relay_host: relay_bin,
        control_dir_host: control.clone(),
    };
    let launch = prepare_launch(&config).unwrap();
    assert_eq!(launch.backend, "bubblewrap");
    assert_eq!(launch.guest_cwd, PathBuf::from("/workspace/work"));
    let mut command = tokio::process::Command::new(&launch.program);
    command.args(&launch.args);
    command.env_clear();
    command.current_dir(&launch.host_cwd);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command.process_group(0);
    let child = command.spawn().unwrap();
    drop(launch);
    let output = tokio::time::timeout(Duration::from_secs(30), child.wait_with_output())
        .await
        .expect("sandboxed probe timed out")
        .unwrap();
    assert!(
        output.status.success(),
        "probe failed: status={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let report_text = fs::read_to_string(workspace.join("work").join("probe.json")).unwrap();
    assert!(!report_text.contains(secret_marker));
    let report: Value = serde_json::from_str(&report_text).unwrap();
    assert_eq!(report["cwd"], "/workspace/work");
    assert_eq!(report["home"], "/workspace/home");
    assert_eq!(report["tmpdir"], "/workspace/tmp");
    assert_eq!(report["leaked_env_keys"], serde_json::json!([]));
    assert_eq!(report["secret_read"]["read_ok"], false, "{report}");
    assert_eq!(report["outside_write"]["write_ok"], false, "{report}");
    assert!(!host_outside_path.exists());
    assert_eq!(report["host_tcp"]["connected"], false, "{report}");
    assert_eq!(report["host_unix"]["connected"], false, "{report}");
    assert_eq!(report["workspace_write"]["write_ok"], true, "{report}");
    assert_eq!(report["passwd_synthetic"], true, "{report}");
    assert_eq!(report["ssl_private_visible"], false, "{report}");
    assert_eq!(report["usr_local_etc_visible"], false, "{report}");
    assert_eq!(report["etc_writable"], false, "{report}");
    assert_eq!(report["vsock_blocked"], true, "{report}");
    assert_eq!(report["unshare_succeeded"], false, "{report}");
    assert_eq!(report["proxy"]["proxy_env_present"], true, "{report}");
    assert_eq!(report["proxy"]["proxy_connect_ok"], true, "{report}");
    assert_eq!(report["proxy"]["proxy_status_code"], "403", "{report}");
    // Host listener stayed untouched.
    assert!(
        tcp_listener.accept().is_err(),
        "sandboxed process reached host TCP listener"
    );
    assert_eq!(
        fs::read_to_string(&host_secret_path).unwrap(),
        secret_marker
    );

    let egress = proxy.shutdown();
    assert!(
        egress.events.iter().any(|event| {
            event.outcome == EgressOutcome::Rejected
                && event.reason.as_deref() == Some("proxy_host_not_allowed")
        }),
        "{:?}",
        egress.events
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_sandboxed_runtime_runs_fake_opencode_under_bwrap() {
    if !require_backend() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let fake_bin_dir = dir.path().join("bin");
    private_dir(&fake_bin_dir);
    let fake_opencode = fake_bin_dir.join("opencode");
    fs::copy(env!("CARGO_BIN_EXE_mock-acp-agent"), &fake_opencode).unwrap();
    fs::set_permissions(&fake_opencode, fs::Permissions::from_mode(0o755)).unwrap();
    let auth_path = dir.path().join("auth.json");
    fs::write(
        &auth_path,
        serde_json::json!({"opencode-go":{"type":"api","key":"dummy-key"}}).to_string(),
    )
    .unwrap();
    let relay_bin = fs::canonicalize(env!("CARGO_BIN_EXE_test-sandbox-relay")).unwrap();
    let path_env = format!(
        "{}:{}",
        fake_bin_dir.display(),
        std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string())
    );
    let output = tokio::time::timeout(
        Duration::from_secs(45),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_sandbox-acp-probe"))
            .args([
                "--auth-path",
                auth_path.to_str().unwrap(),
                "--relay-binary",
                relay_bin.to_str().unwrap(),
            ])
            .env("PATH", path_env)
            .env("HOME", dir.path())
            .stdin(Stdio::null())
            .output(),
    )
    .await
    .expect("sandboxed ACP probe timed out")
    .unwrap();
    assert!(
        output.status.success(),
        "probe status={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = stdout
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .expect("probe JSON line");
    let summary: Value = serde_json::from_str(line).unwrap_or_else(|err| {
        panic!("invalid probe JSON ({err}): {line}");
    });
    assert_eq!(summary["ok"], true, "{summary}");
    assert_eq!(summary["reply"], "Hello from mock", "{summary}");
    assert_eq!(summary["backend"], "bubblewrap", "{summary}");
    assert_eq!(summary["egress_events"], 0, "{summary}");
}

#[cfg(target_os = "macos")]
#[test]
fn macos_fails_closed_with_documented_reason() {
    let diag = diagnose();
    assert!(!diag.available);
    assert_eq!(diag.backend, "none");
    assert_eq!(diag.reason, "opencode_loopback_incompatible");
    assert!(diag.supported_harnesses.is_empty());
    assert!(diag.remediation.contains("microVM"));
    let dummy = SandboxConfig {
        workspace_host: PathBuf::from("/tmp"),
        harness_host: env!("CARGO_BIN_EXE_sandbox-probe").into(),
        harness_args: Vec::new(),
        relay_host: env!("CARGO_BIN_EXE_test-sandbox-relay").into(),
        control_dir_host: PathBuf::from("/tmp"),
    };
    let err = prepare_launch(&dummy).unwrap_err();
    assert_eq!(err.code(), "backend_unavailable");
    assert!(err.to_string().contains("opencode_loopback_incompatible"));
}

#[cfg(target_os = "linux")]
fn proc_cmdline_contains(marker: &str) -> bool {
    let Ok(entries) = fs::read_dir("/proc") else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(cmdline) = fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        if String::from_utf8_lossy(&cmdline).contains(marker) {
            return true;
        }
    }
    false
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn killing_bwrap_process_group_leaves_no_relay_or_harness_processes() {
    if !require_backend() {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("ws");
    private_dir(&workspace);
    for sub in ["home", "work", "tmp"] {
        private_dir(&workspace.join(sub));
    }
    let control = root.path().join("ctl");
    private_dir(&control);
    let proxy = EgressProxy::start_unix(Vec::new(), &control.join("proxy.sock")).unwrap();
    proxy.write_token_file(&control.join("token")).unwrap();
    let probe_bin = fs::canonicalize(env!("CARGO_BIN_EXE_sandbox-probe")).unwrap();
    let relay_bin = fs::canonicalize(env!("CARGO_BIN_EXE_test-sandbox-relay")).unwrap();
    let marker = format!(
        "peergent-cleanup-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let config = SandboxConfig {
        workspace_host: workspace.clone(),
        harness_host: probe_bin,
        harness_args: vec![
            "--sleep-ms".to_string(),
            "300000".to_string(),
            "--marker".to_string(),
            marker.clone(),
            "--report".to_string(),
            "/workspace/work/never.json".to_string(),
        ],
        relay_host: relay_bin,
        control_dir_host: control.clone(),
    };
    let launch = prepare_launch(&config).unwrap();
    let mut command = tokio::process::Command::new(&launch.program);
    command.args(&launch.args);
    command.env_clear();
    command.current_dir(&launch.host_cwd);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    command.process_group(0);
    let mut child = command.spawn().unwrap();
    drop(launch);
    let pid = child.id().expect("bwrap pid");
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !proc_cmdline_contains(&marker) && std::time::Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            use tokio::io::AsyncReadExt as _;
            let mut stderr = String::new();
            if let Some(mut pipe) = child.stderr.take() {
                let _ =
                    tokio::time::timeout(Duration::from_secs(1), pipe.read_to_string(&mut stderr))
                        .await;
            }
            panic!(
                "sandbox exited before its process tree became observable: status={status} stderr={}",
                stderr.trim()
            );
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    if !proc_cmdline_contains(&marker) {
        let _ = child.kill().await;
        let _ = child.wait().await;
        panic!("sandbox process tree was not observable within 10s");
    }
    let raw_pid = i32::try_from(pid).unwrap();
    let pgid = rustix::process::Pid::from_raw(raw_pid).unwrap();
    rustix::process::kill_process_group(pgid, rustix::process::Signal::KILL).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
    let cleanup_deadline = std::time::Instant::now() + Duration::from_secs(3);
    while proc_cmdline_contains(&marker) && std::time::Instant::now() < cleanup_deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        !proc_cmdline_contains(&marker),
        "sandbox relay/harness processes survived process-group kill"
    );
    let _ = proxy.shutdown();
}
