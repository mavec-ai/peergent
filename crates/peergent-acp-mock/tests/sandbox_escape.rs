#[cfg(target_os = "linux")]
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

#[cfg(target_os = "linux")]
use peergent_sandbox::{
    EgressOutcome, EgressProxy, ResourceLimits, SandboxConfig, SandboxLaunch, SandboxSeedFile,
    diagnose, prepare_launch,
};
#[cfg(target_os = "macos")]
use peergent_sandbox::{ResourceLimits, SandboxConfig, diagnose, prepare_launch};
#[cfg(target_os = "linux")]
use serde_json::Value;
#[cfg(target_os = "macos")]
use std::{path::PathBuf, time::Duration};

#[cfg(target_os = "linux")]
static LINUX_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(target_os = "linux")]
fn private_dir(path: &Path) {
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

#[cfg(target_os = "linux")]
fn require_backend() -> bool {
    let diag = diagnose();
    if diag.available {
        // --collect removes probe scopes asynchronously after the command exits;
        // allow a brief grace period, then fail if a probe unit truly leaks.
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut probes = probe_scope_units();
        while !probes.is_empty() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(25));
            probes = probe_scope_units();
        }
        assert!(
            probes.is_empty(),
            "doctor/probe left systemd probe scopes: {probes}"
        );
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
fn runtime_dir() -> String {
    format!("/run/user/{}", rustix::process::getuid().as_raw())
}

#[cfg(target_os = "linux")]
struct LaunchFixture {
    _root: tempfile::TempDir,
    workspace: PathBuf,
    launch: SandboxLaunch,
}

#[cfg(target_os = "linux")]
fn launch_fixture(
    harness_host: PathBuf,
    harness_args: Vec<String>,
    limits: ResourceLimits,
    seed_files: Vec<SandboxSeedFile>,
    timeout: Duration,
) -> LaunchFixture {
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
    let relay_bin = fs::canonicalize(env!("CARGO_BIN_EXE_test-sandbox-relay")).unwrap();
    let config = SandboxConfig {
        workspace_host: workspace.clone(),
        harness_host,
        harness_args,
        relay_host: relay_bin,
        control_dir_host: control,
        seed_files,
        resource_limits: limits,
        timeout,
    };
    let launch = prepare_launch(&config).expect("prepare sandbox launch");
    LaunchFixture {
        _root: root,
        workspace,
        launch,
    }
}

#[cfg(target_os = "linux")]
async fn run_fixture(
    fixture: LaunchFixture,
) -> (
    std::process::Output,
    PathBuf,
    tempfile::TempDir,
    Option<String>,
) {
    let LaunchFixture {
        _root,
        workspace,
        launch,
    } = fixture;
    let scope = launch.scope_handle();
    let scope_unit = scope.as_ref().map(|handle| handle.unit().to_string());
    let mut command = tokio::process::Command::new(&launch.program);
    command.args(&launch.args);
    command.env_clear();
    for (key, value) in &launch.env {
        command.env(key, value);
    }
    command.current_dir(&launch.host_cwd);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command.kill_on_drop(true);
    command.process_group(0);
    let child = command.spawn().expect("spawn sandboxed harness");
    drop(launch);
    match tokio::time::timeout(Duration::from_secs(30), child.wait_with_output()).await {
        Ok(output) => (
            output.expect("wait sandboxed harness"),
            workspace,
            _root,
            scope_unit,
        ),
        Err(_) => {
            if let Some(scope) = scope {
                let _ = scope.kill();
            }
            panic!("sandboxed harness timed out");
        }
    }
}

#[cfg(target_os = "linux")]
fn user_scope_units() -> String {
    let output = std::process::Command::new("/usr/bin/systemctl")
        .args([
            "--user",
            "list-units",
            "--all",
            "--plain",
            "--no-legend",
            "peergent-acp-*.scope",
        ])
        .env_clear()
        .env("XDG_RUNTIME_DIR", runtime_dir())
        .output()
        .expect("run systemctl list-units");
    assert!(
        output.status.success(),
        "systemctl --user list-units failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[cfg(target_os = "linux")]
fn scope_unit_present(unit: &str) -> bool {
    user_scope_units()
        .lines()
        .any(|line| line.split_whitespace().next() == Some(unit))
}

#[cfg(target_os = "linux")]
async fn wait_unit_gone(unit: &str) {
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while scope_unit_present(unit) && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        !scope_unit_present(unit),
        "leftover systemd scope unit: {unit}"
    );
}

#[cfg(target_os = "linux")]
fn probe_scope_units() -> String {
    let output = std::process::Command::new("/usr/bin/systemctl")
        .args([
            "--user",
            "list-units",
            "--all",
            "--plain",
            "--no-legend",
            "peergent-probe-*.scope",
        ])
        .env_clear()
        .env("XDG_RUNTIME_DIR", runtime_dir())
        .output()
        .expect("run systemctl list-units");
    assert!(
        output.status.success(),
        "systemctl --user list-units failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.lines()
        .filter(|line| {
            line.split_whitespace()
                .next()
                .is_some_and(|name| name.starts_with("peergent-probe-"))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(target_os = "linux")]
async fn wait_proc_gone(marker: &str) {
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while proc_cmdline_contains(marker) && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        !proc_cmdline_contains(marker),
        "sandbox descendant survived: {marker}"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bwrap_denies_host_files_network_env_and_seccomp_escapes() {
    let _serial = LINUX_TEST_LOCK.lock().await;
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
        seed_files: Vec::new(),
        resource_limits: ResourceLimits::default(),
        timeout: Duration::from_secs(30),
    };
    let launch = prepare_launch(&config).unwrap();
    assert_eq!(launch.backend, "bubblewrap");
    assert_eq!(launch.guest_cwd, PathBuf::from("/workspace/work"));
    let scope_unit = launch.scope_handle().map(|scope| scope.unit().to_string());
    let mut command = tokio::process::Command::new(&launch.program);
    command.args(&launch.args);
    command.env_clear();
    for (key, value) in &launch.env {
        command.env(key, value);
    }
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
    wait_unit_gone(scope_unit.as_deref().expect("scope unit")).await;
    let report_text = String::from_utf8(output.stdout).unwrap();
    assert!(!report_text.contains(secret_marker));
    let report: Value = serde_json::from_str(&report_text).unwrap();
    assert!(
        !workspace.join("work").join("probe.json").exists(),
        "harness writes must stay in the guest tmpfs, not the host staging workspace"
    );
    assert!(
        !workspace.join("work").join("workspace-write.txt").exists(),
        "harness workspace writes must not appear on the host"
    );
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
    let _serial = LINUX_TEST_LOCK.lock().await;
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
        seed_files: Vec::new(),
        resource_limits: ResourceLimits::default(),
        timeout: Duration::from_secs(30),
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
    let _serial = LINUX_TEST_LOCK.lock().await;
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
        seed_files: Vec::new(),
        resource_limits: ResourceLimits::default(),
        timeout: Duration::from_secs(30),
    };
    let launch = prepare_launch(&config).unwrap();
    let scope_unit = launch.scope_handle().map(|scope| scope.unit().to_string());
    let mut command = tokio::process::Command::new(&launch.program);
    command.args(&launch.args);
    command.env_clear();
    for (key, value) in &launch.env {
        command.env(key, value);
    }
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
    wait_unit_gone(scope_unit.as_deref().expect("scope unit")).await;
    let _ = proxy.shutdown();
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn containment_limits_enforce_memory_tasks_workspace_and_file() {
    let _serial = LINUX_TEST_LOCK.lock().await;
    if !require_backend() {
        return;
    }
    let probe_bin = fs::canonicalize(env!("CARGO_BIN_EXE_sandbox-probe")).unwrap();
    let tight = ResourceLimits {
        memory_mib: 768,
        workspace_mib: 32,
        file_mib: 8,
        tasks_max: 96,
        ..ResourceLimits::default()
    };

    // Memory: 900 MiB allocation under a 768 MiB scope must OOM-kill the run.
    let marker = format!(
        "peergent-oom-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let fixture = launch_fixture(
        probe_bin.clone(),
        vec![
            "--alloc-mib".to_string(),
            "900".to_string(),
            "--marker".to_string(),
            marker.clone(),
        ],
        tight,
        Vec::new(),
        Duration::from_secs(15),
    );
    let (output, _, _root, scope_unit) = run_fixture(fixture).await;
    assert!(
        !output.status.success(),
        "memory-limited allocation unexpectedly succeeded: {output:?}"
    );
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("ALLOCATED"),
        "allocator should not complete under the limit"
    );
    wait_proc_gone(&marker).await;
    wait_unit_gone(scope_unit.as_deref().expect("scope unit")).await;

    // PIDs: 150 self-spawned sleepers must hit TasksMax=96 and leave nothing.
    let marker = format!(
        "peergent-tasks-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let fixture = launch_fixture(
        probe_bin.clone(),
        vec![
            "--fork-sleepers".to_string(),
            "150".to_string(),
            "--marker".to_string(),
            marker.clone(),
        ],
        tight,
        Vec::new(),
        Duration::from_secs(15),
    );
    let (output, _, _root, scope_unit) = run_fixture(fixture).await;
    assert!(
        output.status.success(),
        "task-limit probe failed: status={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let spawned: usize = stdout
        .split("SPAWNED ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|value| value.parse().ok())
        .unwrap_or_else(|| panic!("missing SPAWNED count in {stdout:?}"));
    assert!(
        (10..150).contains(&spawned),
        "TasksMax did not stop the fork loop (spawned={spawned})"
    );
    wait_proc_gone(&marker).await;
    wait_unit_gone(scope_unit.as_deref().expect("scope unit")).await;

    // Workspace tmpfs 32 MiB, per-file RLIMIT_FSIZE 8 MiB (soft+hard), and an
    // attempt to raise RLIMIT_FSIZE must still be capped; host staging stays empty.
    let sh = fs::canonicalize("/bin/sh").unwrap();
    let script = "ulimit -f unlimited 2>&1 || true; dd if=/dev/zero of=/workspace/work/single bs=1M count=12 2>/dev/null || true; printf 'SINGLE='; wc -c < /workspace/work/single; for i in 1 2 3 4; do dd if=/dev/zero of=/workspace/work/m$i bs=1M count=6 2>/dev/null || true; done; printf 'MULTI='; cat /workspace/work/m* 2>/dev/null | wc -c";
    let fixture = launch_fixture(
        sh,
        vec!["-c".to_string(), script.to_string()],
        tight,
        Vec::new(),
        Duration::from_secs(15),
    );
    let (output, workspace, _root, scope_unit) = run_fixture(fixture).await;
    assert!(
        output.status.success(),
        "disk-limit shell failed: status={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parse = |label: &str| -> u64 {
        stdout
            .split(label)
            .nth(1)
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|value| value.parse().ok())
            .unwrap_or_else(|| panic!("missing {label} in {stdout:?}"))
    };
    let single = parse("SINGLE=");
    let multi = parse("MULTI=");
    assert!(
        (1..=8 * 1024 * 1024).contains(&single),
        "single file exceeded 8 MiB or wrote nothing: {single}"
    );
    assert!(
        multi > 8 * 1024 * 1024 && multi <= 32 * 1024 * 1024,
        "aggregate workspace write should approach but not exceed 32 MiB: {multi}"
    );
    let host_entries = fs::read_dir(workspace.join("work")).unwrap().count();
    assert_eq!(
        host_entries, 0,
        "host staging workspace received harness writes"
    );
    wait_unit_gone(scope_unit.as_deref().expect("scope unit")).await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn containment_cpu_quota_throttles_cpu() {
    let _serial = LINUX_TEST_LOCK.lock().await;
    if !require_backend() {
        return;
    }
    let probe_bin = fs::canonicalize(env!("CARGO_BIN_EXE_sandbox-probe")).unwrap();
    let spin_iters = "80000000";
    let run = |cpu_percent: u32| {
        let probe_bin = probe_bin.clone();
        async move {
            let limits = ResourceLimits {
                cpu_percent,
                memory_mib: 768,
                workspace_mib: 16,
                file_mib: 16,
                tasks_max: 96,
                ..ResourceLimits::default()
            };
            let fixture = launch_fixture(
                probe_bin,
                vec!["--spin-iters".to_string(), spin_iters.to_string()],
                limits,
                Vec::new(),
                Duration::from_secs(20),
            );
            let (output, _, _root, scope_unit) = run_fixture(fixture).await;
            assert!(output.status.success(), "spin probe failed: {output:?}");
            wait_unit_gone(scope_unit.as_deref().expect("scope unit")).await;
            let stdout = String::from_utf8_lossy(&output.stdout);
            stdout
                .split("SPUN_MS ")
                .nth(1)
                .and_then(|rest| rest.split_whitespace().next())
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or_else(|| panic!("missing SPUN_MS in {stdout:?}"))
        }
    };
    let fast = run(100).await;
    let throttled = run(25).await;
    assert!(
        fast < 20_000 && throttled < 20_000,
        "spin elapsed values unexpected: fast={fast} throttled={throttled}"
    );
    assert!(
        throttled >= fast.saturating_mul(2) && throttled >= 1_000,
        "CPUQuota=25% did not throttle relative to 100%: fast={fast}ms throttled={throttled}ms"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn launch_rejects_invalid_seed_files_before_spawn() {
    let _serial = LINUX_TEST_LOCK.lock().await;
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
    let auth_dir = workspace.join("home/.local/share/opencode");
    private_dir(&auth_dir);
    let auth = auth_dir.join("auth.json");
    fs::write(&auth, b"{\"opencode-go\":{\"type\":\"api\",\"key\":\"x\"}}").unwrap();
    fs::set_permissions(&auth, fs::Permissions::from_mode(0o644)).unwrap();
    let config = SandboxConfig {
        workspace_host: workspace.clone(),
        harness_host: probe_bin.clone(),
        harness_args: Vec::new(),
        relay_host: relay_bin.clone(),
        control_dir_host: control.clone(),
        seed_files: vec![SandboxSeedFile {
            host_path: auth.clone(),
            guest_path: PathBuf::from("/workspace/home/.local/share/opencode/auth.json"),
        }],
        resource_limits: ResourceLimits::default(),
        timeout: Duration::from_secs(15),
    };
    assert_eq!(
        prepare_launch(&config).unwrap_err().code(),
        "invalid_config"
    );
    fs::set_permissions(&auth, fs::Permissions::from_mode(0o600)).unwrap();
    let link = auth_dir.join("link.json");
    std::os::unix::fs::symlink(&auth, &link).unwrap();
    let mut symlink_config = config.clone();
    symlink_config.seed_files[0].host_path = link;
    assert_eq!(
        prepare_launch(&symlink_config).unwrap_err().code(),
        "invalid_config"
    );
    let mut bad_guest = config.clone();
    bad_guest.seed_files[0].guest_path = PathBuf::from("/etc/passwd");
    assert_eq!(
        prepare_launch(&bad_guest).unwrap_err().code(),
        "invalid_config"
    );
    let launch = prepare_launch(&config).unwrap();
    assert!(launch.scope_handle().is_some());
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_runtime_timeout_kills_scope_and_cleans_processes() {
    let _serial = LINUX_TEST_LOCK.lock().await;
    if !require_backend() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let fake_bin_dir = dir.path().join("bin");
    private_dir(&fake_bin_dir);
    let fake_opencode = fake_bin_dir.join("opencode");
    fs::copy(env!("CARGO_BIN_EXE_hang-acp-agent"), &fake_opencode).unwrap();
    fs::set_permissions(&fake_opencode, fs::Permissions::from_mode(0o755)).unwrap();
    let auth_path = dir.path().join("auth.json");
    fs::write(
        &auth_path,
        serde_json::json!({"opencode-go":{"type":"api","key":"dummy-key"}}).to_string(),
    )
    .unwrap();
    fs::set_permissions(&auth_path, fs::Permissions::from_mode(0o600)).unwrap();
    let relay_bin = fs::canonicalize(env!("CARGO_BIN_EXE_test-sandbox-relay")).unwrap();
    let path_env = format!(
        "{}:{}",
        fake_bin_dir.display(),
        std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string())
    );
    let before_scopes = user_scope_units();
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_sandbox-acp-probe"))
        .args([
            "--auth-path",
            auth_path.to_str().unwrap(),
            "--relay-binary",
            relay_bin.to_str().unwrap(),
            "--timeout-secs",
            "1",
        ])
        .env("PATH", path_env)
        .env("HOME", dir.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output();
    let output = tokio::time::timeout(Duration::from_secs(20), output)
        .await
        .expect("sandboxed timeout probe hung")
        .expect("spawn timeout probe");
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
        .expect("probe summary line");
    let summary: Value = serde_json::from_str(line).unwrap();
    assert_eq!(summary["ok"], false, "{summary}");
    assert_eq!(summary["error_code"], "timeout", "{summary}");
    assert_eq!(summary["backend"], "bubblewrap", "{summary}");
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while user_scope_units() != before_scopes && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        user_scope_units(),
        before_scopes,
        "sandboxed ACP timeout left a systemd scope behind"
    );
}
