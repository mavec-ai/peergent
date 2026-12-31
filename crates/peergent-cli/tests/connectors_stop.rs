#![cfg(unix)]
use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

use serde_json::Value;

const DAEMON_PASS: &str = "connectors-stop-daemon-passphrase";
const VAULT_PASS: &str = "connectors-stop-vault-passphrase-123";

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_peergent")
}

fn base_env(command: &mut Command) {
    command.env_clear();
    for var in [
        "HOME",
        "PATH",
        "XDG_RUNTIME_DIR",
        "TMPDIR",
        "PEERGENT_BROKER_BASE_URL",
        "PEERGENT_BROKER_MODEL",
        "PEERGENT_BROKER_API_KEY",
        "PEERGENT_REVIEWER_BASE_URL",
        "PEERGENT_REVIEWER_MODEL",
        "PEERGENT_REVIEWER_API_KEY",
        "PEERGENT_AUTO_DRAFT",
        "PEERGENT_POSTBOX_URL",
        "PEERGENT_ACP_AGENT",
    ] {
        if let Some(value) = std::env::var_os(var) {
            command.env(var, value);
        }
    }
    command.env("PEERGENT_PASSPHRASE", DAEMON_PASS);
}

fn base_command(dir: &Path) -> Command {
    let mut command = Command::new(bin());
    command.arg("--data-dir").arg(dir);
    base_env(&mut command);
    command
}

fn init_data_dir(dir: &Path) {
    let out = base_command(dir)
        .args(["init", "--name", "StopTester"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let connectors = dir.join("connectors");
    std::fs::create_dir_all(&connectors).unwrap();
    std::fs::set_permissions(&connectors, std::fs::Permissions::from_mode(0o700)).unwrap();
    let passphrase = connectors.join("passphrase");
    std::fs::write(&passphrase, format!("{VAULT_PASS}\n")).unwrap();
    std::fs::set_permissions(&passphrase, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn run_pty(dir: &Path, args: &[&str], confirm: &str, envs: &[(&str, &str)]) -> (i32, String) {
    let script = r#"
import os, pty, select, sys, time
bin_path = sys.argv[1]
args = sys.argv[2:-1]
answer = sys.argv[-1].encode()
pid, fd = pty.fork()
if pid == 0:
    os.execv(bin_path, [bin_path] + args)
out = b""
sent = False
deadline = time.time() + 25
reaped = None
while time.time() < deadline:
    ready, _, _ = select.select([fd], [], [], 0.1)
    if ready:
        try:
            chunk = os.read(fd, 65536)
        except OSError:
            chunk = b""
        if chunk:
            out += chunk
            if (not sent) and (b"Type 'yes' to confirm" in out):
                os.write(fd, answer)
                sent = True
    done, status = os.waitpid(pid, os.WNOHANG)
    if done:
        reaped = status
        break
if reaped is None:
    _, reaped = os.waitpid(pid, 0)
sys.stdout.buffer.write(out)
sys.exit(os.waitstatus_to_exitcode(reaped) if os.WIFEXITED(reaped) else 1)
"#;
    let mut command = Command::new("python3");
    base_env(&mut command);
    command.env("PYTHONUNBUFFERED", "1");
    for (key, value) in envs {
        command.env(key, value);
    }
    let mut cmd_args = vec!["-c".to_string(), script.to_string(), bin().to_string()];
    cmd_args.extend(args.iter().map(|arg| arg.to_string()));
    cmd_args.push(confirm.to_string());
    let out = command.args(&cmd_args).current_dir(dir).output().unwrap();
    let code = out.status.code().unwrap_or(1);
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (code, combined)
}

fn json_from_output(output: &str) -> Value {
    let start = output
        .rfind("\n{")
        .map(|idx| idx + 1)
        .or_else(|| output.find('{'))
        .unwrap_or_else(|| panic!("no JSON object in output:\n{output}"));
    serde_json::from_str(&output[start..])
        .unwrap_or_else(|err| panic!("invalid JSON ({err}) in output:\n{output}"))
}

fn connectors_dir(dir: &Path) -> PathBuf {
    dir.join("connectors")
}

fn state_json(dir: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(connectors_dir(dir).join("state.v1")).unwrap()).unwrap()
}

fn audit_db(dir: &Path) -> rusqlite::Connection {
    rusqlite::Connection::open(dir.join("peergent.sqlite")).unwrap()
}

fn audit_count(dir: &Path, event: &str) -> i64 {
    audit_db(dir)
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE event = ?1",
            [event],
            |row| row.get(0),
        )
        .unwrap()
}

#[test]
fn disable_enable_non_tty_alias_help_and_no_mutation() {
    let dir = tempfile::tempdir().unwrap();
    init_data_dir(dir.path());
    for args in [
        vec!["connectors", "disable"],
        vec!["connectors", "enable"],
        vec!["connectors", "emergency-stop"],
        vec!["connectors", "resume"],
    ] {
        let out = base_command(dir.path()).args(&args).output().unwrap();
        assert!(!out.status.success(), "non-TTY should reject {args:?}");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            text.to_lowercase().contains("tty") || text.to_lowercase().contains("terminal"),
            "{text}"
        );
    }
    assert!(!connectors_dir(dir.path()).join("state.v1").exists());
    assert!(!connectors_dir(dir.path()).join("stop.lock").exists());

    let help = base_command(dir.path())
        .args(["connectors", "--help"])
        .output()
        .unwrap();
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(help_text.contains("emergency-stop"), "{help_text}");
    assert!(help_text.contains("resume"), "{help_text}");
}

#[test]
fn pty_disable_enable_roundtrip_aliases_env_repair_and_audit() {
    let dir = tempfile::tempdir().unwrap();
    init_data_dir(dir.path());
    // Corrupt state + owner 0755 dir are repaired and reported truthfully.
    std::fs::write(connectors_dir(dir.path()).join("state.v1"), b"bad-state").unwrap();
    std::fs::set_permissions(
        connectors_dir(dir.path()).join("state.v1"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    std::fs::set_permissions(
        connectors_dir(dir.path()),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let (code, output) = run_pty(
        dir.path(),
        &[
            "--data-dir",
            dir.path().to_str().unwrap(),
            "connectors",
            "disable",
        ],
        "yes\n",
        &[
            ("PEERGENT_CONNECTOR_PASSPHRASE_FILE", "relative/pass"),
            ("PEERGENT_CONNECTOR_TIMEOUT_SECS", "not-a-number"),
        ],
    );
    assert_eq!(code, 0, "{output}");
    let value = json_from_output(&output);
    assert_eq!(value["disabled"], true);
    assert_eq!(value["already_disabled"], false);
    assert_eq!(value["emergency_stop"], "disabled");
    assert_eq!(value["generation"], 1);
    assert_eq!(value["grants_revoked"], 0);
    assert_eq!(value["repaired_corrupt_state"], true);
    let state = state_json(dir.path());
    assert_eq!(state["enabled"], false);
    let nonce = state["nonce"].as_str().unwrap();
    assert!(!output.contains(nonce));
    assert_eq!(
        std::fs::symlink_metadata(connectors_dir(dir.path()).join("state.v1"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777,
        0o600
    );
    assert_eq!(
        std::fs::symlink_metadata(connectors_dir(dir.path()).join("stop.lock"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777,
        0o600
    );
    assert_eq!(
        std::fs::symlink_metadata(connectors_dir(dir.path()))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777,
        0o700
    );
    assert_eq!(audit_count(dir.path(), "connector_switch_disabled"), 1);

    // Idempotent alias rerun keeps generation/nonce and audits already_disabled.
    let (code, output) = run_pty(
        dir.path(),
        &[
            "--data-dir",
            dir.path().to_str().unwrap(),
            "connectors",
            "emergency-stop",
        ],
        "yes\n",
        &[],
    );
    assert_eq!(code, 0, "{output}");
    let value = json_from_output(&output);
    assert_eq!(value["disabled"], true);
    assert_eq!(value["already_disabled"], true);
    assert_eq!(value["generation"], 1);
    assert_eq!(value["repaired_corrupt_state"], false);
    assert_eq!(state_json(dir.path())["nonce"], nonce);
    assert_eq!(audit_count(dir.path(), "connector_switch_disabled"), 2);

    // Check while disabled is fail-closed no-spawn JSON.
    let out = base_command(dir.path())
        .args(["connectors", "check", "--json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let check: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(check["ok"], false);
    assert_eq!(check["worker_ready"], false);
    assert_eq!(check["vault_unlocked"], false);
    assert_eq!(check["accounts"], 0);
    assert_eq!(check["error_code"], "action_unavailable");
    assert_eq!(check["enabled"], false);
    assert_eq!(check["switch_state"], "disabled");

    // Enable via alias resume writes Enabled gen 2 with fresh nonce.
    let (code, output) = run_pty(
        dir.path(),
        &[
            "--data-dir",
            dir.path().to_str().unwrap(),
            "connectors",
            "resume",
        ],
        "yes\n",
        &[],
    );
    assert_eq!(code, 0, "{output}");
    let value = json_from_output(&output);
    assert_eq!(value["enabled"], true);
    assert_eq!(value["already_enabled"], false);
    assert_eq!(value["emergency_stop"], "none");
    assert_eq!(value["generation"], 2);
    assert_eq!(value["grants_revoked"], 0);
    assert_eq!(value["repaired_corrupt_state"], false);
    let state = state_json(dir.path());
    assert_eq!(state["enabled"], true);
    assert_eq!(state["generation"], 2);
    assert_ne!(state["nonce"].as_str().unwrap(), nonce);
    assert_eq!(audit_count(dir.path(), "connector_switch_enabled"), 1);

    // Enable already enabled is a no-op that still audits.
    let (code, output) = run_pty(
        dir.path(),
        &[
            "--data-dir",
            dir.path().to_str().unwrap(),
            "connectors",
            "enable",
        ],
        "yes\n",
        &[],
    );
    assert_eq!(code, 0, "{output}");
    let value = json_from_output(&output);
    assert_eq!(value["enabled"], true);
    assert_eq!(value["already_enabled"], true);
    assert_eq!(value["generation"], 2);
    assert_eq!(value["grants_revoked"], 0);
    assert_eq!(state_json(dir.path())["generation"], 2);
    assert_eq!(audit_count(dir.path(), "connector_switch_enabled"), 2);
}

#[test]
fn host_daemon_unavailable_disable_partial_enable_aborts_and_audit_trigger() {
    let dir = tempfile::tempdir().unwrap();
    init_data_dir(dir.path());
    // Wrong host passphrase => host-only daemon cannot open.
    let (code, output) = run_pty(
        dir.path(),
        &[
            "--data-dir",
            dir.path().to_str().unwrap(),
            "connectors",
            "disable",
        ],
        "yes\n",
        &[("PEERGENT_PASSPHRASE", "wrong-host-passphrase")],
    );
    assert_ne!(code, 0, "{output}");
    assert_eq!(state_json(dir.path())["enabled"], false);
    assert!(output.to_lowercase().contains("not revoked"), "{output}");
    assert!(output.contains("old binaries"), "{output}");
    assert!(output.contains("passphrase"), "{output}");
    assert_eq!(audit_count(dir.path(), "connector_switch_disabled"), 0);
    // Enable with wrong host passphrase aborts with state unchanged.
    let (code, output) = run_pty(
        dir.path(),
        &[
            "--data-dir",
            dir.path().to_str().unwrap(),
            "connectors",
            "enable",
        ],
        "yes\n",
        &[("PEERGENT_PASSPHRASE", "wrong-host-passphrase")],
    );
    assert_ne!(code, 0, "{output}");
    assert!(output.contains("state unchanged"), "{output}");
    assert_eq!(state_json(dir.path())["enabled"], false);
    // Disable audit trigger failure: state written, nonzero retry copy.
    let conn = audit_db(dir.path());
    conn.execute_batch(
        "CREATE TRIGGER fail_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT, 'audit fail'); END;",
    )
    .unwrap();
    drop(conn);
    let (code, output) = run_pty(
        dir.path(),
        &[
            "--data-dir",
            dir.path().to_str().unwrap(),
            "connectors",
            "disable",
        ],
        "yes\n",
        &[],
    );
    assert_ne!(code, 0, "{output}");
    let state = state_json(dir.path());
    assert_eq!(state["enabled"], false);
    assert_eq!(state["generation"], 1);
    assert!(output.contains("switch audit failed"), "{output}");
    assert_eq!(audit_count(dir.path(), "connector_switch_disabled"), 0);
    let conn = audit_db(dir.path());
    conn.execute_batch("DROP TRIGGER fail_audit;").unwrap();
    let (code, output) = run_pty(
        dir.path(),
        &[
            "--data-dir",
            dir.path().to_str().unwrap(),
            "connectors",
            "disable",
        ],
        "yes\n",
        &[],
    );
    assert_eq!(code, 0, "{output}");
    let value = json_from_output(&output);
    assert_eq!(value["already_disabled"], true);
    assert_eq!(value["generation"], 1);
    assert_eq!(audit_count(dir.path(), "connector_switch_disabled"), 1);
}

#[test]
fn disable_refused_state_write_directory_and_corrupt_file_copy_honest() {
    let dir = tempfile::tempdir().unwrap();
    init_data_dir(dir.path());
    let state_path = connectors_dir(dir.path()).join("state.v1");
    std::fs::create_dir(&state_path).unwrap();
    let (code, output) = run_pty(
        dir.path(),
        &[
            "--data-dir",
            dir.path().to_str().unwrap(),
            "connectors",
            "disable",
        ],
        "yes\n",
        &[],
    );
    assert_ne!(code, 0, "{output}");
    assert!(output.contains("manual"), "{output}");
    assert!(output.contains("no grants were revoked"), "{output}");
    assert!(state_path.is_dir());
    assert_eq!(audit_count(dir.path(), "connector_switch_disabled"), 0);
}

#[test]
fn link_grant_grants_and_revoke_account_env_policy() {
    let dir = tempfile::tempdir().unwrap();
    init_data_dir(dir.path());
    // Disable first.
    let (code, output) = run_pty(
        dir.path(),
        &[
            "--data-dir",
            dir.path().to_str().unwrap(),
            "connectors",
            "disable",
        ],
        "yes\n",
        &[],
    );
    assert_eq!(code, 0, "{output}");
    // Link blocked before TTY/env validation with unclosed code.
    let secret = dir.path().join("secret.txt");
    std::fs::write(&secret, "secret-token-123\n").unwrap();
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    let out = base_command(dir.path())
        .args([
            "connectors",
            "link",
            "--kind",
            "calendar-http",
            "--endpoint",
            "https://calendar.example.com/freebusy",
            "--label",
            "Work",
            "--secret-file",
            secret.to_str().unwrap(),
        ])
        .env("PEERGENT_CONNECTOR_PASSPHRASE_FILE", "relative/pass")
        .output()
        .unwrap();
    assert!(!out.status.success());
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("action_unavailable"), "{text}");
    assert!(!text.to_lowercase().contains("tty"), "{text}");
    // Grant blocked before TTY/daemon env.
    let out = base_command(dir.path())
        .args([
            "connectors",
            "grant",
            "--peer",
            "prg_missing",
            "--account",
            "acct_00000000000000000000000000000000",
            "--action",
            "calendar.freebusy.read",
        ])
        .env("PEERGENT_CONNECTOR_PASSPHRASE_FILE", "relative/pass")
        .output()
        .unwrap();
    assert!(!out.status.success());
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(
        text.contains("action_unavailable: connector action is unavailable"),
        "{text}"
    );
    // Grants listing still works with invalid connector env (host-only presence fallback).
    let out = base_command(dir.path())
        .args(["connectors", "grants", "--json"])
        .env("PEERGENT_CONNECTOR_PASSPHRASE_FILE", "relative/pass")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let grants: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(grants, serde_json::json!([]));
    // Revoke account with invalid connector env still completes when vault absent.
    let (code, output) = run_pty(
        dir.path(),
        &[
            "--data-dir",
            dir.path().to_str().unwrap(),
            "connectors",
            "revoke-account",
            "acct_00000000000000000000000000000000",
        ],
        "yes\n",
        &[("PEERGENT_CONNECTOR_PASSPHRASE_FILE", "relative/pass")],
    );
    assert_eq!(code, 0, "{output}");
    assert!(output.contains("Metadata unavailable"), "{output}");
    let value = json_from_output(&output);
    assert_eq!(value["revoked"], false);
    assert_eq!(value["already_revoked"], true);
    assert_eq!(value["grants_revoked"], 0);
    // Status reflects disabled switch additively.
    let out = base_command(dir.path()).args(["status"]).output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let status: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(status["connector_mode"], "disabled");
    assert_eq!(status["connector_enabled"], false);
    assert_eq!(status["connector_switch_state"], "disabled");
}
