#![cfg(unix)]
use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

use peergent_core::{
    CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ, Relationship, RelationshipState, TrustPreset,
    preview_connector_grant,
};
use peergent_store::{CreateConnectorGrantOutcome, Store, StoredRelationship};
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

fn write_raw_state(dir: &Path, enabled: bool, generation: u64, lock_mode: Option<u32>) {
    let connectors = connectors_dir(dir);
    std::fs::create_dir_all(&connectors).unwrap();
    std::fs::set_permissions(&connectors, std::fs::Permissions::from_mode(0o700)).unwrap();
    let nonce = "a".repeat(64);
    let json = format!(
        "{{\"version\":1,\"enabled\":{enabled},\"generation\":{generation},\"nonce\":\"{nonce}\",\"changed_at_ms\":1}}"
    );
    let state = connectors.join("state.v1");
    std::fs::write(&state, json).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o600)).unwrap();
    if let Some(mode) = lock_mode {
        let lock = connectors.join("stop.lock");
        std::fs::write(&lock, b"").unwrap();
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(mode)).unwrap();
    }
}

fn stored_rel() -> StoredRelationship {
    let mut relationship = Relationship::new(
        "rel-stop",
        "prg_peer",
        "Peer",
        TrustPreset::Collaborator,
        100,
    );
    relationship.state = RelationshipState::Active;
    StoredRelationship {
        relationship,
        peer_ed25519_pub: "peer-ed".to_string(),
        peer_x25519_pub: "peer-x".to_string(),
        peer_ml_dsa_pub: "peer-dsa".to_string(),
        peer_ml_kem_pub: "peer-kem".to_string(),
        peer_endpoints: vec![],
        peer_key_generation: 0,
        peer_root_ed25519_pub: "peer-ed".to_string(),
        peer_root_x25519_pub: "peer-x".to_string(),
        peer_root_ml_dsa_pub: "peer-dsa".to_string(),
    }
}

fn seed_grant(dir: &Path, account: &str, max_uses: u32) -> String {
    let now = 1_900_000_000_000u64;
    let grant = preview_connector_grant(
        "rel-stop",
        "prg_peer",
        account,
        CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ,
        3_600_000,
        max_uses,
        now + 86_400_000,
        now,
    )
    .unwrap()
    .into_grant();
    let mut store = Store::open(&dir.join("peergent.sqlite")).unwrap();
    if store.get_relationship("rel-stop").unwrap().is_none() {
        store.upsert_relationship(&stored_rel()).unwrap();
    }
    let outcome = store.create_connector_grant(&grant, None, now).unwrap();
    assert!(matches!(
        outcome,
        CreateConnectorGrantOutcome::Created { .. }
    ));
    grant.grant_id
}

fn active_grant_count(dir: &Path) -> usize {
    let store = Store::open(&dir.join("peergent.sqlite")).unwrap();
    store
        .list_all_connector_grants()
        .unwrap()
        .into_iter()
        .filter(|grant| grant.revoked_at_ms.is_none())
        .count()
}

fn account_grant_audit_count(dir: &Path) -> i64 {
    let conn = audit_db(dir);
    let mut stmt = conn
        .prepare("SELECT detail_json FROM audit_log WHERE event = 'connector_grant_revoked'")
        .unwrap();
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .filter_map(Result::ok)
        .filter(|detail| detail.contains("account_revoked"))
        .count();
    rows as i64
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

#[test]
fn decline_confirmation_and_disable_without_vault_or_passphrase() {
    let dir = tempfile::tempdir().unwrap();
    init_data_dir(dir.path());
    let (code, output) = run_pty(
        dir.path(),
        &[
            "--data-dir",
            dir.path().to_str().unwrap(),
            "connectors",
            "disable",
        ],
        "no\n",
        &[],
    );
    assert_ne!(code, 0, "{output}");
    assert!(!connectors_dir(dir.path()).join("state.v1").exists());
    assert_eq!(audit_count(dir.path(), "connector_switch_disabled"), 0);

    // Disable works with no vault and no passphrase file.
    std::fs::remove_file(connectors_dir(dir.path()).join("passphrase")).unwrap();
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
    assert_eq!(state_json(dir.path())["enabled"], false);
}

#[test]
fn lock_repair_flags_lock_refusal_and_timeout_copy() {
    // Valid 0400 lock is normalized to 0600 in place without marking corrupt repair.
    let dir = tempfile::tempdir().unwrap();
    init_data_dir(dir.path());
    write_raw_state(dir.path(), true, 2, Some(0o400));
    let lock = connectors_dir(dir.path()).join("stop.lock");
    let inode_before =
        std::os::unix::fs::MetadataExt::ino(&std::fs::symlink_metadata(&lock).unwrap());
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
    assert_eq!(value["repaired_corrupt_state"], false);
    assert_eq!(value["generation"], 3);
    assert_eq!(
        std::fs::symlink_metadata(&lock)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777,
        0o600
    );
    assert_eq!(
        std::os::unix::fs::MetadataExt::ino(&std::fs::symlink_metadata(&lock).unwrap()),
        inode_before
    );

    // Corrupt 0000 lock is repaired in the same inode and counts as repaired.
    let dir = tempfile::tempdir().unwrap();
    init_data_dir(dir.path());
    write_raw_state(dir.path(), true, 2, Some(0o000));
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
    assert_eq!(value["repaired_corrupt_state"], true);
    assert_eq!(value["generation"], 3);

    // Directory lock is refused with manual-removal copy and no state write.
    let dir = tempfile::tempdir().unwrap();
    init_data_dir(dir.path());
    let lock = connectors_dir(dir.path()).join("stop.lock");
    std::fs::create_dir(&lock).unwrap();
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
    assert!(output.contains("manual removal/repair"), "{output}");
    assert!(output.contains("never replaced automatically"), "{output}");
    assert!(lock.is_dir());
    assert!(!connectors_dir(dir.path()).join("state.v1").exists());
    std::fs::remove_dir(&lock).unwrap();

    // Timeout copy includes passphrase/kill/old-binary fallback.
    let dir = tempfile::tempdir().unwrap();
    init_data_dir(dir.path());
    write_raw_state(dir.path(), true, 1, Some(0o600));
    let lock_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(connectors_dir(dir.path()).join("stop.lock"))
        .unwrap();
    lock_file.try_lock().unwrap();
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
    drop(lock_file);
    assert_ne!(code, 0, "{output}");
    assert!(output.contains("within the deadline"), "{output}");
    assert!(
        output.contains("remove or rename the connector passphrase file"),
        "{output}"
    );
    assert!(output.contains("old binaries"), "{output}");
}

#[test]
fn enable_residual_revoke_noop_and_audit_failure_retry() {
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
    let acct = format!("acct_{}", "1".repeat(32));
    let grant_id = seed_grant(dir.path(), &acct, 2);
    // Enable aborts before state write when residual revoke audit fails.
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
            "enable",
        ],
        "yes\n",
        &[],
    );
    assert_ne!(code, 0, "{output}");
    assert!(output.contains("state remains blocked"), "{output}");
    assert_eq!(state_json(dir.path())["enabled"], false);
    assert_eq!(active_grant_count(dir.path()), 1);
    let conn = audit_db(dir.path());
    conn.execute_batch("DROP TRIGGER fail_audit;").unwrap();
    // Enable audit failure after write: state Enabled, grants revoked, nonzero retry.
    conn.execute_batch(
        "CREATE TRIGGER fail_audit BEFORE INSERT ON audit_log WHEN NEW.event = 'connector_switch_enabled' BEGIN SELECT RAISE(ABORT, 'audit fail'); END;",
    )
    .unwrap();
    drop(conn);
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
    assert_ne!(code, 0, "{output}");
    assert!(output.contains("switch audit failed"), "{output}");
    assert_eq!(state_json(dir.path())["enabled"], true);
    assert_eq!(active_grant_count(dir.path()), 0);
    assert_eq!(account_grant_audit_count(dir.path()), 0);
    assert!(audit_db(dir.path())
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE event='connector_grant_revoked' AND detail_json LIKE '%human_revoked%'",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap()
        >= 1);
    let conn = audit_db(dir.path());
    conn.execute_batch("DROP TRIGGER fail_audit;").unwrap();
    drop(conn);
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
    assert_eq!(value["already_enabled"], true);
    assert_eq!(value["grants_revoked"], 0);
    assert_eq!(audit_count(dir.path(), "connector_switch_enabled"), 1);

    // Already-enabled no-op does not revoke newly created grants.
    let acct2 = format!("acct_{}", "2".repeat(32));
    let new_grant = seed_grant(dir.path(), &acct2, 2);
    assert_eq!(active_grant_count(dir.path()), 1);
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
    assert_eq!(value["already_enabled"], true);
    assert_eq!(value["grants_revoked"], 0);
    assert_eq!(active_grant_count(dir.path()), 1);
    let store = Store::open(&dir.path().join("peergent.sqlite")).unwrap();
    assert!(
        store
            .get_connector_grant(&new_grant)
            .unwrap()
            .unwrap()
            .revoked_at_ms
            .is_none()
    );
    let _ = grant_id;
}

#[test]
fn check_state_matrix_no_spawn_json() {
    // Fresh unconfigured (no passphrase): uninitialized -> no-spawn JSON.
    let dir = tempfile::tempdir().unwrap();
    init_data_dir(dir.path());
    std::fs::remove_file(connectors_dir(dir.path()).join("passphrase")).unwrap();
    let out = base_command(dir.path())
        .args(["connectors", "check", "--json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let value: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(value["enabled"], false);
    assert_eq!(value["switch_state"], "uninitialized");
    assert_eq!(value["error_code"], "action_unavailable");

    // Configured (passphrase present) + uninitialized -> blocked/no-spawn.
    let dir = tempfile::tempdir().unwrap();
    init_data_dir(dir.path());
    let out = base_command(dir.path())
        .args(["connectors", "check", "--json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let value: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(value["enabled"], false);
    assert_eq!(value["switch_state"], "uninitialized");

    // Corrupt state -> switch corrupt.
    let dir = tempfile::tempdir().unwrap();
    init_data_dir(dir.path());
    std::fs::write(connectors_dir(dir.path()).join("state.v1"), b"bad").unwrap();
    std::fs::set_permissions(
        connectors_dir(dir.path()).join("state.v1"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let out = base_command(dir.path())
        .args(["connectors", "check", "--json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let value: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(value["enabled"], false);
    assert_eq!(value["switch_state"], "corrupt");

    // Enabled switch without config -> mode off/enabled false, switch enabled.
    let dir = tempfile::tempdir().unwrap();
    init_data_dir(dir.path());
    std::fs::remove_file(connectors_dir(dir.path()).join("passphrase")).unwrap();
    write_raw_state(dir.path(), true, 1, Some(0o600));
    let out = base_command(dir.path())
        .args(["connectors", "check", "--json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let value: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(value["enabled"], false);
    assert_eq!(value["switch_state"], "enabled");
    assert_eq!(value["error_code"], "action_unavailable");

    // Lock unsafe (0000) reads corrupt even with valid enabled state.
    let dir = tempfile::tempdir().unwrap();
    init_data_dir(dir.path());
    write_raw_state(dir.path(), true, 1, Some(0o000));
    let out = base_command(dir.path())
        .args(["connectors", "check", "--json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let value: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(value["enabled"], false);
    assert_eq!(value["switch_state"], "corrupt");
}

#[test]
fn revoke_account_and_grant_order_second_pass_and_retry_matrix() {
    // Seeded grant with vault absent: grants revoked, account audit follows, JSON.
    let dir = tempfile::tempdir().unwrap();
    init_data_dir(dir.path());
    let acct = format!("acct_{}", "3".repeat(32));
    let _grant = seed_grant(dir.path(), &acct, 2);
    let (code, output) = run_pty(
        dir.path(),
        &[
            "--data-dir",
            dir.path().to_str().unwrap(),
            "connectors",
            "revoke-account",
            &acct,
        ],
        "yes\n",
        &[],
    );
    assert_eq!(code, 0, "{output}");
    let value = json_from_output(&output);
    assert_eq!(value["revoked"], false);
    assert_eq!(value["already_revoked"], true);
    assert_eq!(value["grants_revoked"], 1);
    let conn = audit_db(dir.path());
    let events: Vec<String> = conn
        .prepare("SELECT event FROM audit_log ORDER BY seq ASC")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    let grant_pos = events
        .iter()
        .position(|e| e == "connector_grant_revoked")
        .unwrap();
    let account_pos = events
        .iter()
        .position(|e| e == "connector_account_revoked")
        .unwrap();
    assert!(grant_pos < account_pos);

    // Vault present + invalid connector env: partial nonzero, grants revoked,
    // vault secret remains, no account audit.
    let dir = tempfile::tempdir().unwrap();
    init_data_dir(dir.path());
    let pass_file = connectors_dir(dir.path()).join("passphrase");
    let vault = connectors_dir(dir.path()).join("vault.v1");
    let meta = peergent_connector::link_account(
        &vault,
        VAULT_PASS,
        peergent_connector::CALENDAR_HTTP_KIND,
        "Work",
        "https://calendar.example.com/freebusy",
        "secret-token-123",
        1,
    )
    .unwrap();
    let _grant = seed_grant(dir.path(), &meta.account_handle, 2);
    let (code, output) = run_pty(
        dir.path(),
        &[
            "--data-dir",
            dir.path().to_str().unwrap(),
            "connectors",
            "revoke-account",
            &meta.account_handle,
        ],
        "yes\n",
        &[("PEERGENT_CONNECTOR_PASSPHRASE_FILE", "relative/pass")],
    );
    assert_ne!(code, 0, "{output}");
    assert!(output.contains("Metadata unavailable"), "{output}");
    assert!(output.contains("revocation partial"), "{output}");
    assert_eq!(active_grant_count(dir.path()), 0);
    assert_eq!(account_grant_audit_count(dir.path()), 1);
    assert_eq!(audit_count(dir.path(), "connector_account_revoked"), 0);
    assert_eq!(
        peergent_connector::list_accounts(&vault, VAULT_PASS)
            .unwrap()
            .len(),
        1
    );
    assert!(pass_file.exists());

    // Grants-step audit failure still removes the vault account; partial error.
    let dir = tempfile::tempdir().unwrap();
    init_data_dir(dir.path());
    let vault = connectors_dir(dir.path()).join("vault.v1");
    let meta = peergent_connector::link_account(
        &vault,
        VAULT_PASS,
        peergent_connector::CALENDAR_HTTP_KIND,
        "Work",
        "https://calendar.example.com/freebusy",
        "secret-token-123",
        1,
    )
    .unwrap();
    let _grant = seed_grant(dir.path(), &meta.account_handle, 2);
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
            "revoke-account",
            &meta.account_handle,
        ],
        "yes\n",
        &[],
    );
    assert_ne!(code, 0, "{output}");
    assert!(output.contains("revocation partial"), "{output}");
    assert!(output.contains("secret was removed"), "{output}");
    assert!(
        peergent_connector::list_accounts(&vault, VAULT_PASS)
            .unwrap()
            .is_empty()
    );
    let conn = audit_db(dir.path());
    conn.execute_batch("DROP TRIGGER fail_audit;").unwrap();

    // Host daemon unavailable still removes vault secret; partial error.
    let dir = tempfile::tempdir().unwrap();
    init_data_dir(dir.path());
    let vault = connectors_dir(dir.path()).join("vault.v1");
    let meta = peergent_connector::link_account(
        &vault,
        VAULT_PASS,
        peergent_connector::CALENDAR_HTTP_KIND,
        "Work",
        "https://calendar.example.com/freebusy",
        "secret-token-123",
        1,
    )
    .unwrap();
    let (code, output) = run_pty(
        dir.path(),
        &[
            "--data-dir",
            dir.path().to_str().unwrap(),
            "connectors",
            "revoke-account",
            &meta.account_handle,
        ],
        "yes\n",
        &[("PEERGENT_PASSPHRASE", "wrong-host-passphrase")],
    );
    assert_ne!(code, 0, "{output}");
    assert!(output.contains("connector secret was removed"), "{output}");
    assert!(
        peergent_connector::list_accounts(&vault, VAULT_PASS)
            .unwrap()
            .is_empty()
    );

    // revoke-grant audit failure emits retry copy, rollback keeps grant active;
    // retry succeeds and repeated revoke is idempotent.
    let dir = tempfile::tempdir().unwrap();
    init_data_dir(dir.path());
    let acct = format!("acct_{}", "4".repeat(32));
    let grant_id = seed_grant(dir.path(), &acct, 2);
    let conn = audit_db(dir.path());
    conn.execute_batch(
        "CREATE TRIGGER fail_audit BEFORE INSERT ON audit_log WHEN NEW.event = 'connector_grant_revoked' BEGIN SELECT RAISE(ABORT, 'audit fail'); END;",
    )
    .unwrap();
    drop(conn);
    let (code, output) = run_pty(
        dir.path(),
        &[
            "--data-dir",
            dir.path().to_str().unwrap(),
            "connectors",
            "revoke-grant",
            &grant_id,
        ],
        "yes\n",
        &[],
    );
    assert_ne!(code, 0, "{output}");
    assert!(
        output.contains(&format!(
            "rerun `peergent connectors revoke-grant {grant_id}`"
        )),
        "{output}"
    );
    assert_eq!(active_grant_count(dir.path()), 1);
    let conn = audit_db(dir.path());
    conn.execute_batch("DROP TRIGGER fail_audit;").unwrap();
    drop(conn);
    let (code, output) = run_pty(
        dir.path(),
        &[
            "--data-dir",
            dir.path().to_str().unwrap(),
            "connectors",
            "revoke-grant",
            &grant_id,
        ],
        "yes\n",
        &[],
    );
    assert_eq!(code, 0, "{output}");
    let value = json_from_output(&output);
    assert_eq!(value["revoked"], true);
    assert_eq!(value["already_revoked"], false);
    let (code, output) = run_pty(
        dir.path(),
        &[
            "--data-dir",
            dir.path().to_str().unwrap(),
            "connectors",
            "revoke-grant",
            &grant_id,
        ],
        "yes\n",
        &[],
    );
    assert_eq!(code, 0, "{output}");
    let value = json_from_output(&output);
    assert_eq!(value["already_revoked"], true);
}

#[test]
fn grants_env_override_presence_and_dry_run_blocked() {
    let dir = tempfile::tempdir().unwrap();
    init_data_dir(dir.path());
    std::fs::remove_file(connectors_dir(dir.path()).join("passphrase")).unwrap();
    write_raw_state(dir.path(), true, 1, Some(0o600));
    let acct = format!("acct_{}", "5".repeat(32));
    let _grant = seed_grant(dir.path(), &acct, 2);
    let override_pass = dir.path().join("override-pass");
    std::fs::write(&override_pass, format!("{VAULT_PASS}\n")).unwrap();
    std::fs::set_permissions(&override_pass, std::fs::Permissions::from_mode(0o600)).unwrap();
    let out = base_command(dir.path())
        .args(["connectors", "grants", "--json"])
        .env(
            "PEERGENT_CONNECTOR_PASSPHRASE_FILE",
            override_pass.to_str().unwrap(),
        )
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let grants: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(grants[0]["usable"], true);
    assert_eq!(grants[0]["connector_enabled"], true);

    // grant --dry-run is blocked before TTY and invalid env.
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
    let out = base_command(dir.path())
        .args([
            "connectors",
            "grant",
            "--peer",
            "prg_missing",
            "--account",
            &acct,
            "--action",
            "calendar.freebusy.read",
            "--dry-run",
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

    // grant --dry-run blocked pre-TTY on disabled state.
    let out = base_command(dir.path())
        .args([
            "connectors",
            "grant",
            "--peer",
            "prg_missing",
            "--account",
            &acct,
            "--action",
            "calendar.freebusy.read",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("action_unavailable"), "{text}");
}
