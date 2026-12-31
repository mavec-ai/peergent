#![cfg(unix)]
use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

use serde_json::Value;

const DAEMON_PASS: &str = "connectors-cli-daemon-passphrase";
const VAULT_PASS: &str = "connectors-cli-vault-passphrase-123";
const SECRET_CANARY: &str = "cli-secret-canary-TOKEN-77aa";
const CALDAV_USER_CANARY: &str = "caldav-user-canary-7f3a";
const CALDAV_PASS_CANARY: &str = "caldav-pass-canary-9b2c";
const CALDAV_SECRET: &str = "caldav-user-canary-7f3a:caldav-pass-canary-9b2c";
const CALDAV_AUTH_CANARY: &str = "Y2FsZGF2LXVzZXItY2FuYXJ5LTdmM2E6Y2FsZGF2LXBhc3MtY2FuYXJ5LTliMmM=";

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
        .args(["init", "--name", "ConnectorTester"])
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

fn secret_file(dir: &Path) -> PathBuf {
    let path = dir.join("secret.txt");
    std::fs::write(&path, format!("{SECRET_CANARY}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    path
}

fn run_python_pty(dir: &Path, args: &[&str], confirm: &str) -> (i32, String) {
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
deadline = time.time() + 20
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

fn stdout_json(out: &std::process::Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout is not JSON ({e}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

#[test]
fn connector_cli_env_validation_and_non_tty_matrix() {
    let dir = tempfile::tempdir().unwrap();
    init_data_dir(dir.path());
    let secret = secret_file(dir.path());

    // Env config is pure and validated before any operation.
    let out = base_command(dir.path())
        .args(["connectors", "accounts"])
        .env("PEERGENT_CONNECTOR_PASSPHRASE_FILE", "relative/pass")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("absolute path"));

    for bad in ["9", "61", "abc"] {
        let out = base_command(dir.path())
            .args(["connectors", "accounts"])
            .env("PEERGENT_CONNECTOR_TIMEOUT_SECS", bad)
            .output()
            .unwrap();
        assert!(!out.status.success(), "timeout {bad} must be rejected");
        assert!(String::from_utf8_lossy(&out.stderr).contains("PEERGENT_CONNECTOR_TIMEOUT_SECS"));
    }

    // No vault yet: accounts is an empty JSON array (no error, no passphrase).
    let out = base_command(dir.path())
        .args(["connectors", "accounts", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout_json(&out), serde_json::json!([]));

    // Non-TTY link refuses before reading/writing anything.
    let out = base_command(dir.path())
        .args([
            "connectors",
            "link",
            "--kind",
            "calendar-http",
            "--endpoint",
            "https://calendar.example.com/freebusy",
            "--label",
            "Work calendar",
            "--secret-file",
            secret.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("interactive terminal"), "{stderr}");
    assert!(!dir.path().join("connectors").join("vault.v1").exists());

    // Secret file must be owner-only; bad perms rejected before TTY.
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o644)).unwrap();
    let out = base_command(dir.path())
        .args([
            "connectors",
            "link",
            "--kind",
            "calendar-http",
            "--endpoint",
            "https://calendar.example.com/freebusy",
            "--label",
            "Work calendar",
            "--secret-file",
            secret.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("owner-only"));
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();

    // Bad kind/endpoint/label rejected before TTY.
    let out = base_command(dir.path())
        .args([
            "connectors",
            "link",
            "--kind",
            "caldav",
            "--endpoint",
            "https://calendar.example.com/freebusy",
            "--label",
            "Work",
            "--secret-file",
            secret.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid_action"));
    let out = base_command(dir.path())
        .args([
            "connectors",
            "link",
            "--kind",
            "calendar-http",
            "--endpoint",
            "http://calendar.example.com/freebusy",
            "--label",
            "Work",
            "--secret-file",
            secret.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("egress_blocked"));

    // Secret boundary: 4096 visible ASCII + one trailing newline is accepted
    // (reaches the TTY gate); 4097 bytes after trimming is rejected.
    std::fs::write(&secret, format!("{}\n", "a".repeat(4096))).unwrap();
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
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("interactive terminal"), "{stderr}");
    std::fs::write(&secret, format!("{}\n", "a".repeat(4097))).unwrap();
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
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid_secret"));
    std::fs::write(&secret, format!("{SECRET_CANARY}\n")).unwrap();
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();

    // Passphrase file equal to PEERGENT_PASSPHRASE is rejected without echo.
    let pass_path = dir.path().join("connectors").join("passphrase");
    std::fs::write(&pass_path, format!("{DAEMON_PASS}\n")).unwrap();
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
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("must not equal PEERGENT_PASSPHRASE"),
        "{stderr}"
    );
    assert!(!stderr.contains(DAEMON_PASS));
    std::fs::write(&pass_path, format!("{VAULT_PASS}\n")).unwrap();

    // Arg validation before TTY/daemon.
    for (args, expected) in [
        (
            vec![
                "connectors",
                "grant",
                "--peer",
                "p",
                "--account",
                "acct_bad",
                "--action",
                "calendar.freebusy.read",
            ],
            "invalid_account_handle",
        ),
        (
            vec![
                "connectors",
                "grant",
                "--peer",
                "p",
                "--account",
                "acct_00000000000000000000000000000000",
                "--action",
                "calendar.event.create",
            ],
            "invalid_action",
        ),
        (
            vec![
                "connectors",
                "grant",
                "--peer",
                "p",
                "--account",
                "acct_00000000000000000000000000000000",
                "--action",
                "calendar.freebusy.read",
                "--max-uses",
                "0",
            ],
            "invalid_max_uses",
        ),
        (
            vec![
                "connectors",
                "grant",
                "--peer",
                "p",
                "--account",
                "acct_00000000000000000000000000000000",
                "--action",
                "calendar.freebusy.read",
                "--max-window-hours",
                "745",
            ],
            "invalid_window_limit",
        ),
        (
            vec![
                "connectors",
                "grant",
                "--peer",
                "p",
                "--account",
                "acct_00000000000000000000000000000000",
                "--action",
                "calendar.freebusy.read",
                "--expires-in-hours",
                "169",
            ],
            "invalid_ttl",
        ),
        (
            vec!["connectors", "revoke-grant", "cgr_bad"],
            "invalid_grant_id",
        ),
        (
            vec!["connectors", "revoke-account", "acct_bad"],
            "invalid_account_handle",
        ),
    ] {
        let out = base_command(dir.path()).args(&args).output().unwrap();
        assert!(!out.status.success(), "{args:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(expected),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

fn extract_account_handle(text: &str) -> String {
    let marker = "\"account_handle\": \"";
    let start = text.find(marker).expect("account handle in output") + marker.len();
    let handle: String = text[start..].chars().take(37).collect();
    assert!(handle.starts_with("acct_"), "{handle}");
    handle
}

#[test]
fn connector_cli_link_check_worker_reload_and_revoke_flow() {
    let dir = tempfile::tempdir().unwrap();
    init_data_dir(dir.path());
    let secret = secret_file(dir.path());
    let secret_arg = secret.to_str().unwrap().to_string();

    // PTY link: card shown, confirmation required, JSON printed without secret.
    let (code, output) = run_python_pty(
        dir.path(),
        &[
            "--data-dir",
            dir.path().to_str().unwrap(),
            "connectors",
            "link",
            "--kind",
            "calendar-http",
            "--endpoint",
            "https://calendar.example.com/freebusy",
            "--label",
            "Work calendar",
            "--secret-file",
            &secret_arg,
        ],
        "yes\n",
    );
    assert_eq!(code, 0, "{output}");
    assert!(output.contains("Link connector account"), "{output}");
    assert!(
        output.contains("Linking alone grants no access"),
        "{output}"
    );
    assert!(!output.contains(SECRET_CANARY), "{output}");
    assert!(!output.contains(VAULT_PASS), "{output}");
    let account = extract_account_handle(&output);
    let vault = dir.path().join("connectors").join("vault.v1");
    let mode = std::fs::metadata(&vault).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let dir_mode = std::fs::metadata(dir.path().join("connectors"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700);

    // accounts is read-only, metadata-only, no secret.
    let out = base_command(dir.path())
        .args(["connectors", "accounts", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let accounts = stdout_json(&out);
    let list = accounts.as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["account_handle"], account);
    assert_eq!(list[0]["label"], "Work calendar");
    assert_eq!(list[0]["endpoint_host"], "calendar.example.com");
    assert_eq!(list[0]["kind"], "calendar_http");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!text.contains(SECRET_CANARY));
    assert!(!text.contains(VAULT_PASS));

    // Missing catalog with a vault present is a closed error + sync hint;
    // PTY sync rebuilds the catalog from the vault without leaking secrets.
    let catalog = dir.path().join("connectors").join("catalog.json");
    std::fs::remove_file(&catalog).unwrap();
    let out = base_command(dir.path())
        .args(["connectors", "accounts", "--json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("catalog_missing"), "{stderr}");
    assert!(stderr.contains("connectors sync"), "{stderr}");
    let (code, output) = run_python_pty(
        dir.path(),
        &[
            "--data-dir",
            dir.path().to_str().unwrap(),
            "connectors",
            "sync",
        ],
        "yes\n",
    );
    assert_eq!(code, 0, "{output}");
    assert!(output.contains(&account), "{output}");
    assert!(!output.contains(SECRET_CANARY));
    assert!(!output.contains(VAULT_PASS));
    assert!(catalog.exists());

    // check explicitly spawns the hidden worker and unlocks the vault.
    let out = base_command(dir.path())
        .args(["connectors", "check", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let check = stdout_json(&out);
    assert_eq!(check["ok"], true);
    assert_eq!(check["worker_ready"], true);
    assert_eq!(check["vault_unlocked"], true);
    assert_eq!(check["accounts"], 1);
    assert!(check.get("error_code").is_none(), "{check}");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!text.contains(SECRET_CANARY));
    assert!(!text.contains(VAULT_PASS));

    // Corrupt catalog health fails `connectors check` with a closed catalog code.
    let original_catalog = std::fs::read(&catalog).unwrap();
    std::fs::write(&catalog, b"{not-json").unwrap();
    let out = base_command(dir.path())
        .args(["connectors", "check", "--json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let corrupt = stdout_json(&out);
    assert_eq!(corrupt["ok"], false);
    assert_eq!(corrupt["error_code"], "catalog_corrupt", "{corrupt}");
    std::fs::write(&catalog, original_catalog).unwrap();

    // status / doctor expose closed connector metadata and never spawn worker.
    let out = base_command(dir.path()).args(["status"]).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let status = stdout_json(&out);
    assert_eq!(status["connector_mode"], "vault_worker");
    assert_eq!(status["connector_grants_active"], 0);
    let out = base_command(dir.path()).args(["doctor"]).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doctor = stdout_json(&out);
    assert_eq!(doctor["connectors"]["mode"], "vault_worker");
    assert_eq!(doctor["connectors"]["vault_present"], true);
    assert_eq!(doctor["connectors"]["vault_permissions_ok"], true);
    assert_eq!(doctor["connectors"]["passphrase_present"], true);
    assert_eq!(doctor["connectors"]["catalog_state"], "ok");
    assert_eq!(doctor["connectors"]["catalog_accounts"], 1);
    assert_eq!(doctor["connectors"]["grants_active"], 0);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!text.contains(SECRET_CANARY));
    assert!(!text.contains(VAULT_PASS));
    let connectors_json = serde_json::to_string(&doctor["connectors"]).unwrap();
    assert!(
        !connectors_json.contains(dir.path().to_str().unwrap()),
        "diagnostics must not include paths: {connectors_json}"
    );

    // Direct WorkerCalendar spawns the real CLI worker: ping, vault reload
    // while the worker is alive, then drop kills/cleans the worker.
    let passphrase_file = dir.path().join("connectors").join("passphrase");
    let config = peergent_connector::WorkerCalendarConfig::for_data_dir(
        dir.path(),
        PathBuf::from(bin()),
        passphrase_file.clone(),
        12,
    );
    // Stale dead-pid run dir under connectors/ is swept on the next spawn.
    let stale = dir.path().join("connectors").join("r-1999999999-deadbeef");
    std::fs::create_dir(&stale).unwrap();
    std::fs::set_permissions(&stale, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(stale.join("s"), b"stale").unwrap();
    std::fs::set_permissions(stale.join("s"), std::fs::Permissions::from_mode(0o600)).unwrap();
    let client = peergent_connector::WorkerCalendar::new(config);
    let ping = peergent_connector::ConnectorActionClient::ping(&client).unwrap();
    assert_eq!(ping.accounts, 1);
    assert!(!stale.exists(), "dead-pid connector run dir must be swept");
    // Link a second account directly through the human vault API while the
    // worker is running; the next ping must reload the ciphertext.
    let meta2 = peergent_connector::link_account(
        &vault,
        VAULT_PASS,
        peergent_connector::CALENDAR_HTTP_KIND,
        "Personal",
        "https://calendar.example.org/fb",
        "second-secret-TOKEN-42",
        peergent::util::now_ms(),
    )
    .unwrap();
    assert!(meta2.account_handle.starts_with("acct_"));
    let ping2 = peergent_connector::ConnectorActionClient::ping(&client).unwrap();
    assert_eq!(ping2.accounts, 2);
    // Replacing the passphrase file with a different valid passphrase must
    // clear/invalidate the worker's decrypted-vault cache (fail closed).
    std::fs::write(&passphrase_file, "different-valid-passphrase-456\n").unwrap();
    std::fs::set_permissions(&passphrase_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let err = peergent_connector::ConnectorActionClient::ping(&client).unwrap_err();
    assert!(
        matches!(
            err.code(),
            peergent_connector::ConnectorErrorCode::VaultLocked
                | peergent_connector::ConnectorErrorCode::VaultKeyUnavailable
        ),
        "unexpected code {}",
        err.code_str()
    );
    std::fs::write(&passphrase_file, format!("{VAULT_PASS}\n")).unwrap();
    std::fs::set_permissions(&passphrase_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let ping3 = peergent_connector::ConnectorActionClient::ping(&client).unwrap();
    assert_eq!(ping3.accounts, 2);
    drop(client);
    let leftovers: Vec<String> = std::fs::read_dir(dir.path().join("connectors"))
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().to_string())
        .filter(|name| name.starts_with("r-") || name == "connectors.lock")
        .collect();
    assert!(
        !leftovers.iter().any(|name| name.starts_with("r-")),
        "worker run dirs must be cleaned after drop: {leftovers:?}"
    );

    // Wrong passphrase fails closed with a closed code (no secret echo).
    std::fs::write(&passphrase_file, "wrong-vault-passphrase-999\n").unwrap();
    std::fs::set_permissions(&passphrase_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let out = base_command(dir.path())
        .args(["connectors", "check", "--json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let failed = stdout_json(&out);
    assert_eq!(failed["ok"], false);
    assert_eq!(failed["vault_unlocked"], false);
    assert!(
        failed["error_code"]
            .as_str()
            .is_some_and(|c| c == "vault_locked" || c == "vault_key_unavailable"),
        "{failed}"
    );
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!text.contains("wrong-vault-passphrase-999"));
    assert!(!text.contains(SECRET_CANARY));
    std::fs::write(&passphrase_file, format!("{VAULT_PASS}\n")).unwrap();
    std::fs::set_permissions(&passphrase_file, std::fs::Permissions::from_mode(0o600)).unwrap();

    // grants list is read-only JSON empty.
    let out = base_command(dir.path())
        .args(["connectors", "grants", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout_json(&out), serde_json::json!([]));

    // Valid-shape mutations require a TTY.
    let out = base_command(dir.path())
        .args([
            "connectors",
            "revoke-grant",
            "cgr_00000000000000000000000000000000",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("interactive terminal"));
    let out = base_command(dir.path())
        .args(["connectors", "revoke-account", &account])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("interactive terminal"));

    // Dry-run grant opens the daemon but creates nothing; unknown peer errors.
    let out = base_command(dir.path())
        .args([
            "connectors",
            "grant",
            "--peer",
            "prg_missing",
            "--account",
            &account,
            "--action",
            "calendar.freebusy.read",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());

    // PTY decline does not confirm.
    let (code, output) = run_python_pty(
        dir.path(),
        &[
            "--data-dir",
            dir.path().to_str().unwrap(),
            "connectors",
            "revoke-account",
            &account,
        ],
        "no\n",
    );
    assert_ne!(code, 0, "{output}");
    assert!(output.contains("was not confirmed"), "{output}");

    // PTY revoke-account removes account/vault entry (idempotent retry).
    let (code, output) = run_python_pty(
        dir.path(),
        &[
            "--data-dir",
            dir.path().to_str().unwrap(),
            "connectors",
            "revoke-account",
            &account,
        ],
        "yes\n",
    );
    assert_eq!(code, 0, "{output}");
    assert!(output.contains("\"revoked\": true"), "{output}");
    assert!(output.contains("\"already_revoked\": false"), "{output}");
    let (code, output) = run_python_pty(
        dir.path(),
        &[
            "--data-dir",
            dir.path().to_str().unwrap(),
            "connectors",
            "revoke-account",
            &account,
        ],
        "yes\n",
    );
    assert_eq!(code, 0, "{output}");
    assert!(output.contains("\"revoked\": false"), "{output}");
    assert!(output.contains("\"already_revoked\": true"), "{output}");
    assert!(!output.contains(SECRET_CANARY));
    assert!(!output.contains("second-secret-TOKEN-42"));
}

fn extract_grant_id(text: &str) -> String {
    let marker = "Grant id: cgr_";
    let start = text.find(marker).expect("grant id in preview card") + "Grant id: ".len();
    let id: String = text[start..].chars().take(36).collect();
    assert!(id.starts_with("cgr_") && id.len() == 36, "{id}");
    id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connector_cli_grant_pty_create_list_revoke_flow() {
    use peergent::{Daemon, DaemonOptions, PairingHost, TransportOptions};

    let dir_b = tempfile::tempdir().unwrap();
    init_data_dir(dir_b.path());
    let secret = secret_file(dir_b.path());
    let secret_arg = secret.to_str().unwrap().to_string();
    let (code, output) = run_python_pty(
        dir_b.path(),
        &[
            "--data-dir",
            dir_b.path().to_str().unwrap(),
            "connectors",
            "link",
            "--kind",
            "calendar-http",
            "--endpoint",
            "https://calendar.example.com/freebusy",
            "--label",
            "Work calendar",
            "--secret-file",
            &secret_arg,
        ],
        "yes\n",
    );
    assert_eq!(code, 0, "{output}");
    let account = extract_account_handle(&output);

    // Pair Bob (CLI data dir) with Alice and grant the calendar capability.
    let dir_a = tempfile::tempdir().unwrap();
    let a = Daemon::init_with_options(
        dir_a.path(),
        "Alice",
        DAEMON_PASS,
        DaemonOptions::tcp_only().with_transport(TransportOptions::tcp_only()),
    )
    .unwrap();
    let b = Daemon::open_with_options(
        dir_b.path(),
        DAEMON_PASS,
        DaemonOptions::tcp_only().with_transport(TransportOptions::tcp_only()),
    )
    .unwrap();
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
    let invite = host.invite_code().to_string();
    let b_listener = b.secure_listener("127.0.0.1:0").await.unwrap();
    let b_addr = b_listener.tcp_local_addr().unwrap().to_string();
    let (host_res, join_res) = tokio::join!(
        host.wait_for_peer(|_| true),
        b.join_invite(&invite, &b_addr, |_| true)
    );
    host_res.unwrap();
    join_res.unwrap();
    b.set_preset(
        a.agent_id(),
        peergent_core::TrustPreset::Collaborator,
        peergent::util::now_ms(),
    )
    .unwrap();
    let alice_id = a.agent_id().to_string();
    drop(b);
    drop(a);
    drop(host);
    drop(b_listener);

    // Dry-run previews without TTY and creates nothing.
    let out = base_command(dir_b.path())
        .args([
            "connectors",
            "grant",
            "--peer",
            &alice_id,
            "--account",
            &account,
            "--action",
            "calendar.freebusy.read",
            "--max-window-hours",
            "2",
            "--expires-in-hours",
            "2",
            "--max-uses",
            "2",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        text.contains("Dry run: no connector action grant created"),
        "{text}"
    );
    assert!(text.contains("Work calendar"), "{text}");
    assert!(text.contains("calendar.example.com"), "{text}");
    assert!(text.contains("worker_unchecked"), "{text}");
    assert!(!text.contains(SECRET_CANARY));
    assert!(!text.contains(VAULT_PASS));
    let dry_run_grant_id = extract_grant_id(&text);
    assert!(dry_run_grant_id.starts_with("cgr_"));
    let out = base_command(dir_b.path())
        .args(["connectors", "grants", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(stdout_json(&out), serde_json::json!([]));

    // Real create requires TTY + typed yes, prints created grant JSON view.
    let (code, output) = run_python_pty(
        dir_b.path(),
        &[
            "--data-dir",
            dir_b.path().to_str().unwrap(),
            "connectors",
            "grant",
            "--peer",
            &alice_id,
            "--account",
            &account,
            "--action",
            "calendar.freebusy.read",
            "--max-window-hours",
            "2",
            "--expires-in-hours",
            "2",
            "--max-uses",
            "2",
        ],
        "yes\n",
    );
    assert_eq!(code, 0, "{output}");
    let grant_id = extract_grant_id(&output);
    assert_ne!(
        grant_id, dry_run_grant_id,
        "real create uses a fresh preview grant id"
    );
    assert!(
        output.contains(&format!("\"grant_id\": \"{grant_id}\"")),
        "{output}"
    );
    assert!(output.contains("\"uses_count\": 0"), "{output}");
    assert!(output.contains("\"remaining_uses\": 2"), "{output}");
    assert!(output.contains("\"status\": \"active\""), "{output}");
    assert!(output.contains("\"integrity_ok\": true"), "{output}");
    assert!(!output.contains(SECRET_CANARY));
    assert!(!output.contains(VAULT_PASS));

    // grants --json --peer lists the created grant (read-only, no TTY).
    let out = base_command(dir_b.path())
        .args(["connectors", "grants", "--peer", &alice_id, "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let listed = stdout_json(&out);
    let arr = listed.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["grant_id"], grant_id);
    assert_eq!(arr[0]["peer_display_name"], "Alice");
    assert_eq!(arr[0]["relationship_state"], "active");
    assert_eq!(arr[0]["usable"], true);

    // Removing the peer capability must make status/listing report the grant as
    // not usable and not active, while the grant row itself remains unrevoked.
    let (code, output) = run_python_pty(
        dir_b.path(),
        &[
            "--data-dir",
            dir_b.path().to_str().unwrap(),
            "peers",
            "set-preset",
            "--peer",
            &alice_id,
            "--preset",
            "restricted",
        ],
        "yes\n",
    );
    assert_eq!(code, 0, "{output}");
    let out = base_command(dir_b.path())
        .args(["connectors", "grants", "--peer", &alice_id, "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let listed = stdout_json(&out);
    let arr = listed.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["status"], "active");
    assert_eq!(
        arr[0]["usable"], false,
        "capability removal must clear usable: {listed}"
    );
    let out = base_command(dir_b.path()).arg("status").output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let status = stdout_json(&out);
    assert_eq!(
        status["connector_grants_active"], 0,
        "status must not count capability-removed grants: {status}"
    );

    // revoke-grant is TTY-confirmed and idempotent.
    let (code, output) = run_python_pty(
        dir_b.path(),
        &[
            "--data-dir",
            dir_b.path().to_str().unwrap(),
            "connectors",
            "revoke-grant",
            &grant_id,
        ],
        "yes\n",
    );
    assert_eq!(code, 0, "{output}");
    assert!(output.contains("\"revoked\": true"), "{output}");
    assert!(output.contains("\"already_revoked\": false"), "{output}");
    let (code, output) = run_python_pty(
        dir_b.path(),
        &[
            "--data-dir",
            dir_b.path().to_str().unwrap(),
            "connectors",
            "revoke-grant",
            &grant_id,
        ],
        "yes\n",
    );
    assert_eq!(code, 0, "{output}");
    assert!(output.contains("\"already_revoked\": true"), "{output}");
    let out = base_command(dir_b.path())
        .args(["connectors", "grants", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let listed = stdout_json(&out);
    assert_eq!(listed[0]["status"], "revoked");
    assert_eq!(listed[0]["usable"], false);
}

#[cfg(unix)]
#[test]
fn connector_cli_sync_reconciles_missing_link_audit_idempotently() {
    let dir = tempfile::tempdir().unwrap();
    init_data_dir(dir.path());
    let vault = dir.path().join("connectors").join("vault.v1");
    // Link directly through the vault API (no daemon audit) to simulate a crash
    // after the vault/catalog write but before the audit event.
    let meta = peergent_connector::link_account(
        &vault,
        VAULT_PASS,
        peergent_connector::CALENDAR_HTTP_KIND,
        "Work calendar",
        "https://calendar.example.com/freebusy",
        SECRET_CANARY,
        1_000,
    )
    .unwrap();
    for _ in 0..2 {
        let (code, output) = run_python_pty(
            dir.path(),
            &[
                "--data-dir",
                dir.path().to_str().unwrap(),
                "connectors",
                "sync",
            ],
            "yes\n",
        );
        assert_eq!(code, 0, "{output}");
        assert!(output.contains(&meta.account_handle), "{output}");
        assert!(!output.contains(SECRET_CANARY));
        assert!(!output.contains(VAULT_PASS));
        let daemon = peergent::Daemon::open_with_options(
            dir.path(),
            DAEMON_PASS,
            peergent::DaemonOptions::tcp_only()
                .with_transport(peergent::TransportOptions::tcp_only()),
        )
        .unwrap();
        let events: Vec<_> = daemon
            .audit_events()
            .unwrap()
            .into_iter()
            .filter(|entry| entry.event == "connector_account_linked")
            .collect();
        assert_eq!(
            events.len(),
            1,
            "sync reconciles exactly one link audit event"
        );
        let detail: Value = serde_json::from_str(&events[0].detail_json).unwrap();
        assert_eq!(detail["account_handle"], meta.account_handle.as_str());
        assert_eq!(detail["kind"], "calendar_http");
        assert_eq!(detail["endpoint_host"], "calendar.example.com");
        assert!(!events[0].detail_json.contains(SECRET_CANARY));
    }
    // Env override with no vault/passphrase files surfaces doctor warning and
    // status mode=vault_worker without leaking paths.
    let missing = dir.path().join("no-such-passphrase-file");
    let out = base_command(dir.path())
        .args(["doctor"])
        .env("PEERGENT_CONNECTOR_PASSPHRASE_FILE", &missing)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doctor = stdout_json(&out);
    assert_eq!(doctor["connector_mode"], "vault_worker");
    assert_eq!(doctor["connectors"]["vault_present"], true); // vault exists from link
    let warnings = doctor["warnings"].as_array().unwrap();
    assert!(
        warnings
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("passphrase")),
        "{warnings:?}"
    );
}

fn write_secret_bytes(dir: &Path, bytes: &[u8]) -> PathBuf {
    let path = dir.join("secret.txt");
    std::fs::write(&path, bytes).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    path
}

fn assert_no_caldav_canaries(text: &str) {
    for canary in [
        CALDAV_USER_CANARY,
        CALDAV_PASS_CANARY,
        CALDAV_AUTH_CANARY,
        "caldav-user-canary",
        "caldav-pass-canary",
    ] {
        assert!(!text.contains(canary), "leaked {canary}: {text}");
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[test]
fn connector_cli_caldav_non_tty_validation_matrix() {
    let dir = tempfile::tempdir().unwrap();
    init_data_dir(dir.path());
    let missing_pass = dir.path().join("missing-passphrase-file");
    let endpoint = "https://dav.example.com/calendars/work/";

    let run_link = |kind: &str, secret: &Path, use_default_pass: bool| {
        let mut command = base_command(dir.path());
        command.args([
            "connectors",
            "link",
            "--kind",
            kind,
            "--endpoint",
            endpoint,
            "--label",
            "Work CalDAV",
            "--secret-file",
            secret.to_str().unwrap(),
        ]);
        if !use_default_pass {
            command.env("PEERGENT_CONNECTOR_PASSPHRASE_FILE", &missing_pass);
        }
        command.output().unwrap()
    };

    // Unknown kind lists both supported spellings.
    let valid_secret = write_secret_bytes(dir.path(), format!("{CALDAV_SECRET}\n").as_bytes());
    let out = run_link("caldav", &valid_secret, false);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(
            "invalid_action: unsupported connector kind 'caldav' (supported: calendar-http, calendar-caldav)"
        ),
        "{stderr}"
    );
    assert_no_caldav_canaries(&stderr);

    // Post-reader CalDAV structural failures use the fixed message, before env/passphrase.
    let long_user = format!("{}:pw\n", "u".repeat(257));
    for (content, canary) in [
        ("nocolon-canary-91bc\n".to_string(), "nocolon-canary-91bc"),
        (
            ":pass-only-canary-77aa\n".to_string(),
            "pass-only-canary-77aa",
        ),
        (
            "user-only-canary-88bb:\n".to_string(),
            "user-only-canary-88bb",
        ),
        (long_user, "uuuuuuuuuuuuuuuu"),
    ] {
        let secret = write_secret_bytes(dir.path(), content.as_bytes());
        let out = run_link("calendar-caldav", &secret, false);
        assert!(!out.status.success(), "{content:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("invalid_secret: connector secret must be username:password"),
            "{content:?}: {stderr}"
        );
        assert!(!stderr.contains(canary), "leaked {canary}: {stderr}");
        assert!(!dir.path().join("connectors").join("vault.v1").exists());
    }

    // Generic-shape failures stay in the existing secret reader messages (no canary echo).
    let generic_cases: Vec<(Vec<u8>, &str, &str)> = vec![
        (
            Vec::new(),
            "invalid_secret: secret file must be 1..=4096 bytes",
            "empty-canary",
        ),
        (
            format!("{}\n", "a".repeat(4098)).into_bytes(),
            "invalid_secret: secret file must be at most 4096 bytes",
            "oversize-canary",
        ),
        (
            b"\xffCALDAV-INVALID-UTF8-CANARY\n".to_vec(),
            "invalid_secret: secret file must contain visible ASCII",
            "CALDAV-INVALID-UTF8-CANARY",
        ),
        (
            b"CALDAV SPACE-CANARY:pass\n".to_vec(),
            "invalid_secret: invalid connector secret",
            "CALDAV SPACE-CANARY",
        ),
        (
            b"CALDAV-TAB-CANARY\t:pass\n".to_vec(),
            "invalid_secret: invalid connector secret",
            "CALDAV-TAB-CANARY",
        ),
        (
            b"CALDAV-CTRL-CANARY\x01:pass\n".to_vec(),
            "invalid_secret: invalid connector secret",
            "CALDAV-CTRL-CANARY",
        ),
        (
            "CALDAV-UTF8-CANARY-usér:pass\n".as_bytes().to_vec(),
            "invalid_secret: invalid connector secret",
            "CALDAV-UTF8-CANARY",
        ),
    ];
    for (bytes, expected, canary) in generic_cases {
        let secret = write_secret_bytes(dir.path(), &bytes);
        let out = run_link("calendar-caldav", &secret, false);
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(expected), "{expected:?}: {stderr}");
        assert!(!stderr.contains(canary), "leaked {canary}: {stderr}");
    }
    // Same generic shape on HTTP keeps the existing message, not the CalDAV-specific one.
    let http_space = write_secret_bytes(dir.path(), b"http secret with space\n");
    let out = run_link("calendar-http", &http_space, false);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("invalid_secret: invalid connector secret"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("connector secret must be username:password"),
        "{stderr}"
    );

    // Valid CalDAV secret passes pre-TTY validation and still hits the TTY gate.
    let valid_secret = write_secret_bytes(dir.path(), format!("{CALDAV_SECRET}\n").as_bytes());
    let out = run_link("calendar-caldav", &valid_secret, true);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("interactive terminal"), "{stderr}");
    assert_no_caldav_canaries(&stderr);
    assert!(!dir.path().join("connectors").join("vault.v1").exists());
}

#[test]
fn connector_cli_caldav_link_check_sync_and_mixed_revoke_flow() {
    let dir = tempfile::tempdir().unwrap();
    init_data_dir(dir.path());
    let secret = write_secret_bytes(dir.path(), format!("{CALDAV_SECRET}\n").as_bytes());
    let secret_arg = secret.to_str().unwrap().to_string();

    let (code, output) = run_python_pty(
        dir.path(),
        &[
            "--data-dir",
            dir.path().to_str().unwrap(),
            "connectors",
            "link",
            "--kind",
            "calendar-caldav",
            "--endpoint",
            "https://dav.example.com/calendars/work/",
            "--label",
            "Work CalDAV",
            "--secret-file",
            &secret_arg,
        ],
        "yes\n",
    );
    assert_eq!(code, 0, "{output}");
    assert!(output.contains("Link connector account"), "{output}");
    assert!(output.contains("Kind: calendar_caldav"), "{output}");
    assert!(output.contains("reusable Basic app password"), "{output}");
    assert!(output.contains("owner-only 0600"), "{output}");
    assert!(output.contains("dedicated app password"), "{output}");
    assert!(
        output.contains("Local account revocation does NOT revoke provider-side access"),
        "{output}"
    );
    assert!(
        output.contains("revoke or rotate the app password at your provider manually"),
        "{output}"
    );
    assert!(
        output.contains("Linking alone grants no access"),
        "{output}"
    );
    assert_no_caldav_canaries(&output);
    assert!(!output.contains(VAULT_PASS));
    let account = extract_account_handle(&output);
    let normalized_output = output.replace("\r\n", "\n");
    let json_start = normalized_output
        .find("{\n  \"account_handle\"")
        .unwrap_or_else(|| panic!("missing link JSON: {output}"));
    let link_json: Value = serde_json::from_str(&normalized_output[json_start..]).unwrap();
    let mut keys: Vec<&str> = link_json
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "account_handle",
            "created_at_ms",
            "endpoint_host",
            "kind",
            "label",
            "scopes"
        ]
    );
    assert_eq!(link_json["kind"], "calendar_caldav");
    assert_eq!(link_json["endpoint_host"], "dav.example.com");
    assert_eq!(link_json["label"], "Work CalDAV");
    assert_eq!(
        link_json["scopes"],
        serde_json::json!(["calendar.freebusy.read"])
    );

    // accounts JSON is metadata-only and never exposes credentials or the path.
    let out = base_command(dir.path())
        .args(["connectors", "accounts", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let accounts = stdout_json(&out);
    let list = accounts.as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["account_handle"], account);
    assert_eq!(list[0]["kind"], "calendar_caldav");
    assert_eq!(list[0]["endpoint_host"], "dav.example.com");
    let accounts_text = String::from_utf8_lossy(&out.stdout).to_string();
    assert_no_caldav_canaries(&accounts_text);
    assert!(!accounts_text.contains("/calendars/work/"));

    // Catalog and sealed vault bytes contain no plaintext username/password/base64.
    let connectors_dir = dir.path().join("connectors");
    let catalog_bytes = std::fs::read(connectors_dir.join("catalog.json")).unwrap();
    let catalog_text = String::from_utf8_lossy(&catalog_bytes);
    assert!(catalog_text.contains("calendar_caldav"));
    assert!(catalog_text.contains("dav.example.com"));
    assert_no_caldav_canaries(&catalog_text);
    assert!(!catalog_text.contains("/calendars/work/"));
    let vault_bytes = std::fs::read(connectors_dir.join("vault.v1")).unwrap();
    for canary in [CALDAV_USER_CANARY, CALDAV_PASS_CANARY, CALDAV_AUTH_CANARY] {
        assert!(
            !contains_bytes(&vault_bytes, canary.as_bytes()),
            "plaintext {canary} in vault"
        );
    }

    // Link audit keeps existing keys, kind=calendar_caldav, endpoint_host only.
    let daemon = peergent::Daemon::open_with_options(
        dir.path(),
        DAEMON_PASS,
        peergent::DaemonOptions::tcp_only().with_transport(peergent::TransportOptions::tcp_only()),
    )
    .unwrap();
    let events: Vec<_> = daemon
        .audit_events()
        .unwrap()
        .into_iter()
        .filter(|entry| entry.event == "connector_account_linked")
        .collect();
    assert_eq!(events.len(), 1);
    let detail: Value = serde_json::from_str(&events[0].detail_json).unwrap();
    let mut keys: Vec<&str> = detail
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, ["account_handle", "endpoint_host", "kind", "scopes"]);
    assert_eq!(detail["account_handle"], account);
    assert_eq!(detail["kind"], "calendar_caldav");
    assert_eq!(detail["endpoint_host"], "dav.example.com");
    assert_eq!(
        detail["scopes"],
        serde_json::json!(["calendar.freebusy.read"])
    );
    assert_no_caldav_canaries(&events[0].detail_json);
    assert!(!events[0].detail_json.contains("/calendars/work/"));
    drop(daemon);

    // check/status/doctor work with a CalDAV-only vault and leak no canary.
    let out = base_command(dir.path())
        .args(["connectors", "check", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let check = stdout_json(&out);
    assert_eq!(check["ok"], true);
    assert_eq!(check["worker_ready"], true);
    assert_eq!(check["vault_unlocked"], true);
    assert_eq!(check["accounts"], 1);
    let check_text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_no_caldav_canaries(&check_text);
    for args in [vec!["status"], vec!["doctor"]] {
        let out = base_command(dir.path()).args(&args).output().unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_no_caldav_canaries(&text);
        assert!(!text.contains(VAULT_PASS));
    }
    let out = base_command(dir.path()).args(["doctor"]).output().unwrap();
    let doctor = stdout_json(&out);
    assert_eq!(doctor["connectors"]["mode"], "vault_worker");
    assert_eq!(doctor["connectors"]["catalog_state"], "ok");
    assert_eq!(doctor["connectors"]["catalog_accounts"], 1);
    let connectors_json = serde_json::to_string(&doctor["connectors"]).unwrap();
    assert!(!connectors_json.contains(dir.path().to_str().unwrap()));

    // Mixed HTTP + CalDAV accounts: accounts/sync/check/revoke through CLI.
    let vault = connectors_dir.join("vault.v1");
    let http_meta = peergent_connector::link_account(
        &vault,
        VAULT_PASS,
        peergent_connector::CALENDAR_HTTP_KIND,
        "Personal HTTP",
        "https://calendar.example.org/fb",
        "second-secret-HTTP-TOKEN-42",
        peergent::util::now_ms(),
    )
    .unwrap();
    let out = base_command(dir.path())
        .args(["connectors", "accounts", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let mixed = stdout_json(&out);
    let mixed_list = mixed.as_array().unwrap();
    assert_eq!(mixed_list.len(), 2);
    let kinds: Vec<&str> = mixed_list
        .iter()
        .map(|account| account["kind"].as_str().unwrap())
        .collect();
    assert!(kinds.contains(&"calendar_caldav"));
    assert!(kinds.contains(&"calendar_http"));
    let mixed_text = String::from_utf8_lossy(&out.stdout).to_string();
    assert_no_caldav_canaries(&mixed_text);
    assert!(!mixed_text.contains("second-secret-HTTP-TOKEN-42"));

    let (code, output) = run_python_pty(
        dir.path(),
        &[
            "--data-dir",
            dir.path().to_str().unwrap(),
            "connectors",
            "sync",
        ],
        "yes\n",
    );
    assert_eq!(code, 0, "{output}");
    assert!(output.contains(&account));
    assert!(output.contains(&http_meta.account_handle));
    assert_no_caldav_canaries(&output);
    assert!(!output.contains("second-secret-HTTP-TOKEN-42"));

    let out = base_command(dir.path())
        .args(["connectors", "check", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let check = stdout_json(&out);
    assert_eq!(check["accounts"], 2);
    let check_text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_no_caldav_canaries(&check_text);
    assert!(!check_text.contains("second-secret-HTTP-TOKEN-42"));

    // Revoke CalDAV account, leaving HTTP only; then revoke HTTP account.
    for (handle, remaining) in [(&account, 1usize), (&http_meta.account_handle, 0usize)] {
        let (code, output) = run_python_pty(
            dir.path(),
            &[
                "--data-dir",
                dir.path().to_str().unwrap(),
                "connectors",
                "revoke-account",
                handle,
            ],
            "yes\n",
        );
        assert_eq!(code, 0, "{output}");
        assert!(output.contains("\"revoked\": true"), "{output}");
        assert_no_caldav_canaries(&output);
        assert!(!output.contains("second-secret-HTTP-TOKEN-42"));
        let out = base_command(dir.path())
            .args(["connectors", "accounts", "--json"])
            .output()
            .unwrap();
        assert!(out.status.success());
        assert_eq!(stdout_json(&out).as_array().unwrap().len(), remaining);
    }
    let out = base_command(dir.path())
        .args(["connectors", "accounts", "--json"])
        .output()
        .unwrap();
    assert_eq!(stdout_json(&out), serde_json::json!([]));
}
