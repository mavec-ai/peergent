#![cfg(unix)]
use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

use serde_json::Value;

const DAEMON_PASS: &str = "connectors-cli-daemon-passphrase";
const VAULT_PASS: &str = "connectors-cli-vault-passphrase-123";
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

fn extract_account_handle(text: &str) -> String {
    let marker = "\"account_handle\": \"";
    let start = text.find(marker).expect("account handle in output") + marker.len();
    let handle: String = text[start..].chars().take(37).collect();
    assert!(handle.starts_with("acct_"), "{handle}");
    handle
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
