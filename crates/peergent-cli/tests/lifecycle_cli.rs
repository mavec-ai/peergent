//! Black-box CLI lifecycle tests (non-TTY refusal before file mutation, headless status/doctor).

use std::{fs, path::Path, process::Command};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_peergent")
}

fn run(data_dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new(bin())
        .arg("--data-dir")
        .arg(data_dir)
        .arg("--no-iroh")
        .args(args)
        .env("PEERGENT_PASSPHRASE", "cli-lifecycle-local-pass")
        .env("PEERGENT_BACKUP_SECRET", "cli-lifecycle-backup-pass")
        .env_remove("PEERGENT_REVIEWER_BASE_URL")
        .env_remove("PEERGENT_REVIEWER_MODEL")
        .env_remove("PEERGENT_REVIEWER_API_KEY")
        .env_remove("PEERGENT_BROKER_BASE_URL")
        .env_remove("PEERGENT_BROKER_MODEL")
        .env_remove("PEERGENT_BROKER_API_KEY")
        .env_remove("PEERGENT_ACP_AGENT")
        .env_remove("PEERGENT_POSTBOX_URL")
        .env_remove("PEERGENT_POSTBOX_POLL_SECS")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap()
}

fn assert_failed_with_tty(output: &std::process::Output, label: &str) {
    assert!(!output.status.success(), "{label}: expected non-zero exit");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.to_lowercase().contains("interactive terminal"),
        "{label}: expected TTY refusal, got stderr: {stderr}"
    );
}

#[test]
fn non_tty_lifecycle_commands_fail_before_touching_keys_or_files() {
    let dir = tempfile::tempdir().unwrap();
    let init = run(
        dir.path(),
        &["init", "--name", "Alice", "--device-name", "CLI Laptop"],
    );
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let init_json: serde_json::Value = serde_json::from_slice(&init.stdout).unwrap();
    assert_eq!(init_json["initialized"], true);
    let identity_path = dir.path().join("identity.json");
    let identity_before = fs::read(&identity_path).unwrap();
    let devices = run(dir.path(), &["devices", "list"]);
    assert!(
        devices.status.success(),
        "{}",
        String::from_utf8_lossy(&devices.stderr)
    );
    let devices_json: serde_json::Value = serde_json::from_slice(&devices.stdout).unwrap();
    let device_id = devices_json["current_device_id"]
        .as_str()
        .unwrap()
        .to_string();

    let out_path = dir.path().join("backup.json");
    let code_file = dir.path().join("code.txt");
    fs::write(&code_file, "dev1.AAAA.AAAA").unwrap();
    for (label, args) in [
        ("identity rotate", vec!["identity", "rotate"]),
        (
            "backup create",
            vec![
                "identity",
                "backup",
                "create",
                "--out",
                out_path.to_str().unwrap(),
            ],
        ),
        ("devices revoke", vec!["devices", "revoke", &device_id]),
        (
            "devices enroll positional",
            vec!["devices", "enroll", "dev1.AAAA.AAAA"],
        ),
        (
            "devices enroll code-file",
            vec![
                "devices",
                "enroll",
                "--code-file",
                code_file.to_str().unwrap(),
            ],
        ),
    ] {
        let output = run(dir.path(), &args);
        assert_failed_with_tty(&output, label);
        assert_eq!(
            fs::read(&identity_path).unwrap(),
            identity_before,
            "{label} changed keystore"
        );
        assert!(
            !dir.path().join("identity.json.next").exists(),
            "{label} left .next"
        );
        assert!(!out_path.exists(), "{label} created backup file");
    }

    // Fresh target dirs: join and backup restore refuse before creating state.
    let join_dir = tempfile::tempdir().unwrap();
    let output = run(
        join_dir.path(),
        &["devices", "join", "--name", "New Laptop"],
    );
    assert_failed_with_tty(&output, "devices join");
    assert!(!join_dir.path().join("identity.json").exists());
    assert!(!join_dir.path().join("identity.json.next").exists());
    assert!(!join_dir.path().join("peergent.sqlite").exists());

    let restore_dir = tempfile::tempdir().unwrap();
    let output = run(
        restore_dir.path(),
        &[
            "identity",
            "backup",
            "restore",
            "--in",
            out_path.to_str().unwrap(),
        ],
    );
    assert_failed_with_tty(&output, "backup restore");
    assert!(!restore_dir.path().join("identity.json").exists());
    assert!(!restore_dir.path().join("identity.json.next").exists());
    assert!(!restore_dir.path().join("peergent.sqlite").exists());
}

#[test]
fn headless_status_devices_list_and_doctor_expose_identity_generation_fields() {
    let dir = tempfile::tempdir().unwrap();
    let init = run(
        dir.path(),
        &[
            "init",
            "--name",
            "Alice",
            "--device-name",
            "  Work Laptop  ",
        ],
    );
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );

    let devices = run(dir.path(), &["devices", "list"]);
    assert!(
        devices.status.success(),
        "{}",
        String::from_utf8_lossy(&devices.stderr)
    );
    let devices_json: serde_json::Value = serde_json::from_slice(&devices.stdout).unwrap();
    let current_id = devices_json["current_device_id"].as_str().unwrap();
    assert_eq!(current_id.len(), 32);
    let list = devices_json["devices"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["device_id"], current_id);
    assert_eq!(list[0]["display_name"], "Work Laptop");
    assert_eq!(list[0]["status"], "active");
    assert_eq!(list[0]["is_current"], true);
    assert!(list[0]["enrolled_at_ms"].is_u64());

    let status = run(dir.path(), &["status"]);
    assert!(
        status.status.success(),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );
    let status_json: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status_json["key_generation"], 0);
    assert_eq!(status_json["device_id"], current_id);
    assert_eq!(status_json["device_name"], "Work Laptop");
    assert_eq!(status_json["devices_active"], 1);
    assert_eq!(status_json["keystore_version"], 3);
    assert_eq!(status_json["legacy_keystore"], false);
    assert_eq!(status_json["pq_key_origin"], "fresh");
    assert_eq!(status_json["legacy_pq_keys"], false);
    assert_eq!(status_json["root_pq_origin"], "fresh");
    assert_eq!(status_json["legacy_root_keys"], false);

    let doctor = run(dir.path(), &["doctor"]);
    assert!(
        doctor.status.success(),
        "{}",
        String::from_utf8_lossy(&doctor.stderr)
    );
    let doctor_json: serde_json::Value = serde_json::from_slice(&doctor.stdout).unwrap();
    assert_eq!(doctor_json["audit_ok"], true);
    assert_eq!(doctor_json["keystore"], true);
    assert_eq!(doctor_json["key_generation"], 0);
    assert_eq!(doctor_json["warnings"].as_array().unwrap().len(), 0);
}
