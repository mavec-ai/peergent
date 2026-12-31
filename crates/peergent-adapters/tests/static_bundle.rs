use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

fn bundle_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../integrations/claude-code/peergent-plugin")
        .canonicalize()
        .unwrap()
}

fn write_script(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn stub_dir() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

fn log_script(log: &Path) -> String {
    format!(
        "#!/bin/sh\n{{ printf 'ARGS'; for a in \"$@\"; do printf ' [%s]' \"$a\"; done; printf '\\n'; printf 'ENV=%s\\n' \"${{PEERGENT_PASSPHRASE:-unset}}\"; printf 'CONNECTOR=%s\\n' \"${{PEERGENT_CONNECTOR_PASSPHRASE_FILE:-unset}}\"; printf 'DATA=%s\\n' \"${{PEERGENT_DATA_DIR:-unset}}\"; }} >> '{}'\nif [ -n \"${{STUB_STDOUT:-}}\" ]; then printf '%s\\n' \"$STUB_STDOUT\"; fi\nif [ -n \"${{STUB_STDERR:-}}\" ]; then printf '%s\\n' \"$STUB_STDERR\" >&2; fi\nexit \"${{STUB_EXIT:-0}}\"\n",
        log.display()
    )
}

fn run_wrapper(
    script: &Path,
    args: &[&str],
    path_env: &str,
    extra: &[(&str, &str)],
) -> std::process::Output {
    let mut cmd = Command::new(script);
    cmd.args(args)
        .env_clear()
        .env("PATH", path_env)
        .env("HOME", "/nonexistent-home-for-static-bundle-test")
        .env_remove("PEERGENT_PASSPHRASE")
        .env_remove("PEERGENT_CONNECTOR_PASSPHRASE_FILE")
        .env_remove("PEERGENT_DATA_DIR");
    for (key, value) in extra {
        cmd.env(key, value);
    }
    cmd.output().unwrap()
}

#[test]
fn static_bundle_manifest_mcp_and_hooks_validate() {
    let root = bundle_dir();
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join(".claude-plugin/plugin.json")).unwrap())
            .unwrap();
    assert_eq!(manifest["name"], "peergent");
    assert_eq!(manifest["version"], env!("CARGO_PKG_VERSION"));
    assert!(manifest.get("displayName").is_none());
    assert_eq!(manifest["author"]["name"], "Peergent");
    assert_eq!(manifest["license"], "Apache-2.0");
    assert!(
        manifest["description"]
            .as_str()
            .unwrap()
            .contains("Peergent")
    );

    let mcp: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join(".mcp.json")).unwrap()).unwrap();
    assert_eq!(
        mcp["mcpServers"]["peergent"]["command"],
        "${CLAUDE_PLUGIN_ROOT}/mcp-wrapper.sh"
    );
    assert_eq!(mcp["mcpServers"]["peergent"]["args"], serde_json::json!([]));

    let hooks: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("hooks/hooks.json")).unwrap()).unwrap();
    let events = hooks["hooks"].as_object().unwrap();
    assert_eq!(events.len(), 3);
    for event in ["SessionStart", "UserPromptSubmit"] {
        let handler = &events[event][0]["hooks"][0];
        assert_eq!(handler["type"], "command");
        assert_eq!(
            handler["command"],
            format!("\"${{CLAUDE_PLUGIN_ROOT}}/hook.sh\" {event} # peergent-adapter")
        );
        assert_eq!(handler["timeout"], 5);
        assert!(events[event][0].get("matcher").is_none());
    }
    assert_eq!(events["Notification"][0]["matcher"], "idle_prompt");
    let notify = &events["Notification"][0]["hooks"][0];
    assert_eq!(
        notify["command"],
        "\"${CLAUDE_PLUGIN_ROOT}/hook.sh\" Notification # peergent-adapter"
    );
    assert_eq!(notify["timeout"], 5);

    for name in ["hook.sh", "mcp-wrapper.sh"] {
        let meta = fs::metadata(root.join(name)).unwrap();
        assert_ne!(
            meta.permissions().mode() & 0o111,
            0,
            "{name} must be executable in the repo"
        );
        let out = Command::new("sh")
            .arg("-n")
            .arg(root.join(name))
            .output()
            .unwrap();
        assert!(out.status.success(), "sh -n failed for {name}");
    }
}

#[test]
fn static_hook_wrapper_passes_through_and_fails_open() {
    let root = bundle_dir();
    let hook = root.join("hook.sh");
    let dir = stub_dir();
    let log = dir.path().join("log");
    write_script(&dir.path().join("peergent"), &log_script(&log));
    let path_env = format!("{}:/usr/bin:/bin", dir.path().display());

    // Success: stdout passes through; env passphrase is unset; args forwarded.
    let out = run_wrapper(
        &hook,
        &["SessionStart"],
        &path_env,
        &[
            ("PEERGENT_PASSPHRASE", "secret-value"),
            ("PEERGENT_CONNECTOR_PASSPHRASE_FILE", "/canary/pass"),
            ("STUB_STDOUT", "{\"systemMessage\":\"hi\"}"),
            ("STUB_EXIT", "0"),
        ],
    );
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "{\"systemMessage\":\"hi\"}\n"
    );
    assert!(out.stderr.is_empty());
    let log_text = fs::read_to_string(&log).unwrap();
    assert!(log_text.contains("ARGS [hook] [--agent] [claude-code] [--event] [SessionStart]"));
    assert!(log_text.contains("ENV=unset"));
    assert!(log_text.contains("CONNECTOR=unset"));
    assert!(!log_text.contains("/canary/pass"));

    // Failing stub with partial stdout + stderr: silent, exit 0.
    fs::remove_file(&log).unwrap();
    let out = run_wrapper(
        &hook,
        &["UserPromptSubmit"],
        &path_env,
        &[
            ("PEERGENT_PASSPHRASE", "secret-value"),
            ("STUB_STDOUT", "partial"),
            ("STUB_STDERR", "boom"),
            ("STUB_EXIT", "3"),
        ],
    );
    assert!(out.status.success());
    assert!(out.stdout.is_empty());
    assert!(out.stderr.is_empty());
    assert!(fs::read_to_string(&log).unwrap().contains("ENV=unset"));

    // Missing event argument becomes empty string, still exit 0.
    let out = run_wrapper(
        &hook,
        &[],
        &path_env,
        &[("STUB_STDOUT", "ok"), ("STUB_EXIT", "0")],
    );
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout), "ok\n");
    assert!(fs::read_to_string(&log).unwrap().contains("[--event] []"));

    // Missing binary on PATH: silent exit 0.
    let empty = stub_dir();
    let out = run_wrapper(
        &hook,
        &["SessionStart"],
        empty.path().to_str().unwrap(),
        &[("STUB_STDOUT", "never"), ("STUB_EXIT", "0")],
    );
    assert!(out.status.success());
    assert!(out.stdout.is_empty());
    assert!(out.stderr.is_empty());

    // Non-executable binary on PATH: silent exit 0.
    let nonexec = stub_dir();
    fs::write(nonexec.path().join("peergent"), "#!/bin/sh\necho nope\n").unwrap();
    let out = run_wrapper(
        &hook,
        &["SessionStart"],
        nonexec.path().to_str().unwrap(),
        &[("STUB_STDOUT", "never")],
    );
    assert!(out.status.success());
    assert!(out.stdout.is_empty());
    assert!(out.stderr.is_empty());
}

#[test]
fn static_mcp_wrapper_env_keychain_and_errors() {
    let root = bundle_dir();
    let wrapper = root.join("mcp-wrapper.sh");

    // Env passphrase + PEERGENT_DATA_DIR forwarding to PATH-resolved peergent.
    let dir = stub_dir();
    let log = dir.path().join("log");
    write_script(&dir.path().join("peergent"), &log_script(&log));
    let path_env = format!("{}:/usr/bin:/bin", dir.path().display());
    let out = run_wrapper(
        &wrapper,
        &[],
        &path_env,
        &[
            ("PEERGENT_PASSPHRASE", "env-pass"),
            ("PEERGENT_CONNECTOR_PASSPHRASE_FILE", "/canary/pass"),
            ("PEERGENT_DATA_DIR", "/tmp/static-data"),
        ],
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let log_text = fs::read_to_string(&log).unwrap();
    assert!(log_text.contains("ARGS [mcp]"));
    assert!(log_text.contains("ENV=env-pass"));
    assert!(log_text.contains("CONNECTOR=unset"));
    assert!(!log_text.contains("/canary/pass"));
    assert!(log_text.contains("DATA=/tmp/static-data"));

    // Missing binary on PATH with no keychain helper: clear error, exit nonzero.
    let empty = stub_dir();
    let out = run_wrapper(
        &wrapper,
        &[],
        empty.path().to_str().unwrap(),
        &[("PEERGENT_PASSPHRASE", "env-pass")],
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("peergent"));

    // Missing passphrase/keychain: clear error, exit nonzero.
    let dir2 = stub_dir();
    write_script(
        &dir2.path().join("peergent"),
        &log_script(&dir2.path().join("log")),
    );
    let out = run_wrapper(&wrapper, &[], dir2.path().to_str().unwrap(), &[]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("PEERGENT_PASSPHRASE"));

    // Mocked macOS `security` keychain lookup supplies the passphrase.
    let dir3 = stub_dir();
    let log3 = dir3.path().join("log");
    write_script(&dir3.path().join("peergent"), &log_script(&log3));
    write_script(
        &dir3.path().join("security"),
        "#!/bin/sh\nif [ \"$1\" = \"find-generic-password\" ]; then printf 'kc-pass\\n'; exit 0; fi\nexit 1\n",
    );
    let out = run_wrapper(&wrapper, &[], dir3.path().to_str().unwrap(), &[]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let log_text = fs::read_to_string(&log3).unwrap();
    assert!(log_text.contains("ENV=kc-pass"), "{log_text}");

    // Mocked Linux `secret-tool` lookup when no `security` helper exists.
    let dir4 = stub_dir();
    let log4 = dir4.path().join("log");
    write_script(&dir4.path().join("peergent"), &log_script(&log4));
    write_script(
        &dir4.path().join("secret-tool"),
        "#!/bin/sh\nif [ \"$1\" = \"lookup\" ]; then printf 'st-pass\\n'; exit 0; fi\nexit 1\n",
    );
    let out = run_wrapper(&wrapper, &[], dir4.path().to_str().unwrap(), &[]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(fs::read_to_string(&log4).unwrap().contains("ENV=st-pass"));
}

#[test]
fn root_mcp_wrapper_scrubs_connector_passphrase_env() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../integrations/peergent-mcp-wrapper.sh")
        .canonicalize()
        .unwrap();
    let dir = stub_dir();
    let log = dir.path().join("log");
    write_script(&dir.path().join("peergent"), &log_script(&log));
    let path_env = format!("{}:/usr/bin:/bin", dir.path().display());
    let out = run_wrapper(
        &root,
        &[],
        &path_env,
        &[
            ("PEERGENT_PASSPHRASE", "env-pass"),
            ("PEERGENT_CONNECTOR_PASSPHRASE_FILE", "/canary/pass"),
        ],
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let log_text = fs::read_to_string(&log).unwrap();
    assert!(log_text.contains("ARGS [mcp]"));
    assert!(log_text.contains("ENV=env-pass"));
    assert!(log_text.contains("CONNECTOR=unset"));
    assert!(!log_text.contains("/canary/pass"));
    let sh = Command::new("sh").arg("-n").arg(&root).output().unwrap();
    assert!(sh.status.success(), "sh -n failed for root wrapper");
}
