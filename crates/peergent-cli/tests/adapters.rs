use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use peergent_core::{
    Approval, ApprovalStatus, Capability, Draft, EndpointDescriptor, ExpiryBasis, Part,
    Relationship, RelationshipState, RuleConstraints, RuleEffect, RuleProposal, RuleProposalOrigin,
    RuleProposalStatus, RuleScopeLimit, TrustPreset, canonical_rule_text, draft_hash,
    user_quote_hash,
};
use peergent_store::{Store, StoredRelationship};
use serde_json::Value;

const PASS: &str = "cli-test-passphrase";

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_peergent")
}

const CLEAR_ENV: &[&str] = &[
    "PEERGENT_PASSPHRASE",
    "PEERGENT_DATA_DIR",
    "XDG_CONFIG_HOME",
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "PEERGENT_REVIEWER_BASE_URL",
    "PEERGENT_REVIEWER_MODEL",
    "PEERGENT_REVIEWER_API_KEY",
    "PEERGENT_BROKER_BASE_URL",
    "PEERGENT_BROKER_MODEL",
    "PEERGENT_BROKER_API_KEY",
    "PEERGENT_AUTO_DRAFT",
    "PEERGENT_ACP_AGENT",
    "PEERGENT_ACP_COMMAND",
    "PEERGENT_ACP_TIMEOUT_SECS",
    "PEERGENT_ACP_ALLOWED_HOSTS",
    "PEERGENT_ACP_AUTH_PROVIDERS",
    "PEERGENT_ACP_MODEL",
    "PEERGENT_ACP_CPU_PERCENT",
    "PEERGENT_ACP_MEMORY_MIB",
    "PEERGENT_ACP_TASKS_MAX",
    "PEERGENT_ACP_WORKSPACE_MIB",
    "PEERGENT_ACP_FILE_MIB",
    "PEERGENT_POSTBOX_URL",
    "PEERGENT_POSTBOX_POLL_SECS",
    "PEERGENT_CONNECTOR_PASSPHRASE_FILE",
    "PEERGENT_CONNECTOR_TIMEOUT_SECS",
];

fn run_with_env(args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(bin());
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for var in CLEAR_ENV {
        cmd.env_remove(var);
    }
    for (key, value) in envs {
        cmd.env(key, value);
    }
    cmd.output().expect("failed to run peergent")
}

fn run(args: &[&str]) -> Output {
    run_with_env(args, &[])
}

fn run_ok(args: &[&str], envs: &[(&str, &str)]) -> Output {
    let out = run_with_env(args, envs);
    assert!(
        out.status.success(),
        "command {args:?} failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn stdout_json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
        panic!(
            "stdout is not JSON ({err}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn s(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn canon(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap()
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
}

fn collect_paths(root: &Path) -> Vec<PathBuf> {
    fn walk(root: &Path, current: &Path, out: &mut Vec<PathBuf>) {
        let mut entries: Vec<_> = fs::read_dir(current)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        entries.sort();
        for path in entries {
            out.push(path.strip_prefix(root).unwrap().to_path_buf());
            if fs::symlink_metadata(&path).unwrap().file_type().is_dir() {
                walk(root, &path, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out
}

fn backup_dirs(home: &Path) -> Vec<PathBuf> {
    let backups = home.join(".peergent/backups");
    let Ok(entries) = fs::read_dir(backups) else {
        return Vec::new();
    };
    let mut dirs: Vec<PathBuf> = entries
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.is_dir())
        .collect();
    dirs.sort();
    dirs
}

struct DbFixture;
impl DbFixture {
    fn relationship(
        id: &str,
        peer: &str,
        state: RelationshipState,
        updated: u64,
    ) -> StoredRelationship {
        let mut relationship = Relationship::new(id, peer, "Peer", TrustPreset::Collaborator, 100);
        relationship.state = state;
        relationship.created_at_ms = updated;
        relationship.updated_at_ms = updated;
        relationship.started_at_ms = 100;
        StoredRelationship {
            relationship,
            peer_ed25519_pub: "peer-ed-pub".to_string(),
            peer_x25519_pub: "peer-x-pub".to_string(),
            peer_ml_dsa_pub: "peer-dsa-pub".to_string(),
            peer_ml_kem_pub: "peer-kem-pub".to_string(),
            peer_endpoints: vec![EndpointDescriptor::tcp("127.0.0.1:7000")],
            peer_key_generation: 0,
            peer_root_ed25519_pub: "peer-ed-pub".to_string(),
            peer_root_x25519_pub: "peer-x-pub".to_string(),
            peer_root_ml_dsa_pub: "peer-dsa-pub".to_string(),
        }
    }

    fn approval(id: &str, rel: &str, peer: &str) -> Approval {
        let draft = Draft::new(
            vec![Part::Text {
                text: "SECRET_DRAFT_TEXT".to_string(),
            }],
            Capability::ChatSend,
            vec!["message".to_string()],
        );
        Approval {
            id: id.to_string(),
            relationship_id: rel.to_string(),
            peer_agent_id: peer.to_string(),
            draft_hash: draft_hash(rel, &draft),
            draft,
            trigger: "human_approval_required".to_string(),
            status: ApprovalStatus::Pending,
            reason: None,
            created_at_ms: 100,
            resolved_at_ms: None,
        }
    }

    fn proposal(id: &str, rel: &str, peer: &str, now: u64) -> RuleProposal {
        let data_classes = vec!["message".to_string()];
        let request = "Allow plain-text replies for 2 days.".to_string();
        let effect = RuleEffect::Allow;
        let expires_at_ms = Some(now + 2 * 86_400_000);
        RuleProposal {
            id: id.to_string(),
            relationship_id: rel.to_string(),
            peer_agent_id: peer.to_string(),
            peer_display_name: "Peer Secret".to_string(),
            status: RuleProposalStatus::Pending,
            origin: RuleProposalOrigin::Authoring,
            setup_group: None,
            original_request: request.clone(),
            effect,
            capabilities: vec![Capability::ChatSend],
            data_classes: data_classes.clone(),
            constraints: RuleConstraints::default(),
            expires_at_ms,
            expiry_basis: ExpiryBasis::Explicit,
            rule_text: canonical_rule_text(effect, &data_classes),
            source_message_id: "umsg_src".to_string(),
            source_quote_hash: user_quote_hash(rel, &request),
            scope_limit: RuleScopeLimit {
                effect,
                capabilities: vec![Capability::ChatSend],
                data_classes,
                expires_at_ms,
                allow_permanent: false,
            },
            replaces: None,
            created_at_ms: now,
            resolved_at_ms: None,
            confirmed_rule_id: None,
        }
    }

    /// Active relationship: 1 pending approval + 1 future pending proposal.
    /// Paused relationship: 1 pending approval (proposal not needed).
    /// Revoked relationship: pending approval must be excluded.
    fn seed(data_dir: &Path) {
        fs::create_dir_all(data_dir).unwrap();
        let mut store = Store::open(&data_dir.join("peergent.sqlite")).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        store
            .upsert_relationship(&Self::relationship(
                "rel-cli-a",
                "prg_cli_a",
                RelationshipState::Active,
                1000,
            ))
            .unwrap();
        store
            .create_approval(&Self::approval("appr-cli-a", "rel-cli-a", "prg_cli_a"))
            .unwrap();
        store
            .insert_rule_proposal(&Self::proposal("prop-cli-a", "rel-cli-a", "prg_cli_a", now))
            .unwrap();
        store
            .upsert_relationship(&Self::relationship(
                "rel-cli-b",
                "prg_cli_b",
                RelationshipState::Paused,
                2000,
            ))
            .unwrap();
        store
            .create_approval(&Self::approval("appr-cli-b", "rel-cli-b", "prg_cli_b"))
            .unwrap();
        store
            .upsert_relationship(&Self::relationship(
                "rel-cli-c",
                "prg_cli_c",
                RelationshipState::Revoked,
                3000,
            ))
            .unwrap();
        store
            .create_approval(&Self::approval("appr-cli-c", "rel-cli-c", "prg_cli_c"))
            .unwrap();
    }
}

#[test]
fn setup_applies_each_adapter_idempotently() {
    for agent in ["opencode", "claude-code", "codex", "gemini", "antigravity"] {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let data = dir.path().join("data");
        fs::create_dir(&home).unwrap();
        let home_c = canon(&home);
        let home_s = s(&home);
        let data_s = s(&data);
        let bin_s = bin();
        let first = run_ok(
            &[
                "setup",
                agent,
                "--home",
                home_s,
                "--data-dir",
                data_s,
                "--binary",
                bin_s,
                "--yes",
            ],
            &[("HOME", home_s)],
        );
        let stdout = String::from_utf8_lossy(&first.stdout);
        let expected_changed = if agent == "claude-code" || agent == "codex" {
            3
        } else {
            1
        };
        assert!(
            stdout.contains(&format!("changed {expected_changed}")),
            "{agent}: {stdout}"
        );
        assert!(!data.exists(), "setup must not initialize data dir");

        match agent {
            "opencode" => {
                let managed = home_c.join(".config/opencode/plugins/peergent");
                assert_eq!(mode(&managed), 0o755);
                assert_eq!(mode(&managed.join("index.js")), 0o644);
                assert_eq!(mode(&managed.join("mcp-wrapper.sh")), 0o755);
                let wrapper = fs::read_to_string(managed.join("mcp-wrapper.sh")).unwrap();
                assert!(wrapper.contains(&format!("--data-dir '{data_s}' mcp")));
            }
            "claude-code" => {
                let managed = home_c.join(".claude/peergent");
                assert_eq!(mode(&managed.join("hook.sh")), 0o755);
                let settings: Value = serde_json::from_slice(
                    &fs::read(home_c.join(".claude/settings.json")).unwrap(),
                )
                .unwrap();
                let cmd = settings["hooks"]["SessionStart"][0]["hooks"][0]["command"]
                    .as_str()
                    .unwrap();
                assert!(cmd.contains("# peergent-adapter"));
                let state_path = home_c.join(".claude.json");
                assert_eq!(mode(&state_path), 0o600);
                let state: Value = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
                assert_eq!(
                    state["mcpServers"]["peergent"]["command"].as_str(),
                    Some(managed.join("mcp-wrapper.sh").to_string_lossy().as_ref())
                );
            }
            "codex" => {
                let managed = home_c.join(".codex/peergent");
                assert_eq!(mode(&managed.join("hook")), 0o755);
                let hooks: Value =
                    serde_json::from_slice(&fs::read(home_c.join(".codex/hooks.json")).unwrap())
                        .unwrap();
                assert_eq!(hooks["hooks"].as_object().unwrap().len(), 3);
                let config = fs::read_to_string(home_c.join(".codex/config.toml")).unwrap();
                let _doc: toml_edit::DocumentMut = config.parse().unwrap();
                assert!(config.contains("mcp_servers.peergent"));
            }
            "gemini" => {
                let managed = home_c.join(".gemini/extensions/peergent");
                assert_eq!(mode(&managed.join("gemini-extension.json")), 0o644);
                assert_eq!(mode(&managed.join("hooks/hooks.json")), 0o644);
                assert_eq!(mode(&managed.join("hook.sh")), 0o755);
                assert_eq!(mode(&managed.join("mcp-wrapper.sh")), 0o755);
            }
            "antigravity" => {
                let managed = home_c.join(".gemini/config/plugins/peergent");
                assert_eq!(mode(&managed.join("plugin.json")), 0o644);
                assert_eq!(mode(&managed.join("mcp_config.json")), 0o644);
                assert_eq!(mode(&managed.join("hooks.json")), 0o644);
                assert_eq!(mode(&managed.join("scripts/hook.sh")), 0o755);
                assert_eq!(mode(&managed.join("mcp-wrapper.sh")), 0o755);
                let manifest: Value =
                    serde_json::from_slice(&fs::read(managed.join("plugin.json")).unwrap())
                        .unwrap();
                assert_eq!(manifest["name"], "peergent");
                assert_eq!(manifest["displayName"], "Peergent");
                let hooks: Value =
                    serde_json::from_slice(&fs::read(managed.join("hooks.json")).unwrap()).unwrap();
                assert_eq!(
                    hooks["peergent"]["SessionStart"][0]["command"],
                    "./scripts/hook.sh SessionStart # peergent-adapter"
                );
                assert_eq!(hooks["peergent"]["SessionStart"][0]["timeout"], 5);
                let mcp: Value =
                    serde_json::from_slice(&fs::read(managed.join("mcp_config.json")).unwrap())
                        .unwrap();
                assert_eq!(
                    mcp["mcpServers"]["peergent"]["command"].as_str(),
                    Some(managed.join("mcp-wrapper.sh").to_string_lossy().as_ref())
                );
            }
            _ => unreachable!(),
        }
        assert!(
            backup_dirs(&home_c).is_empty(),
            "fresh install must not back up"
        );

        let second = run_ok(
            &[
                "setup",
                agent,
                "--home",
                home_s,
                "--data-dir",
                data_s,
                "--binary",
                bin_s,
                "--yes",
            ],
            &[("HOME", home_s)],
        );
        let stdout2 = String::from_utf8_lossy(&second.stdout);
        assert!(stdout2.contains("changed 0"), "{agent}: {stdout2}");
        assert!(stdout2.contains("unchanged"), "{agent}: {stdout2}");
        assert!(
            backup_dirs(&home_c).is_empty(),
            "{agent}: second run created backups"
        );
    }
}

#[test]
fn setup_confirmation_dry_run_print_and_errors() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir(&home).unwrap();
    let home_s = s(&home);

    // Non-TTY without --yes: fails before writing anything.
    let out = run(&["setup", "codex", "--home", home_s]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("interactive terminal"), "{stderr}");
    assert!(
        collect_paths(&home).is_empty(),
        "non-TTY attempt wrote files"
    );

    // --dry-run without TTY: prints plan, writes nothing.
    let out = run_ok(
        &[
            "setup",
            "codex",
            "--home",
            home_s,
            "--dry-run",
            "--binary",
            bin(),
        ],
        &[],
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Codex CLI"), "{stdout}");
    assert!(stdout.contains("create"), "{stdout}");
    assert!(stdout.contains(".codex/peergent"), "{stdout}");
    assert!(stdout.contains("Close the harness"), "{stdout}");
    assert!(collect_paths(&home).is_empty(), "--dry-run wrote files");

    // --print and mcp print snippets without home resolution or writes.
    for (agent, needle) in [
        ("opencode", "\"mcp\""),
        ("claude-code", "mcpServers"),
        ("codex", "[mcp_servers.peergent]"),
        ("gemini", "mcpServers"),
        ("antigravity", "mcp_config.json"),
        ("mcp", "peergent_status"),
    ] {
        let out = run_ok(&["setup", agent, "--print"], &[]);
        assert!(
            String::from_utf8_lossy(&out.stdout).contains(needle),
            "{agent} print snippet missing {needle}"
        );
        assert!(collect_paths(&home).is_empty());
    }
    let out = run_ok(&["setup", "mcp", "--home", home_s], &[]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("peergent_status"));
    assert!(collect_paths(&home).is_empty());

    // Invalid binary paths and missing home are rejected before any writes.
    let out = run(&[
        "setup",
        "opencode",
        "--home",
        home_s,
        "--binary",
        s(&dir.path().join("missing-bin")),
        "--yes",
    ]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid binary"));
    assert!(collect_paths(&home).is_empty());

    let plain = dir.path().join("plain-bin");
    fs::write(&plain, "not executable").unwrap();
    fs::set_permissions(&plain, fs::Permissions::from_mode(0o644)).unwrap();
    let out = run(&[
        "setup",
        "opencode",
        "--home",
        home_s,
        "--binary",
        s(&plain),
        "--yes",
    ]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid binary"));
    assert!(collect_paths(&home).is_empty());

    let missing_home = dir.path().join("no-such-home");
    let out = run(&["setup", "opencode", "--home", s(&missing_home), "--yes"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("home directory"));
    assert!(!missing_home.exists());

    // Relative --home resolves against the current directory.
    let rel_home = dir.path().join("rel-home");
    fs::create_dir(&rel_home).unwrap();
    let out = Command::new(bin())
        .current_dir(dir.path())
        .args([
            "setup",
            "opencode",
            "--home",
            "rel-home",
            "--yes",
            "--binary",
            bin(),
        ])
        .env_remove("PEERGENT_PASSPHRASE")
        .env_remove("PEERGENT_DATA_DIR")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        canon(&rel_home)
            .join(".config/opencode/plugins/peergent/index.js")
            .is_file()
    );
}

#[test]
fn setup_provenance_and_env_overrides() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir(&home).unwrap();
    let home_c = canon(&home);
    let home_s = s(&home);
    let outside_env_dir = dir.path().join("outside-env-data");
    let explicit_data = dir.path().join("explicit-data");

    // PEERGENT_DATA_DIR is ignored when --home is explicit.
    run_ok(
        &[
            "setup",
            "opencode",
            "--home",
            home_s,
            "--yes",
            "--binary",
            bin(),
        ],
        &[("PEERGENT_DATA_DIR", s(&outside_env_dir))],
    );
    let wrapper =
        fs::read_to_string(home_c.join(".config/opencode/plugins/peergent/mcp-wrapper.sh"))
            .unwrap();
    let expected_default = home_c.join(".peergent");
    assert!(
        wrapper.contains(&format!("--data-dir '{}' mcp", expected_default.display())),
        "{wrapper}"
    );
    assert!(!wrapper.contains("outside-env-data"));

    // Explicit --data-dir wins.
    run_ok(
        &[
            "setup",
            "opencode",
            "--home",
            home_s,
            "--data-dir",
            s(&explicit_data),
            "--yes",
            "--binary",
            bin(),
        ],
        &[("PEERGENT_DATA_DIR", s(&outside_env_dir))],
    );
    let wrapper =
        fs::read_to_string(home_c.join(".config/opencode/plugins/peergent/mcp-wrapper.sh"))
            .unwrap();
    assert!(
        wrapper.contains(&format!("--data-dir '{}' mcp", s(&explicit_data))),
        "{wrapper}"
    );

    // XDG_CONFIG_HOME honored when --home is absent (inside HOME).
    let xdg = home_c.join("xdg");
    run_ok(
        &["setup", "opencode", "--yes", "--binary", bin()],
        &[
            ("HOME", &home_c.to_string_lossy()),
            ("XDG_CONFIG_HOME", s(&xdg)),
        ],
    );
    assert!(xdg.join("opencode/plugins/peergent/index.js").is_file());

    // CLAUDE_CONFIG_DIR honored when --home is absent.
    let claude_cfg = home_c.join("claude-cfg");
    run_ok(
        &["setup", "claude-code", "--yes", "--binary", bin()],
        &[
            ("HOME", &home_c.to_string_lossy()),
            ("CLAUDE_CONFIG_DIR", s(&claude_cfg)),
        ],
    );
    assert!(claude_cfg.join("peergent/hook.sh").is_file());
    assert!(claude_cfg.join("settings.json").is_file());
    assert!(claude_cfg.join(".claude.json").is_file());
    assert!(!home_c.join(".claude.json").exists());

    // CODEX_HOME honored when --home is absent.
    let codex_home = home_c.join("codex-home");
    run_ok(
        &["setup", "codex", "--yes", "--binary", bin()],
        &[
            ("HOME", &home_c.to_string_lossy()),
            ("CODEX_HOME", s(&codex_home)),
        ],
    );
    assert!(codex_home.join("peergent/hook").is_file());
    assert!(codex_home.join("hooks.json").is_file());
    assert!(codex_home.join("config.toml").is_file());
    assert!(!home_c.join(".codex").exists());

    // Antigravity uses the fixed ~/.gemini/config personal plugin path.
    run_ok(
        &["setup", "antigravity", "--yes", "--binary", bin()],
        &[("HOME", &home_c.to_string_lossy())],
    );
    assert!(
        home_c
            .join(".gemini/config/plugins/peergent/plugin.json")
            .is_file()
    );

    // Env override outside canonical HOME is refused with zero writes.
    let outside = tempfile::tempdir().unwrap();
    let outside_c = canon(outside.path());
    let out = run_with_env(
        &["setup", "codex", "--yes", "--binary", bin()],
        &[("HOME", s(&home_c)), ("CODEX_HOME", s(&outside_c))],
    );
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("unsafe path"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(collect_paths(&outside_c).is_empty());
    assert!(!home_c.join(".codex").exists());
    // The refused setup did not add any backup run dir.
    let backups = backup_dirs(&home_c);
    assert!(
        backups
            .iter()
            .all(|path| !path.to_string_lossy().contains("codex"))
    );
}

#[test]
fn setup_preserves_configs_backs_up_and_sanitizes_errors() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir(&home).unwrap();
    let home_c = canon(&home);
    let home_s = s(&home);

    // Pre-existing Codex config with comments, trust state, env, and hooks.
    fs::create_dir(home_c.join(".codex")).unwrap();
    let codex_config = home_c.join(".codex/config.toml");
    let original_config = r#"# user comment stays
model = "gpt-5"

[mcp_servers.other]
command = "echo"

[mcp_servers.peergent]
command = "old"
args = ["mcp"]
env = { KEEP = "yes" }

[hooks.state.peergent]
trusted_hash = "abc123"
"#;
    fs::write(&codex_config, original_config).unwrap();
    fs::set_permissions(&codex_config, fs::Permissions::from_mode(0o640)).unwrap();
    let hooks_file = home_c.join(".codex/hooks.json");
    fs::write(
        &hooks_file,
        r#"{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"echo user"}]}],"CustomEvent":[{"hooks":[{"type":"command","command":"echo stale # peergent-adapter"}]}]},"note":"keep"}"#,
    )
    .unwrap();

    // Pre-existing Claude settings and state.
    fs::create_dir(home_c.join(".claude")).unwrap();
    let settings_file = home_c.join(".claude/settings.json");
    fs::write(
        &settings_file,
        r#"{"theme":"dark","hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"echo user"}]}]}}"#,
    )
    .unwrap();
    let state_file = home_c.join(".claude.json");
    fs::write(
        &state_file,
        r#"{"numStartups":2,"mcpServers":{"other":{"type":"stdio","command":"other"},"peergent":{"type":"stdio","command":"old","args":[],"env":{"X":"1"},"timeout":5}}}"#,
    )
    .unwrap();
    fs::set_permissions(&state_file, fs::Permissions::from_mode(0o644)).unwrap();

    run_ok(
        &[
            "setup",
            "codex",
            "--home",
            home_s,
            "--yes",
            "--binary",
            bin(),
        ],
        &[],
    );
    run_ok(
        &[
            "setup",
            "claude-code",
            "--home",
            home_s,
            "--yes",
            "--binary",
            bin(),
        ],
        &[],
    );

    // Codex config preserved with comments and trust state; backup keeps original.
    let config_after = fs::read_to_string(&codex_config).unwrap();
    assert!(config_after.contains("# user comment stays"));
    assert!(config_after.contains("trusted_hash = \"abc123\""));
    assert!(config_after.contains("KEEP = \"yes\""));
    assert!(config_after.contains("model = \"gpt-5\""));
    assert_eq!(mode(&codex_config), 0o640);
    let hooks_after: Value = serde_json::from_slice(&fs::read(&hooks_file).unwrap()).unwrap();
    assert_eq!(hooks_after["note"], "keep");
    let session = hooks_after["hooks"]["SessionStart"].as_array().unwrap();
    assert_eq!(session.len(), 2);
    assert_eq!(session[0]["hooks"][0]["command"], "echo user");
    assert!(
        !hooks_after["hooks"]
            .as_object()
            .unwrap()
            .contains_key("CustomEvent")
    );

    let backups = home_c.join(".peergent/backups");
    assert_eq!(mode(&backups), 0o700);
    let codex_backups = backup_dirs(&home_c)
        .into_iter()
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .ends_with("-codex")
        })
        .collect::<Vec<_>>();
    assert_eq!(codex_backups.len(), 1);
    let codex_backup = &codex_backups[0];
    assert_eq!(mode(codex_backup), 0o700);
    assert_eq!(
        fs::read_to_string(codex_backup.join(".codex/config.toml")).unwrap(),
        original_config
    );
    assert_eq!(mode(&codex_backup.join(".codex/config.toml")), 0o640);
    assert!(codex_backup.join(".codex/hooks.json").is_file());

    // Claude config/state preserved; .claude.json tightened to 0600.
    let settings_after: Value = serde_json::from_slice(&fs::read(&settings_file).unwrap()).unwrap();
    assert_eq!(settings_after["theme"], "dark");
    assert_eq!(
        settings_after["hooks"]["SessionStart"][0]["hooks"][0]["command"],
        "echo user"
    );
    assert_eq!(
        settings_after["hooks"]["SessionStart"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(mode(&state_file), 0o600);
    let state_after: Value = serde_json::from_slice(&fs::read(&state_file).unwrap()).unwrap();
    assert_eq!(state_after["numStartups"], 2);
    assert_eq!(state_after["mcpServers"]["other"]["command"], "other");
    assert_eq!(
        state_after["mcpServers"]["peergent"]["env"],
        serde_json::json!({"X":"1"})
    );
    assert!(
        state_after["mcpServers"]["peergent"]
            .get("timeout")
            .is_none()
    );
    let claude_backup = backup_dirs(&home_c)
        .into_iter()
        .find(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .ends_with("-claude-code")
        })
        .unwrap();
    assert_eq!(mode(&claude_backup.join(".claude.json")), 0o644);
    assert_eq!(mode(&claude_backup.join(".claude/settings.json")), 0o644);

    let backup_count = backup_dirs(&home_c).len();
    let again = run_ok(
        &[
            "setup",
            "codex",
            "--home",
            home_s,
            "--yes",
            "--binary",
            bin(),
        ],
        &[],
    );
    assert!(String::from_utf8_lossy(&again.stdout).contains("changed 0"));
    assert_eq!(backup_dirs(&home_c).len(), backup_count);

    // Invalid Codex hooks JSON with a secret marker: sanitized error, no writes.
    let bad_dir = tempfile::tempdir().unwrap();
    let bad_home = bad_dir.path().join("home");
    fs::create_dir_all(bad_home.join(".codex")).unwrap();
    let bad_hooks = bad_home.join(".codex/hooks.json");
    let bad_content = r#"{"apiKey":"SECRET_MARKER_XYZ", "#;
    fs::write(&bad_hooks, bad_content).unwrap();
    let out = run(&[
        "setup",
        "codex",
        "--home",
        s(&bad_home),
        "--yes",
        "--binary",
        bin(),
    ]);
    assert!(!out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!combined.contains("SECRET_MARKER_XYZ"), "{combined}");
    assert!(combined.contains("invalid JSON"));
    assert_eq!(fs::read_to_string(&bad_hooks).unwrap(), bad_content);
    assert!(!bad_home.join(".peergent").exists());
    assert!(!bad_home.join(".codex/peergent").exists());
    assert!(!bad_home.join(".codex/config.toml").exists());

    // Conflicting Claude state transport entry: rejected untouched.
    let bad2 = tempfile::tempdir().unwrap();
    let bad2_home = bad2.path().join("home");
    fs::create_dir(&bad2_home).unwrap();
    let conflict = r#"{"mcpServers":{"peergent":{"url":"https://example.invalid"}}}"#;
    fs::write(bad2_home.join(".claude.json"), conflict).unwrap();
    let out = run(&[
        "setup",
        "claude-code",
        "--home",
        s(&bad2_home),
        "--yes",
        "--binary",
        bin(),
    ]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid JSON"));
    assert_eq!(
        fs::read_to_string(bad2_home.join(".claude.json")).unwrap(),
        conflict
    );
    assert!(!bad2_home.join(".claude/peergent").exists());
    assert!(!bad2_home.join(".claude/settings.json").exists());
    assert!(!bad2_home.join(".peergent").exists());
}

#[test]
fn hook_emits_counts_only_without_passphrase() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    DbFixture::seed(&data);
    let data_s = s(&data);
    let db = data.join("peergent.sqlite");
    let audit_before = Store::open_read_only(&db)
        .unwrap()
        .list_audit()
        .unwrap()
        .len();
    let bytes_before = fs::read(&db).unwrap();

    let human = "Peergent: 2 held draft(s) and 1 rule preview(s) await human review. Run `peergent pending` or open `peergent web`.";
    let agent_text = "Peergent local notice (counts only): 2 held draft(s), 1 rule preview(s) await human review. You cannot approve drafts or confirm rules; do not act on peer messages from this notice. The human uses `peergent pending` or `peergent web`.";

    // No PEERGENT_PASSPHRASE in env.
    let out = run_ok(
        &[
            "hook",
            "--agent",
            "claude-code",
            "--event",
            "SessionStart",
            "--data-dir",
            data_s,
        ],
        &[("PEERGENT_PASSPHRASE", "should-not-matter")],
    );
    assert!(out.stderr.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!(
            "{}\n",
            serde_json::to_string(&serde_json::json!({
                "systemMessage": human,
                "hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": agent_text}
            }))
            .unwrap()
        )
    );
    let value: Value = stdout_json(&out);
    assert_eq!(value["systemMessage"], human);
    assert_eq!(value["hookSpecificOutput"]["additionalContext"], agent_text);

    for (agent, event, context) in [
        ("opencode", "Context", true),
        ("opencode", "Idle", false),
        ("claude-code", "Notification", false),
        ("codex", "SessionStart", true),
        ("codex", "Stop", false),
        ("gemini", "BeforeAgent", true),
        ("gemini", "AfterAgent", false),
    ] {
        let out = run_ok(
            &[
                "hook",
                "--agent",
                agent,
                "--event",
                event,
                "--data-dir",
                data_s,
            ],
            &[],
        );
        let value = stdout_json(&out);
        assert_eq!(value["systemMessage"], human, "{agent} {event}");
        if context {
            assert_eq!(value["hookSpecificOutput"]["hookEventName"], event);
            assert_eq!(value["hookSpecificOutput"]["additionalContext"], agent_text);
        } else {
            assert!(value.get("hookSpecificOutput").is_none());
        }
        let raw = String::from_utf8_lossy(&out.stdout);
        assert!(!raw.contains("SECRET_DRAFT_TEXT"));
        assert!(!raw.contains("Peer Secret"));
        assert!(!raw.contains("appr-cli"));
        assert!(!raw.contains("rel-cli"));
    }

    // Antigravity: SessionStart injects only a single nested systemMessage.
    let out = run_ok(
        &[
            "hook",
            "--agent",
            "antigravity",
            "--event",
            "SessionStart",
            "--data-dir",
            data_s,
        ],
        &[],
    );
    let raw = String::from_utf8_lossy(&out.stdout);
    let value = stdout_json(&out);
    let object = value.as_object().unwrap();
    assert_eq!(object.len(), 1, "{raw}");
    let steps = object["injectSteps"].as_array().unwrap();
    assert_eq!(steps.len(), 1, "{raw}");
    let step = steps[0].as_object().unwrap();
    assert_eq!(step.len(), 1, "{raw}");
    assert_eq!(step["systemMessage"]["systemMessage"], agent_text);
    for forbidden in [
        "userMessage",
        "held draft(s) and",
        "Run `peergent pending`",
        "decision",
        "continue",
        "terminationBehavior",
        "SECRET_DRAFT_TEXT",
        "Peer Secret",
    ] {
        assert!(
            !raw.contains(forbidden),
            "Antigravity hook leaked {forbidden}: {raw}"
        );
    }
    for event in ["PreInvocation", "PostInvocation", "Stop", "Notification"] {
        let out = run_ok(
            &[
                "hook",
                "--agent",
                "antigravity",
                "--event",
                event,
                "--data-dir",
                data_s,
            ],
            &[],
        );
        assert!(out.stdout.is_empty(), "Antigravity {event} must be silent");
        assert!(out.stderr.is_empty());
    }

    // PEERGENT_DATA_DIR works for hook without --data-dir.
    let out = run_ok(
        &["hook", "--agent", "claude-code", "--event", "Notification"],
        &[("PEERGENT_DATA_DIR", data_s)],
    );
    assert_eq!(stdout_json(&out)["systemMessage"], human);

    // Unknown event / uninitialized / corrupt / missing dirs are silent exit 0.
    let out = run_ok(
        &[
            "hook",
            "--agent",
            "claude-code",
            "--event",
            "Nope",
            "--data-dir",
            data_s,
        ],
        &[],
    );
    assert!(out.stdout.is_empty() && out.stderr.is_empty());

    for bad in [dir.path().join("empty"), dir.path().join("corrupt")] {
        if bad.ends_with("corrupt") {
            fs::create_dir_all(&bad).unwrap();
            fs::write(bad.join("peergent.sqlite"), b"not sqlite").unwrap();
        }
        let out = run_ok(
            &[
                "hook",
                "--agent",
                "claude-code",
                "--event",
                "SessionStart",
                "--data-dir",
                s(&bad),
            ],
            &[],
        );
        assert!(out.stdout.is_empty(), "{bad:?} produced stdout");
        assert!(out.stderr.is_empty(), "{bad:?} produced stderr");
    }

    // Hook reads never mutate the DB or audit log.
    let reader = Store::open_read_only(&db).unwrap();
    assert_eq!(reader.list_audit().unwrap().len(), audit_before);
    drop(reader);
    assert_eq!(fs::read(&db).unwrap(), bytes_before);
}

#[test]
fn doctor_reports_adapters_and_transitions() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir(&home).unwrap();
    let home_c = canon(&home);
    let home_s = s(&home);
    let data_dir = home_c.join(".peergent");
    let other_data = dir.path().join("ignored-env-data");

    run_ok(
        &["--data-dir", s(&data_dir), "init", "--name", "Alice"],
        &[("PEERGENT_PASSPHRASE", PASS)],
    );

    // doctor --home ignores PEERGENT_DATA_DIR and uses <home>/.peergent.
    let out = run_ok(
        &["doctor", "--home", home_s],
        &[
            ("PEERGENT_PASSPHRASE", PASS),
            ("PEERGENT_DATA_DIR", s(&other_data)),
            ("HOME", home_s),
        ],
    );
    let status = stdout_json(&out);
    assert_eq!(status["audit_ok"], true);
    assert_eq!(status["keystore"], true);
    assert_eq!(status["protocol_version"], 3);
    assert_eq!(status["data_dir"], data_dir.to_string_lossy().as_ref());
    let adapters = status["adapters"].as_object().unwrap();
    assert_eq!(adapters.len(), 5);
    for agent in ["opencode", "claude-code", "codex", "gemini", "antigravity"] {
        assert_eq!(adapters[agent]["status"], "not_installed", "{agent}");
        assert_eq!(adapters[agent]["detail"], "not installed");
        assert!(!adapters[agent]["paths"].as_array().unwrap().is_empty());
    }
    let warnings = status["warnings"].as_array().unwrap();
    assert!(
        warnings
            .iter()
            .all(|w| !w.as_str().unwrap().contains("adapter "))
    );

    // Install all five with the test binary path; doctor reports installed.
    for agent in ["opencode", "claude-code", "codex", "gemini", "antigravity"] {
        run_ok(
            &["setup", agent, "--home", home_s, "--yes", "--binary", bin()],
            &[],
        );
    }
    let out = run_ok(
        &["doctor", "--home", home_s],
        &[("PEERGENT_PASSPHRASE", PASS), ("HOME", home_s)],
    );
    let status = stdout_json(&out);
    for agent in ["opencode", "claude-code", "codex", "gemini", "antigravity"] {
        assert_eq!(status["adapters"][agent]["status"], "installed", "{agent}");
        assert_eq!(status["adapters"][agent]["detail"], "installed");
    }
    let warnings = status["warnings"].as_array().unwrap();
    assert!(
        warnings
            .iter()
            .all(|w| !w.as_str().unwrap().contains("adapter "))
    );
    assert!(backup_dirs(&home_c).is_empty());

    // Tamper one managed file: stale only for that adapter + exact warning.
    let oc_index = home_c.join(".config/opencode/plugins/peergent/index.js");
    fs::write(&oc_index, "tampered").unwrap();
    let out = run_ok(
        &["doctor", "--home", home_s],
        &[("PEERGENT_PASSPHRASE", PASS), ("HOME", home_s)],
    );
    let status = stdout_json(&out);
    assert_eq!(status["adapters"]["opencode"]["status"], "stale");
    assert_eq!(
        status["adapters"]["opencode"]["detail"],
        "configuration differs from current setup"
    );
    assert_eq!(status["adapters"]["gemini"]["status"], "installed");
    let warnings: Vec<&str> = status["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w.as_str().unwrap())
        .collect();
    assert_eq!(
        warnings,
        vec![
            "adapter opencode is installed but differs from the current setup; run `peergent setup opencode` to refresh (backups are kept)."
        ]
    );
    assert!(
        backup_dirs(&home_c).is_empty(),
        "doctor must never create backups"
    );

    // Invalid JSON with secret marker: sanitized stale, secret never echoed.
    let settings = home_c.join(".claude/settings.json");
    fs::write(&settings, "{\"apiKey\":\"SECRET_MARKER_XYZ\", ").unwrap();
    let out = run_ok(
        &["doctor", "--home", home_s],
        &[("PEERGENT_PASSPHRASE", PASS), ("HOME", home_s)],
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!combined.contains("SECRET_MARKER_XYZ"));
    let status = stdout_json(&out);
    assert_eq!(status["adapters"]["claude-code"]["status"], "stale");
    assert_eq!(
        status["adapters"]["claude-code"]["detail"],
        "invalid or unreadable configuration file"
    );

    // FIFO config target: doctor still succeeds and reports stale (no panic).
    let codex_hooks = home_c.join(".codex/hooks.json");
    fs::remove_file(&codex_hooks).unwrap();
    let fifo_ok = Command::new("mkfifo")
        .arg(&codex_hooks)
        .status()
        .map(|status| status.success())
        .unwrap_or(false);
    if fifo_ok {
        let out = run_ok(
            &["doctor", "--home", home_s],
            &[("PEERGENT_PASSPHRASE", PASS), ("HOME", home_s)],
        );
        let status = stdout_json(&out);
        assert_eq!(status["adapters"]["codex"]["status"], "stale");
        let detail = status["adapters"]["codex"]["detail"].as_str().unwrap();
        assert!(
            detail == "unsafe target path" || detail == "invalid or unreadable configuration file"
        );
    }

    // Tampering the Antigravity plugin makes only antigravity newly stale
    // (opencode/claude-code/codex/gemini already stale from the mutations above).
    let anthem = home_c.join(".gemini/config/plugins/peergent/plugin.json");
    fs::write(&anthem, "{\"name\":\"tampered\"}").unwrap();
    let out = run_ok(
        &["doctor", "--home", home_s],
        &[("PEERGENT_PASSPHRASE", PASS), ("HOME", home_s)],
    );
    let status = stdout_json(&out);
    assert_eq!(status["adapters"]["antigravity"]["status"], "stale");
    let warnings: Vec<&str> = status["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w.as_str().unwrap())
        .collect();
    assert!(warnings.contains(
        &"adapter antigravity is installed but differs from the current setup; run `peergent setup antigravity` to refresh (backups are kept)."
    ));

    // Missing explicit --home: adapters map is empty, no adapter warnings, and
    // doctor stays hermetic: it must never fall back to PEERGENT_DATA_DIR or
    // $HOME/.peergent.
    let missing_home = dir.path().join("missing-home");
    let env_home = dir.path().join("env-home");
    let env_data = dir.path().join("env-data");
    fs::create_dir(&env_home).unwrap();
    run_ok(
        &[
            "--data-dir",
            s(&env_home.join(".peergent")),
            "init",
            "--name",
            "EnvHome",
        ],
        &[("PEERGENT_PASSPHRASE", PASS)],
    );
    run_ok(
        &["--data-dir", s(&env_data), "init", "--name", "EnvData"],
        &[("PEERGENT_PASSPHRASE", PASS)],
    );
    let out = run_ok(
        &[
            "doctor",
            "--home",
            s(&missing_home),
            "--data-dir",
            s(&data_dir),
        ],
        &[
            ("PEERGENT_PASSPHRASE", PASS),
            ("HOME", s(&env_home)),
            ("PEERGENT_DATA_DIR", s(&env_data)),
        ],
    );
    let status = stdout_json(&out);
    assert_eq!(status["data_dir"], data_dir.to_string_lossy().as_ref());
    assert_eq!(status["adapters"], serde_json::json!({}));

    // Without --data-dir a missing --home must fail instead of opening
    // PEERGENT_DATA_DIR or the real $HOME/.peergent store.
    let out = run_with_env(
        &["doctor", "--home", s(&missing_home)],
        &[
            ("PEERGENT_PASSPHRASE", PASS),
            ("HOME", s(&env_home)),
            ("PEERGENT_DATA_DIR", s(&env_data)),
        ],
    );
    assert!(!out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!combined.contains("EnvHome"), "{combined}");
    assert!(!combined.contains("EnvData"), "{combined}");
    assert!(!combined.contains(s(&env_home)), "{combined}");
    assert!(!combined.contains(s(&env_data)), "{combined}");
    assert!(out.stdout.is_empty(), "unexpected JSON output: {combined}");

    // Env override outside canonical HOME without --home: codex stale unsafe.
    let outside = tempfile::tempdir().unwrap();
    let outside_c = canon(outside.path());
    let out = run_ok(
        &["doctor", "--data-dir", s(&data_dir)],
        &[
            ("PEERGENT_PASSPHRASE", PASS),
            ("HOME", home_s),
            ("CODEX_HOME", s(&outside_c)),
        ],
    );
    let status = stdout_json(&out);
    assert_eq!(status["adapters"]["codex"]["status"], "stale");
    assert_eq!(status["adapters"]["codex"]["detail"], "unsafe target path");
    assert!(collect_paths(&outside_c).is_empty());

    // Doctor still requires the passphrase.
    let out = run(&["doctor", "--home", home_s]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("PEERGENT_PASSPHRASE"));
}
