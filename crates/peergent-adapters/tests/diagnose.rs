use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use peergent_adapters::diagnose::{AdapterStatusKind, diagnose};
use peergent_adapters::plan::{apply_install, plan_install};
use peergent_adapters::{Agent, InstallContext, PathOverrides};

const NOW: u64 = 1_798_502_400_123;

struct Fixture {
    _dir: tempfile::TempDir,
    home: PathBuf,
    bin: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        fs::create_dir(&home).unwrap();
        let bin = dir.path().join("peergent");
        fs::write(&bin, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        Self {
            _dir: dir,
            home: fs::canonicalize(&home).unwrap(),
            bin: fs::canonicalize(&bin).unwrap(),
        }
    }

    fn ctx(&self) -> InstallContext {
        InstallContext::new(
            self.home.clone(),
            self.home.join(".peergent"),
            self.bin.clone(),
            true,
            PathOverrides::default(),
        )
        .unwrap()
    }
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

fn install_all(ctx: &InstallContext) {
    for agent in Agent::ALL_INSTALLABLE {
        let plan = plan_install(agent, ctx, NOW).unwrap();
        apply_install(&plan, NOW).unwrap();
    }
}

#[test]
fn existing_user_configs_without_peergent_are_not_installed() {
    let fx = Fixture::new();
    let ctx = fx.ctx();
    fs::create_dir(fx.home.join(".claude")).unwrap();
    fs::create_dir(fx.home.join(".codex")).unwrap();
    fs::write(
        fx.home.join(".claude/settings.json"),
        "{\"theme\":\"dark\"}\n",
    )
    .unwrap();
    fs::write(fx.home.join(".claude.json"), "{\"numStartups\":3}\n").unwrap();
    fs::write(
        fx.home.join(".codex/config.toml"),
        "model = \"gpt-5\"\n[mcp_servers.other]\ncommand = \"x\"\n",
    )
    .unwrap();
    fs::write(fx.home.join(".codex/hooks.json"), "{\"hooks\":{}}\n").unwrap();
    fs::create_dir_all(fx.home.join(".gemini/config")).unwrap();
    fs::write(
        fx.home.join(".gemini/config/mcp_config.json"),
        "{\"mcpServers\":{\"other\":{\"command\":\"x\"}}}\n",
    )
    .unwrap();
    for agent in Agent::ALL_INSTALLABLE {
        let diag = diagnose(agent, &ctx, NOW);
        assert_eq!(diag.status, AdapterStatusKind::NotInstalled, "{agent:?}");
        assert_eq!(diag.detail, "not installed");
    }
    // Invalid user config without any Peergent artifact is still not installed.
    fs::write(fx.home.join(".claude/settings.json"), "{broken").unwrap();
    let diag = diagnose(Agent::ClaudeCode, &ctx, NOW);
    assert_eq!(diag.status, AdapterStatusKind::NotInstalled);
    assert_eq!(diag.detail, "not installed");
}

#[test]
fn status_transitions_not_installed_installed_stale() {
    let fx = Fixture::new();
    let ctx = fx.ctx();
    for agent in Agent::ALL_INSTALLABLE {
        let diag = diagnose(agent, &ctx, NOW);
        assert_eq!(diag.status, AdapterStatusKind::NotInstalled, "{agent:?}");
        assert_eq!(diag.detail, "not installed");
        assert!(!diag.paths.is_empty());
        let json = serde_json::to_value(&diag).unwrap();
        assert_eq!(json["status"], "not_installed");
    }
    assert_eq!(
        diagnose(Agent::Codex, &ctx, NOW).paths,
        vec![
            ".codex/peergent".to_string(),
            ".codex/hooks.json".to_string(),
            ".codex/config.toml".to_string()
        ]
    );
    assert_eq!(
        diagnose(Agent::ClaudeCode, &ctx, NOW).paths,
        vec![
            ".claude/peergent".to_string(),
            ".claude/settings.json".to_string(),
            ".claude.json".to_string()
        ]
    );
    assert_eq!(
        diagnose(Agent::Antigravity, &ctx, NOW).paths,
        vec![".gemini/config/plugins/peergent".to_string()]
    );

    install_all(&ctx);
    let before = collect_paths(&fx.home);
    for agent in Agent::ALL_INSTALLABLE {
        let diag = diagnose(agent, &ctx, NOW + 500);
        assert_eq!(diag.status, AdapterStatusKind::Installed, "{agent:?}");
        assert_eq!(diag.detail, "installed");
    }
    assert_eq!(
        collect_paths(&fx.home),
        before,
        "diagnose must be read-only"
    );

    // Tampering a managed file makes only that adapter stale.
    let oc_dir = ctx.harness_paths(Agent::Opencode).unwrap().managed_dir;
    fs::write(oc_dir.join("index.js"), "tampered").unwrap();
    let oc = diagnose(Agent::Opencode, &ctx, NOW);
    assert_eq!(oc.status, AdapterStatusKind::Stale);
    assert_eq!(oc.detail, "configuration differs from current setup");
    assert_eq!(
        diagnose(Agent::Gemini, &ctx, NOW).status,
        AdapterStatusKind::Installed
    );

    // A different binary makes managed-dir adapters stale.
    let other = fx.home.parent().unwrap().join("other-bin");
    fs::write(&other, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&other, fs::Permissions::from_mode(0o755)).unwrap();
    let other = fs::canonicalize(other).unwrap();
    let ctx2 = InstallContext::new(
        fx.home.clone(),
        fx.home.join(".peergent"),
        other,
        true,
        PathOverrides::default(),
    )
    .unwrap();
    assert_eq!(
        diagnose(Agent::ClaudeCode, &ctx2, NOW).status,
        AdapterStatusKind::Stale
    );
    assert_eq!(collect_paths(&fx.home), before, "diagnose must not write");
}

#[test]
fn inline_codex_mcp_config_with_peergent_is_detected_as_installed_artifact() {
    let fx = Fixture::new();
    let ctx = fx.ctx();
    fs::create_dir_all(fx.home.join(".codex")).unwrap();
    fs::write(
        fx.home.join(".codex/config.toml"),
        "mcp_servers = { peergent = { command = \"old\", args = [] } }\n",
    )
    .unwrap();
    // No managed directory yet, but a Peergent inline entry exists: stale, not
    // not_installed (and merge must be able to update inline entries).
    let diag = diagnose(Agent::Codex, &ctx, NOW);
    assert_eq!(diag.status, AdapterStatusKind::Stale, "{diag:?}");
    assert_eq!(diag.detail, "configuration differs from current setup");
}

#[test]
fn invalid_unreadable_and_unsafe_configs_become_sanitized_stale() {
    let fx = Fixture::new();
    let ctx = fx.ctx();
    install_all(&ctx);
    let secret = "SECRET_DIAG_MARKER_ABC";

    // Invalid Codex TOML with a secret marker: stale sanitized, secret absent.
    let codex_config = ctx
        .harness_paths(Agent::Codex)
        .unwrap()
        .config_toml
        .unwrap();
    fs::write(
        &codex_config,
        format!("model = \"{secret}\"\n[mcp_servers.peergent\n"),
    )
    .unwrap();
    let diag = diagnose(Agent::Codex, &ctx, NOW);
    assert_eq!(diag.status, AdapterStatusKind::Stale);
    assert_eq!(diag.detail, "invalid or unreadable configuration file");
    let serialized = serde_json::to_string(&diag).unwrap();
    assert!(!serialized.contains(secret));
    assert!(!diag.detail.contains(secret));

    // Conflicting Claude state entry: stale sanitized, secret absent.
    let state = ctx
        .harness_paths(Agent::ClaudeCode)
        .unwrap()
        .state_file
        .unwrap();
    fs::write(
        &state,
        format!("{{\"mcpServers\":{{\"peergent\":{{\"url\":\"https://{secret}\"}}}}}}"),
    )
    .unwrap();
    let diag = diagnose(Agent::ClaudeCode, &ctx, NOW);
    assert_eq!(diag.status, AdapterStatusKind::Stale);
    assert_eq!(diag.detail, "invalid or unreadable configuration file");
    assert!(!serde_json::to_string(&diag).unwrap().contains(secret));

    // FIFO config target: stale, no panic.
    let fx2 = Fixture::new();
    let ctx2 = fx2.ctx();
    install_all(&ctx2);
    let hooks_file = ctx2
        .harness_paths(Agent::Codex)
        .unwrap()
        .hooks_file
        .unwrap();
    fs::remove_file(&hooks_file).unwrap();
    let fifo_ok = Command::new("mkfifo")
        .arg(&hooks_file)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if fifo_ok {
        let diag = diagnose(Agent::Codex, &ctx2, NOW);
        assert_eq!(diag.status, AdapterStatusKind::Stale);
        assert!(diag.detail.contains("unsafe target path") || diag.detail.contains("invalid"));
    }

    // Env override outside canonical home: stale "unsafe target path".
    let outside = tempfile::tempdir().unwrap();
    let outside_path = fs::canonicalize(outside.path()).unwrap();
    let ctx3 = InstallContext::new(
        fx2.home.clone(),
        fx2.home.join(".peergent"),
        fx2.bin.clone(),
        false,
        PathOverrides {
            codex_home: Some(outside_path.to_string_lossy().into_owned()),
            ..PathOverrides::default()
        },
    )
    .unwrap();
    let diag = diagnose(Agent::Codex, &ctx3, NOW);
    assert_eq!(diag.status, AdapterStatusKind::Stale);
    assert_eq!(diag.detail, "unsafe target path");
}
