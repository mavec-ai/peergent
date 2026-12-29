use std::fs;
use std::os::unix::fs::{FileTypeExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

use peergent_adapters::plan::{PlanAction, apply_install, plan_install};
use peergent_adapters::{Agent, InstallContext, PathOverrides};

const NOW: u64 = 1_798_502_400_123; // 2026-12-29T...Z fixed timestamp for backup names

fn make_executable(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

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
        make_executable(&bin, "#!/bin/sh\nexit 0\n");
        Self {
            _dir: dir,
            home: fs::canonicalize(&home).unwrap(),
            bin: fs::canonicalize(&bin).unwrap(),
        }
    }

    fn ctx(&self, binary: &Path) -> InstallContext {
        InstallContext::new(
            self.home.clone(),
            self.home.join(".peergent"),
            binary.to_path_buf(),
            true,
            PathOverrides::default(),
        )
        .unwrap()
    }

    fn ctx_default(&self) -> InstallContext {
        self.ctx(&self.bin)
    }

    fn other_executable(&self, name: &str) -> PathBuf {
        let path = self.home.parent().unwrap().join(name);
        make_executable(&path, "#!/bin/sh\nexit 1\n");
        fs::canonicalize(path).unwrap()
    }
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
}

fn snapshot_tree(root: &Path) -> Vec<(PathBuf, Option<Vec<u8>>, u32)> {
    fn walk(root: &Path, current: &Path, out: &mut Vec<(PathBuf, Option<Vec<u8>>, u32)>) {
        let mut entries: Vec<_> = fs::read_dir(current)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        entries.sort();
        for path in entries {
            let rel = path.strip_prefix(root).unwrap().to_path_buf();
            let meta = fs::symlink_metadata(&path).unwrap();
            let mode = meta.permissions().mode() & 0o777;
            if meta.file_type().is_dir() {
                out.push((rel, None, mode));
                walk(root, &path, out);
            } else if meta.file_type().is_symlink() {
                let target = fs::read_link(&path).unwrap();
                out.push((
                    rel,
                    Some(target.to_string_lossy().as_bytes().to_vec()),
                    mode,
                ));
            } else {
                out.push((rel, Some(fs::read(&path).unwrap()), mode));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out
}

fn collect_paths(root: &Path) -> Vec<PathBuf> {
    snapshot_tree(root).into_iter().map(|(p, _, _)| p).collect()
}

fn stat_mtime(path: &Path) -> (u64, SystemTime) {
    let meta = fs::metadata(path).unwrap();
    (meta.len(), meta.modified().unwrap())
}

#[test]
fn first_install_layouts_modes_and_no_empty_backup_dirs() {
    for agent in Agent::ALL_INSTALLABLE {
        let fx = Fixture::new();
        let ctx = fx.ctx_default();
        let plan = plan_install(agent, &ctx, NOW).unwrap();
        let expected_entries = match agent {
            Agent::ClaudeCode | Agent::Codex => 3,
            _ => 1,
        };
        assert_eq!(plan.entries.len(), expected_entries, "{agent:?}");
        assert!(plan.has_changes());
        assert_eq!(plan.changed_count(), expected_entries);
        assert_eq!(plan.unchanged_count(), 0);
        for entry in &plan.entries {
            assert_eq!(
                entry.action,
                PlanAction::Create,
                "{agent:?} {}",
                entry.relative.display()
            );
        }

        let report = apply_install(&plan, NOW).unwrap();
        assert_eq!(report.changed, expected_entries);
        assert_eq!(report.unchanged, 0);
        assert_eq!(report.backup_root, None);
        assert!(
            !fx.home.join(".peergent").exists(),
            "fresh install left backup dirs"
        );

        let paths = ctx.harness_paths(agent).unwrap();
        match agent {
            Agent::Opencode => {
                let dir = paths.managed_dir;
                assert_eq!(mode(&dir), 0o755);
                assert_eq!(mode(&dir.join("index.js")), 0o644);
                assert_eq!(mode(&dir.join("mcp-wrapper.sh")), 0o755);
                let js = fs::read_to_string(dir.join("index.js")).unwrap();
                assert!(js.contains("id: \"peergent\""));
                assert!(js.contains(&fx.bin.to_string_lossy().replace('\\', "\\\\")));
                let wrapper = fs::read_to_string(dir.join("mcp-wrapper.sh")).unwrap();
                assert!(wrapper.contains("exec '"));
                assert!(wrapper.contains(" mcp\n"));
            }
            Agent::ClaudeCode => {
                let dir = paths.managed_dir;
                assert_eq!(mode(&dir.join("hook.sh")), 0o755);
                assert_eq!(mode(&dir.join("mcp-wrapper.sh")), 0o755);
                let settings = paths.settings_file.unwrap();
                assert_eq!(mode(&settings), 0o644);
                let value: serde_json::Value =
                    serde_json::from_slice(&fs::read(&settings).unwrap()).unwrap();
                let cmd = value["hooks"]["SessionStart"][0]["hooks"][0]["command"]
                    .as_str()
                    .unwrap();
                assert!(cmd.contains("# peergent-adapter"));
                assert!(cmd.contains(&dir.join("hook.sh").to_string_lossy().to_string()));
                let state = paths.state_file.unwrap();
                assert_eq!(mode(&state), 0o600);
                let state_json: serde_json::Value =
                    serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
                assert_eq!(
                    state_json["mcpServers"]["peergent"]["command"].as_str(),
                    Some(dir.join("mcp-wrapper.sh").to_string_lossy().as_ref())
                );
                assert_eq!(
                    state_json["mcpServers"]["peergent"]["env"],
                    serde_json::json!({})
                );
            }
            Agent::Codex => {
                let dir = paths.managed_dir;
                assert_eq!(mode(&dir.join("hook")), 0o755);
                assert_eq!(mode(&dir.join("mcp-wrapper.sh")), 0o755);
                let hooks_file = paths.hooks_file.unwrap();
                let hooks: serde_json::Value =
                    serde_json::from_slice(&fs::read(&hooks_file).unwrap()).unwrap();
                let cmd = hooks["hooks"]["Stop"][0]["hooks"][0]["command"]
                    .as_str()
                    .unwrap();
                assert!(cmd.contains("# peergent-adapter"));
                assert!(cmd.contains(&dir.join("hook").to_string_lossy().to_string()));
                let config_file = paths.config_toml.unwrap();
                assert_eq!(mode(&config_file), 0o644);
                let _doc: toml_edit::DocumentMut =
                    fs::read_to_string(&config_file).unwrap().parse().unwrap();
                assert!(
                    fs::read_to_string(&config_file)
                        .unwrap()
                        .contains("mcp_servers.peergent")
                );
            }
            Agent::Gemini => {
                let dir = paths.managed_dir;
                assert_eq!(mode(&dir.join("gemini-extension.json")), 0o644);
                assert_eq!(mode(&dir.join("hooks/hooks.json")), 0o644);
                assert_eq!(mode(&dir.join("hook.sh")), 0o755);
                assert_eq!(mode(&dir.join("mcp-wrapper.sh")), 0o755);
                let manifest: serde_json::Value =
                    serde_json::from_slice(&fs::read(dir.join("gemini-extension.json")).unwrap())
                        .unwrap();
                assert_eq!(manifest["name"], "peergent");
                assert_eq!(manifest["version"], env!("CARGO_PKG_VERSION"));
            }
            Agent::Antigravity => {
                let dir = paths.managed_dir;
                assert_eq!(mode(&dir.join("plugin.json")), 0o644);
                assert_eq!(mode(&dir.join("mcp_config.json")), 0o644);
                assert_eq!(mode(&dir.join("hooks.json")), 0o644);
                assert_eq!(mode(&dir.join("scripts/hook.sh")), 0o755);
                assert_eq!(mode(&dir.join("mcp-wrapper.sh")), 0o755);
                let manifest: serde_json::Value =
                    serde_json::from_slice(&fs::read(dir.join("plugin.json")).unwrap()).unwrap();
                assert_eq!(manifest["name"], "peergent");
                assert_eq!(manifest["displayName"], "Peergent");
                assert_eq!(manifest["version"], env!("CARGO_PKG_VERSION"));
                let mcp: serde_json::Value =
                    serde_json::from_slice(&fs::read(dir.join("mcp_config.json")).unwrap())
                        .unwrap();
                assert_eq!(
                    mcp["mcpServers"]["peergent"]["command"].as_str(),
                    Some(dir.join("mcp-wrapper.sh").to_string_lossy().as_ref())
                );
                assert_eq!(mcp["mcpServers"]["peergent"]["args"], serde_json::json!([]));
                let hooks: serde_json::Value =
                    serde_json::from_slice(&fs::read(dir.join("hooks.json")).unwrap()).unwrap();
                let handler = &hooks["peergent"]["SessionStart"][0];
                assert_eq!(handler["type"], "command");
                assert_eq!(
                    handler["command"],
                    "./scripts/hook.sh SessionStart # peergent-adapter"
                );
                assert_eq!(handler["timeout"], 5);
                let launcher = fs::read_to_string(dir.join("scripts/hook.sh")).unwrap();
                assert!(launcher.contains("--agent 'antigravity'"));
                assert!(launcher.contains("unset PEERGENT_PASSPHRASE"));
                let wrapper = fs::read_to_string(dir.join("mcp-wrapper.sh")).unwrap();
                assert!(wrapper.contains("peergent setup antigravity"));
                assert!(!dir.join("gemini-extension.json").exists());
            }
            Agent::GenericMcp => unreachable!(),
        }
        assert!(
            !fx.home.join(".peergent/backups").exists(),
            "fresh install must not leave empty backups"
        );
    }
}

#[test]
fn second_install_is_idempotent_with_no_writes_or_new_backups() {
    for agent in Agent::ALL_INSTALLABLE {
        let fx = Fixture::new();
        let ctx = fx.ctx_default();
        let plan = plan_install(agent, &ctx, NOW).unwrap();
        apply_install(&plan, NOW).unwrap();

        let before_paths = collect_paths(&fx.home);
        let mut mtimes = Vec::new();
        for rel in &before_paths {
            let path = fx.home.join(rel);
            if path.is_file() {
                mtimes.push((rel.clone(), stat_mtime(&path), fs::read(&path).unwrap()));
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(20));

        let second = plan_install(agent, &ctx, NOW + 1000).unwrap();
        assert!(!second.has_changes(), "{agent:?}");
        assert_eq!(second.changed_count(), 0);
        assert!(
            second
                .entries
                .iter()
                .all(|e| e.action == PlanAction::Unchanged)
        );
        let report = apply_install(&second, NOW + 1000).unwrap();
        assert_eq!(report.changed, 0);
        assert_eq!(report.unchanged, second.entries.len());
        assert_eq!(report.backup_root, None);

        assert_eq!(collect_paths(&fx.home), before_paths, "{agent:?}");
        for (rel, mtime, bytes) in mtimes {
            let path = fx.home.join(&rel);
            assert_eq!(fs::read(&path).unwrap(), bytes);
            assert_eq!(
                stat_mtime(&path),
                mtime,
                "mtime changed for {}",
                rel.display()
            );
        }
        assert!(!fx.home.join(".peergent").exists(), "{agent:?}");
    }
}

#[test]
fn binary_change_creates_backup_with_original_bytes_modes_and_0700_dirs() {
    let fx = Fixture::new();
    let ctx = fx.ctx_default();
    // Pre-existing .peergent (non-0700) must still get 0700 backups dirs.
    fs::create_dir(fx.home.join(".peergent")).unwrap();
    fs::set_permissions(fx.home.join(".peergent"), fs::Permissions::from_mode(0o755)).unwrap();

    let install_plan = plan_install(Agent::ClaudeCode, &ctx, NOW).unwrap();
    apply_install(&install_plan, NOW).unwrap();

    let paths = ctx.harness_paths(Agent::ClaudeCode).unwrap();
    let original_managed = snapshot_tree(&paths.managed_dir);
    let other_bin = fx.other_executable("other-peergent");
    let ctx2 = fx.ctx(&other_bin);
    let update_plan = plan_install(Agent::ClaudeCode, &ctx2, NOW).unwrap();
    assert_eq!(update_plan.changed_count(), 1);
    assert_eq!(update_plan.entries[0].action, PlanAction::ReplaceDir);
    assert_eq!(update_plan.entries[1].action, PlanAction::Unchanged);
    assert_eq!(update_plan.entries[2].action, PlanAction::Unchanged);
    let expected_backup = fx
        .home
        .join(".peergent/backups")
        .join("20261229T000000123Z-claude-code");
    assert_eq!(update_plan.backup_root(NOW), expected_backup);

    let report = apply_install(&update_plan, NOW).unwrap();
    assert_eq!(report.changed, 1);
    assert_eq!(report.backup_root, Some(expected_backup.clone()));
    assert_eq!(mode(&fx.home.join(".peergent/backups")), 0o700);
    assert_eq!(mode(&expected_backup), 0o700);
    let backup_managed = expected_backup.join(".claude/peergent");
    assert_eq!(snapshot_tree(&backup_managed), original_managed);
    let updated_js = fs::read_to_string(paths.managed_dir.join("hook.sh")).unwrap();
    assert!(updated_js.contains(&other_bin.to_string_lossy().to_string()));
}

#[test]
fn backup_name_collisions_use_suffixes() {
    let fx = Fixture::new();
    let ctx = fx.ctx_default();
    let plan = plan_install(Agent::Opencode, &ctx, NOW).unwrap();
    let backups = fx.home.join(".peergent/backups");
    fs::create_dir_all(&backups).unwrap();
    let first = plan.backup_root(NOW);
    fs::create_dir(&first).unwrap();
    let second = plan.backup_root(NOW);
    assert_eq!(second, PathBuf::from(format!("{}-1", first.display())));
    fs::create_dir(&second).unwrap();
    let third = plan.backup_root(NOW);
    assert_eq!(third, PathBuf::from(format!("{}-2", first.display())));

    apply_install(&plan, NOW).unwrap();
    assert!(first.is_dir());
    assert!(second.is_dir());
    assert!(!third.exists());
}

#[test]
fn claude_state_mode_is_always_0600_and_backs_up_original_mode() {
    let fx = Fixture::new();
    fs::create_dir(fx.home.join(".claude")).unwrap();
    let state = fx.home.join(".claude.json");
    fs::write(
        &state,
        "{\n  \"numStartups\": 7,\n  \"mcpServers\": {\"peergent\": {\"type\":\"stdio\",\"command\":\"old\",\"args\":[],\"env\":{\"K\":\"V\"}}}\n}\n",
    )
    .unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o644)).unwrap();
    let ctx = fx.ctx_default();
    let plan = plan_install(Agent::ClaudeCode, &ctx, NOW).unwrap();
    let state_entry = plan.entries.iter().find(|e| e.target == state).unwrap();
    assert_eq!(state_entry.action, PlanAction::Update);
    let report = apply_install(&plan, NOW).unwrap();
    assert_eq!(mode(&state), 0o600);
    let value: serde_json::Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
    assert_eq!(value["numStartups"], 7);
    assert_eq!(
        value["mcpServers"]["peergent"]["env"],
        serde_json::json!({"K":"V"})
    );
    let backup_root = report.backup_root.unwrap();
    let backed_up = backup_root.join(".claude.json");
    assert_eq!(mode(&backed_up), 0o644);
    assert!(fs::read_to_string(&backed_up).unwrap().contains("\"old\""));

    // Same content but loose/strict modes still update to exactly 0600.
    for bad_mode in [0o644, 0o400, 0o660] {
        fs::set_permissions(&state, fs::Permissions::from_mode(bad_mode)).unwrap();
        let plan = plan_install(Agent::ClaudeCode, &ctx, NOW + 1).unwrap();
        let entry = plan.entries.iter().find(|e| e.target == state).unwrap();
        assert_eq!(entry.action, PlanAction::Update, "mode {bad_mode:o}");
        let report = apply_install(&plan, NOW + 1).unwrap();
        assert_eq!(mode(&state), 0o600);
        let backup_root = report.backup_root.unwrap();
        assert_eq!(mode(&backup_root.join(".claude.json")), bad_mode);
    }

    // Correct mode and bytes: unchanged.
    let plan = plan_install(Agent::ClaudeCode, &ctx, NOW + 2).unwrap();
    let entry = plan.entries.iter().find(|e| e.target == state).unwrap();
    assert_eq!(entry.action, PlanAction::Unchanged);
}

#[test]
fn managed_dir_drift_causes_replace_dir_with_backup_preserving_extra_files() {
    let fx = Fixture::new();
    let ctx = fx.ctx_default();
    let plan = plan_install(Agent::Opencode, &ctx, NOW).unwrap();
    apply_install(&plan, NOW).unwrap();
    let dir = ctx.harness_paths(Agent::Opencode).unwrap().managed_dir;
    fs::write(dir.join("notes.txt"), "user notes").unwrap();

    let update = plan_install(Agent::Opencode, &ctx, NOW + 5).unwrap();
    assert_eq!(update.entries[0].action, PlanAction::ReplaceDir);
    let report = apply_install(&update, NOW + 5).unwrap();
    let backup_root = report.backup_root.unwrap();
    assert_eq!(
        fs::read_to_string(backup_root.join(".config/opencode/plugins/peergent/notes.txt"))
            .unwrap(),
        "user notes"
    );
    assert!(!dir.join("notes.txt").exists());
    assert!(dir.join("index.js").exists());
}

#[test]
fn leaf_symlink_is_backed_up_not_followed_and_special_targets_rejected() {
    let fx = Fixture::new();
    let outside_dir = tempfile::tempdir().unwrap();
    let outside_file = outside_dir.path().join("outside.json");
    fs::write(&outside_file, "{\"outside\":true}\n").unwrap();
    fs::create_dir(fx.home.join(".claude")).unwrap();
    let settings = fx.home.join(".claude/settings.json");
    symlink(&outside_file, &settings).unwrap();

    let ctx = fx.ctx_default();
    let plan = plan_install(Agent::ClaudeCode, &ctx, NOW).unwrap();
    let entry = plan.entries.iter().find(|e| e.target == settings).unwrap();
    // Symlink is opaque: merged from scratch and replaced, never read through.
    assert_eq!(entry.action, PlanAction::Update);
    let report = apply_install(&plan, NOW).unwrap();
    assert!(
        !fs::symlink_metadata(&settings)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(
        fs::read_to_string(&settings)
            .unwrap()
            .contains("# peergent-adapter")
    );
    assert_eq!(
        fs::read_to_string(&outside_file).unwrap(),
        "{\"outside\":true}\n"
    );
    let backup_link = report.backup_root.unwrap().join(".claude/settings.json");
    assert!(
        fs::symlink_metadata(&backup_link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read_link(&backup_link).unwrap(), outside_file);
}

#[test]
fn fifo_config_target_and_parent_regular_file_are_rejected_without_changes() {
    let fx = Fixture::new();
    let ctx = fx.ctx_default();
    fs::create_dir(fx.home.join(".claude")).unwrap();
    let fifo = fx.home.join(".claude.json");
    let created = Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if created {
        let err = plan_install(Agent::ClaudeCode, &ctx, NOW).unwrap_err();
        assert!(
            matches!(err, peergent_adapters::AdapterError::UnsafePath { .. }),
            "{err:?}"
        );
        assert!(fs::symlink_metadata(&fifo).unwrap().file_type().is_fifo());
        assert!(!fx.home.join(".claude/peergent").exists());
        assert!(!fx.home.join(".peergent").exists());
    }

    let fx2 = Fixture::new();
    fs::write(fx2.home.join(".codex"), "i am a file\n").unwrap();
    let err = plan_install(Agent::Codex, &fx2.ctx_default(), NOW).unwrap_err();
    assert!(
        matches!(err, peergent_adapters::AdapterError::UnsafePath { .. }),
        "{err:?}"
    );
    assert_eq!(
        fs::read_to_string(fx2.home.join(".codex")).unwrap(),
        "i am a file\n"
    );
    assert!(!fx2.home.join(".peergent").exists());
}

#[test]
fn stage_collision_skips_existing_stage_path_without_overwriting() {
    let fx = Fixture::new();
    let parent = fx.home.join(".config/opencode/plugins");
    fs::create_dir_all(&parent).unwrap();
    let pid = std::process::id();
    let preexisting = parent.join(format!(".peergent-stage-{pid}-0"));
    fs::write(&preexisting, "keep me").unwrap();

    let ctx = fx.ctx_default();
    let plan = plan_install(Agent::Opencode, &ctx, NOW).unwrap();
    apply_install(&plan, NOW).unwrap();
    assert_eq!(fs::read_to_string(&preexisting).unwrap(), "keep me");
    assert!(parent.join("peergent/index.js").is_file());
}

#[test]
fn preflight_failures_leave_zero_changes() {
    // Existing `.peergent` is a regular file.
    let fx = Fixture::new();
    fs::write(fx.home.join(".peergent"), "not a dir").unwrap();
    let plan = plan_install(Agent::Opencode, &fx.ctx_default(), NOW).unwrap();
    let err = match apply_install(&plan, NOW) {
        Ok(_) => panic!("apply must fail"),
        Err(err) => err,
    };
    assert!(
        matches!(err, peergent_adapters::AdapterError::UnsafePath { .. }),
        "{err:?}"
    );
    assert_eq!(
        fs::read_to_string(fx.home.join(".peergent")).unwrap(),
        "not a dir"
    );
    assert!(!fx.home.join(".config/opencode/plugins/peergent").exists());
    assert_eq!(collect_paths(&fx.home), vec![PathBuf::from(".peergent")]);

    // Existing `.peergent/backups` is a regular file.
    let fx = Fixture::new();
    fs::create_dir(fx.home.join(".peergent")).unwrap();
    fs::write(fx.home.join(".peergent/backups"), "not a dir").unwrap();
    let plan = plan_install(Agent::Opencode, &fx.ctx_default(), NOW).unwrap();
    let err = match apply_install(&plan, NOW) {
        Ok(_) => panic!("apply must fail"),
        Err(err) => err,
    };
    assert!(
        matches!(err, peergent_adapters::AdapterError::UnsafePath { .. }),
        "{err:?}"
    );
    assert!(!fx.home.join(".config/opencode/plugins/peergent").exists());
    assert_eq!(
        collect_paths(&fx.home),
        vec![
            PathBuf::from(".peergent"),
            PathBuf::from(".peergent/backups")
        ]
    );

    // Read-only target parent (skipped when running as root, where DAC is bypassed).
    let fx = Fixture::new();
    let codex = fx.home.join(".codex");
    fs::create_dir(&codex).unwrap();
    if fs::File::create(codex.join("probe")).is_ok() {
        fs::remove_file(codex.join("probe")).unwrap();
        return;
    }
    fs::set_permissions(&codex, fs::Permissions::from_mode(0o555)).unwrap();
    let plan = plan_install(Agent::Codex, &fx.ctx_default(), NOW).unwrap();
    assert!(apply_install(&plan, NOW).is_err());
    fs::set_permissions(&codex, fs::Permissions::from_mode(0o755)).unwrap();
    let entries: Vec<_> = fs::read_dir(&codex)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert!(
        entries.is_empty(),
        "leftovers in read-only parent: {entries:?}"
    );
    assert!(!fx.home.join(".peergent").exists());
}

#[test]
fn special_permission_bits_are_normalized_or_detected() {
    let fx = Fixture::new();
    let ctx = fx.ctx_default();
    let plan = plan_install(Agent::ClaudeCode, &ctx, NOW).unwrap();
    apply_install(&plan, NOW).unwrap();
    let paths = ctx.harness_paths(Agent::ClaudeCode).unwrap();
    let state = paths.state_file.clone().unwrap();
    // Set a setuid bit on .claude.json; it must not be treated as 0600.
    fs::set_permissions(&state, fs::Permissions::from_mode(0o4600)).unwrap();
    let update = plan_install(Agent::ClaudeCode, &ctx, NOW + 10).unwrap();
    let state_entry = update.entries.iter().find(|e| e.target == state).unwrap();
    assert_eq!(state_entry.action, PlanAction::Update);
    let report = apply_install(&update, NOW + 10).unwrap();
    assert_eq!(mode(&state), 0o600);
    let backup = report.backup_root.unwrap();
    assert_eq!(mode(&backup.join(".claude.json")), 0o4600);

    // Managed-tree files compare full permission bits too.
    let fx2 = Fixture::new();
    let ctx2 = fx2.ctx_default();
    let plan2 = plan_install(Agent::Opencode, &ctx2, NOW).unwrap();
    apply_install(&plan2, NOW).unwrap();
    let dir = ctx2.harness_paths(Agent::Opencode).unwrap().managed_dir;
    let index = dir.join("index.js");
    fs::set_permissions(&index, fs::Permissions::from_mode(0o4644)).unwrap();
    let update2 = plan_install(Agent::Opencode, &ctx2, NOW + 20).unwrap();
    assert_eq!(update2.entries[0].action, PlanAction::ReplaceDir);
    apply_install(&update2, NOW + 20).unwrap();
    assert_eq!(mode(&index), 0o644);
}
