use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use peergent_adapters::{
    AdapterError, Agent, InstallContext, PathOverrides, display_safe_path, resolve_binary,
    resolve_data_dir, resolve_home,
};

fn canon(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap()
}

fn executable(path: &Path) {
    fs::write(path, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn context(home: &Path, explicit: bool, env: PathOverrides) -> InstallContext {
    let bin = home.join("peergent-bin");
    if !bin.exists() {
        executable(&bin);
    }
    InstallContext::new(
        canon(home),
        canon(home).join(".peergent"),
        bin,
        explicit,
        env,
    )
    .unwrap()
}

#[test]
fn agent_cli_names_and_parsing() {
    assert_eq!(Agent::ALL_INSTALLABLE.len(), 5);
    assert_eq!(Agent::ALL_INSTALLABLE[0], Agent::Opencode);
    assert_eq!(Agent::ALL_INSTALLABLE[1], Agent::ClaudeCode);
    assert_eq!(Agent::ALL_INSTALLABLE[2], Agent::Codex);
    assert_eq!(Agent::ALL_INSTALLABLE[3], Agent::Gemini);
    assert_eq!(Agent::ALL_INSTALLABLE[4], Agent::Antigravity);
    let table = [
        (Agent::Opencode, "opencode", "OpenCode"),
        (Agent::ClaudeCode, "claude-code", "Claude Code"),
        (Agent::Codex, "codex", "Codex CLI"),
        (Agent::Gemini, "gemini", "Gemini CLI"),
        (Agent::Antigravity, "antigravity", "Antigravity CLI"),
        (Agent::GenericMcp, "mcp", "Generic MCP"),
    ];
    for (agent, cli, display) in table {
        assert_eq!(Agent::parse_cli(cli), Some(agent));
        assert_eq!(agent.cli_name(), cli);
        assert_eq!(agent.display_name(), display);
        if agent == Agent::GenericMcp {
            assert_eq!(agent.hook_agent_name(), None);
        } else {
            assert_eq!(agent.hook_agent_name(), Some(cli));
        }
    }
    assert_eq!(Agent::parse_cli("unknown"), None);
    assert_eq!(Agent::parse_cli("Claude-Code"), None);
}

#[test]
fn resolve_home_requires_existing_directory() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let missing = root.join("missing");

    let empty_env = PathOverrides::default();
    assert!(matches!(
        resolve_home(Some(&missing), &empty_env),
        Err(AdapterError::MissingHome(_))
    ));

    let file = root.join("file");
    fs::write(&file, "x").unwrap();
    assert!(matches!(
        resolve_home(Some(&file), &empty_env),
        Err(AdapterError::MissingHome(_))
    ));

    let real = root.join("real-home");
    fs::create_dir(&real).unwrap();
    let link = root.join("home-link");
    symlink(&real, &link).unwrap();
    assert_eq!(resolve_home(Some(&link), &empty_env).unwrap(), canon(&real));
    assert_eq!(resolve_home(Some(&real), &empty_env).unwrap(), canon(&real));

    let env = PathOverrides {
        home: Some(link.to_string_lossy().into_owned()),
        ..PathOverrides::default()
    };
    assert_eq!(resolve_home(None, &env).unwrap(), canon(&real));

    assert!(matches!(
        resolve_home(None, &empty_env),
        Err(AdapterError::MissingHome(_))
    ));
}

#[test]
fn resolve_data_dir_precedence() {
    let dir = tempfile::tempdir().unwrap();
    let root = canon(dir.path());
    let home = root.join("home");
    fs::create_dir(&home).unwrap();
    let flag = root.join("flag-data");
    let env_data = root.join("env-data");
    let env_home = root.join("env-home");

    // Flag always wins.
    assert_eq!(
        resolve_data_dir(Some(&home), Some(&flag), Some(&env_data), Some(&env_home)),
        flag
    );
    assert_eq!(
        resolve_data_dir(None, Some(&flag), Some(&env_data), Some(&env_home)),
        flag
    );
    // Explicit home ignores PEERGENT_DATA_DIR and defaults to <home>/.peergent.
    assert_eq!(
        resolve_data_dir(Some(&home), None, Some(&env_data), Some(&env_home)),
        home.join(".peergent")
    );
    // Without explicit home, env data dir wins over HOME default.
    assert_eq!(
        resolve_data_dir(None, None, Some(&env_data), Some(&env_home)),
        env_data
    );
    // Then HOME default.
    assert_eq!(
        resolve_data_dir(None, None, None, Some(&env_home)),
        env_home.join(".peergent")
    );
    // Empty env value is ignored.
    assert_eq!(
        resolve_data_dir(None, None, Some(Path::new("")), Some(&env_home)),
        env_home.join(".peergent")
    );
    // Existing fallback when nothing is set.
    assert_eq!(
        resolve_data_dir(None, None, None, None),
        std::env::current_dir().unwrap().join(".peergent")
    );
    // Relative flag is absolutized against cwd.
    assert_eq!(
        resolve_data_dir(None, Some(Path::new("relative-data")), None, None),
        std::env::current_dir().unwrap().join("relative-data")
    );
}

#[test]
fn harness_paths_explicit_home_layouts_and_ignores_overrides() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir(&home).unwrap();
    let canonical_home = canon(&home);
    let outside = dir.path().join("outside");
    fs::create_dir(&outside).unwrap();
    let env = PathOverrides {
        home: None,
        xdg_config_home: Some(outside.to_string_lossy().into_owned()),
        claude_config_dir: Some(outside.to_string_lossy().into_owned()),
        codex_home: Some(outside.to_string_lossy().into_owned()),
    };
    let ctx = context(&home, true, env);

    let oc = ctx.harness_paths(Agent::Opencode).unwrap();
    assert_eq!(
        oc.managed_dir,
        canonical_home.join(".config/opencode/plugins/peergent")
    );
    assert_eq!(oc.target_paths(), vec![oc.managed_dir.clone()]);

    let claude = ctx.harness_paths(Agent::ClaudeCode).unwrap();
    assert_eq!(claude.managed_dir, canonical_home.join(".claude/peergent"));
    assert_eq!(
        claude.settings_file.as_deref(),
        Some(canonical_home.join(".claude/settings.json").as_path())
    );
    assert_eq!(
        claude.state_file.as_deref(),
        Some(canonical_home.join(".claude.json").as_path())
    );
    assert_eq!(claude.target_paths().len(), 3);

    let codex = ctx.harness_paths(Agent::Codex).unwrap();
    assert_eq!(codex.managed_dir, canonical_home.join(".codex/peergent"));
    assert_eq!(
        codex.hooks_file.as_deref(),
        Some(canonical_home.join(".codex/hooks.json").as_path())
    );
    assert_eq!(
        codex.config_toml.as_deref(),
        Some(canonical_home.join(".codex/config.toml").as_path())
    );
    assert_eq!(codex.target_paths().len(), 3);

    let gemini = ctx.harness_paths(Agent::Gemini).unwrap();
    assert_eq!(
        gemini.managed_dir,
        canonical_home.join(".gemini/extensions/peergent")
    );
    assert_eq!(gemini.target_paths(), vec![gemini.managed_dir.clone()]);

    let antigravity = ctx.harness_paths(Agent::Antigravity).unwrap();
    assert_eq!(
        antigravity.managed_dir,
        canonical_home.join(".gemini/config/plugins/peergent")
    );
    assert_eq!(
        antigravity.target_paths(),
        vec![antigravity.managed_dir.clone()]
    );
    assert!(antigravity.settings_file.is_none());
    assert!(antigravity.state_file.is_none());
    assert!(antigravity.hooks_file.is_none());
    assert!(antigravity.config_toml.is_none());

    assert!(matches!(
        ctx.harness_paths(Agent::GenericMcp),
        Err(AdapterError::UnsupportedAgent(_))
    ));
}

#[test]
fn harness_paths_env_overrides_within_home() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir(&home).unwrap();
    let canonical_home = canon(&home);
    let env = PathOverrides {
        home: None,
        xdg_config_home: Some(canonical_home.join("xdg").to_string_lossy().into_owned()),
        claude_config_dir: Some(
            canonical_home
                .join("claude-cfg")
                .to_string_lossy()
                .into_owned(),
        ),
        codex_home: Some(
            canonical_home
                .join("codex-home")
                .to_string_lossy()
                .into_owned(),
        ),
    };
    let ctx = context(&home, false, env);

    let oc = ctx.harness_paths(Agent::Opencode).unwrap();
    assert_eq!(
        oc.managed_dir,
        canonical_home.join("xdg/opencode/plugins/peergent")
    );

    let claude = ctx.harness_paths(Agent::ClaudeCode).unwrap();
    assert_eq!(
        claude.managed_dir,
        canonical_home.join("claude-cfg/peergent")
    );
    assert_eq!(
        claude.settings_file.as_deref(),
        Some(canonical_home.join("claude-cfg/settings.json").as_path())
    );
    assert_eq!(
        claude.state_file.as_deref(),
        Some(canonical_home.join("claude-cfg/.claude.json").as_path())
    );

    let codex = ctx.harness_paths(Agent::Codex).unwrap();
    assert_eq!(
        codex.managed_dir,
        canonical_home.join("codex-home/peergent")
    );
    assert_eq!(
        codex.hooks_file.as_deref(),
        Some(canonical_home.join("codex-home/hooks.json").as_path())
    );
}

#[test]
fn env_overrides_outside_or_relative_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let outside = dir.path().join("outside");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&outside).unwrap();
    let canonical_home = canon(&home);
    let outside_str = canon(&outside).to_string_lossy().into_owned();
    let bin = home.join("peergent-bin");
    executable(&bin);

    let make = |overrides: PathOverrides| {
        InstallContext::new(
            canon(&home),
            canonical_home.join(".peergent"),
            bin.clone(),
            false,
            overrides,
        )
        .unwrap()
    };

    let ctx = make(PathOverrides {
        xdg_config_home: Some(outside_str.clone()),
        ..PathOverrides::default()
    });
    let err = ctx.harness_paths(Agent::Opencode).unwrap_err();
    assert!(matches!(err, AdapterError::UnsafePath { .. }), "{err:?}");
    assert!(err.to_string().contains("outside"));

    let ctx = make(PathOverrides {
        claude_config_dir: Some(outside_str.clone()),
        ..PathOverrides::default()
    });
    assert!(matches!(
        ctx.harness_paths(Agent::ClaudeCode),
        Err(AdapterError::UnsafePath { .. })
    ));

    let ctx = make(PathOverrides {
        codex_home: Some(outside_str.clone()),
        ..PathOverrides::default()
    });
    assert!(matches!(
        ctx.harness_paths(Agent::Codex),
        Err(AdapterError::UnsafePath { .. })
    ));

    let ctx = make(PathOverrides {
        codex_home: Some("relative-codex".to_string()),
        ..PathOverrides::default()
    });
    assert!(matches!(
        ctx.harness_paths(Agent::Codex),
        Err(AdapterError::UnsafePath { .. })
    ));
}

#[test]
fn symlinked_harness_dirs_inside_allowed_outside_refused() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let outside = dir.path().join("outside");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&outside).unwrap();
    let canonical_home = canon(&home);

    // `~/.codex` symlinked outside home is refused.
    symlink(&outside, home.join(".codex")).unwrap();
    let ctx = context(&home, true, PathOverrides::default());
    assert!(matches!(
        ctx.harness_paths(Agent::Codex),
        Err(AdapterError::UnsafePath { .. })
    ));
    fs::remove_file(home.join(".codex")).unwrap();

    // Symlinked base resolving inside home is allowed and canonicalized.
    let real = home.join("real-codex");
    fs::create_dir(&real).unwrap();
    symlink(&real, home.join(".codex")).unwrap();
    let ctx = context(&home, true, PathOverrides::default());
    let codex = ctx.harness_paths(Agent::Codex).unwrap();
    assert_eq!(
        codex.managed_dir,
        canonical_home.join("real-codex/peergent")
    );
    assert_eq!(
        codex.hooks_file.as_deref(),
        Some(canonical_home.join("real-codex/hooks.json").as_path())
    );
}

#[test]
fn resolve_binary_validates_executable_files() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    assert!(matches!(
        resolve_binary(Some(&root.join("missing"))),
        Err(AdapterError::InvalidBinary(_))
    ));

    let plain = root.join("plain");
    fs::write(&plain, "not executable").unwrap();
    fs::set_permissions(&plain, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        resolve_binary(Some(&plain)),
        Err(AdapterError::InvalidBinary(_))
    ));

    let folder = root.join("folder");
    fs::create_dir(&folder).unwrap();
    assert!(matches!(
        resolve_binary(Some(&folder)),
        Err(AdapterError::InvalidBinary(_))
    ));

    let script = root.join("script");
    executable(&script);
    let link = root.join("script-link");
    symlink(&script, &link).unwrap();
    assert_eq!(resolve_binary(Some(&link)).unwrap(), canon(&script));

    let default = resolve_binary(None).unwrap();
    assert!(default.is_absolute());
    assert!(default.is_file());
    assert_ne!(
        fs::metadata(&default).unwrap().permissions().mode() & 0o111,
        0
    );
}

#[test]
fn display_safe_path_masks_control_characters() {
    let raw = "/tmp/a\nb\rc\td\u{1b}[31m";
    assert_eq!(display_safe_path(Path::new(raw)), "/tmp/a?b?c?d?[31m");
    assert_eq!(display_safe_path(Path::new("/ok/path")), "/ok/path");
}
