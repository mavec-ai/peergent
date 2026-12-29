use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::error::{AdapterError, MergeError};
use crate::merge::{
    merge_claude_settings, merge_claude_state, merge_codex_config, merge_codex_hooks,
};
use crate::paths::{InstallContext, display_safe_path, resolve_under_home};
use crate::templates::{
    antigravity_hooks_json, antigravity_manifest, antigravity_mcp_config, gemini_hooks_json,
    gemini_manifest, hook_launcher_script, mcp_wrapper_script, opencode_plugin_js,
};
use crate::{Agent, HarnessPaths};
use peergent_core::format_utc_ms;

const STAGE_PREFIX: &str = ".peergent-stage";
const CODEX_INLINE_HOOKS_WARNING: &str = "Codex loads both inline [hooks] in config.toml and hooks.json; review /hooks and consider removing duplicate user hooks";

/// One file to materialize inside a plan entry with its final mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSpec {
    pub bytes: Vec<u8>,
    pub mode: u32,
}

/// Desired state for a single planned target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Desired {
    File(FileSpec),
    /// Managed directory tree: relative file paths and specs.
    Tree(Vec<(PathBuf, FileSpec)>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanAction {
    Create,
    Update,
    ReplaceDir,
    Unchanged,
}

impl PlanAction {
    pub fn label(self) -> &'static str {
        match self {
            PlanAction::Create => "create",
            PlanAction::Update | PlanAction::ReplaceDir => "update",
            PlanAction::Unchanged => "unchanged",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanEntry {
    pub target: PathBuf,
    pub relative: PathBuf,
    pub action: PlanAction,
    pub desired: Desired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallPlan {
    pub agent: Agent,
    pub home: PathBuf,
    pub data_dir: PathBuf,
    pub binary: PathBuf,
    pub entries: Vec<PlanEntry>,
    pub warnings: Vec<String>,
}

impl InstallPlan {
    pub fn changed_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|entry| entry.action != PlanAction::Unchanged)
            .count()
    }

    pub fn unchanged_count(&self) -> usize {
        self.entries.len() - self.changed_count()
    }

    pub fn has_changes(&self) -> bool {
        self.changed_count() > 0
    }

    /// Collision-resolved candidate backup run directory (never created here).
    pub fn backup_root(&self, now_ms: u64) -> PathBuf {
        let backups = self.home.join(".peergent/backups");
        let base = format!("{}-{}", backup_stamp(now_ms), self.agent.cli_name());
        for suffix in 0u32..10_000 {
            let name = if suffix == 0 {
                base.clone()
            } else {
                format!("{base}-{suffix}")
            };
            let candidate = backups.join(name);
            if fs::symlink_metadata(&candidate).is_err() {
                return candidate;
            }
        }
        backups.join(format!("{base}-9999"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyReport {
    pub changed: usize,
    pub unchanged: usize,
    pub backup_root: Option<PathBuf>,
}

fn backup_stamp(now_ms: u64) -> String {
    format_utc_ms(now_ms)
        .chars()
        .filter(|ch| !matches!(ch, '-' | ':' | '.'))
        .collect()
}

fn unsafe_err(path: &Path, detail: &str) -> AdapterError {
    AdapterError::UnsafePath {
        path: display_safe_path(path),
        detail: detail.to_string(),
    }
}

/// Resolve a target's parent under home (following only in-home symlinks) and
/// keep the leaf name opaque so a symlink at the target itself is never
/// followed. Also ensures the nearest existing ancestor of the parent is a
/// directory.
fn resolve_target(home: &Path, target: &Path) -> Result<PathBuf, AdapterError> {
    let parent = target
        .parent()
        .ok_or_else(|| unsafe_err(target, "target has no parent"))?;
    let name = target
        .file_name()
        .ok_or_else(|| unsafe_err(target, "target has no file name"))?;
    let resolved_parent = resolve_under_home(home, parent, "target parent")?;
    ensure_chain_is_dir(&resolved_parent)?;
    Ok(resolved_parent.join(name))
}

fn ensure_chain_is_dir(path: &Path) -> Result<(), AdapterError> {
    let mut current = path.to_path_buf();
    loop {
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_dir() {
                    return Ok(());
                }
                return Err(unsafe_err(path, "target parent is not a directory"));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if !current.pop() {
                    return Err(unsafe_err(path, "no existing directory ancestor"));
                }
            }
            Err(_) => return Err(unsafe_err(path, "target parent is not readable")),
        }
    }
}

fn relative_under_home(home: &Path, target: &Path) -> Result<PathBuf, AdapterError> {
    target
        .strip_prefix(home)
        .map(Path::to_path_buf)
        .map_err(|_| unsafe_err(target, "target resolves outside home"))
}

fn map_merge_error(target: &Path, err: MergeError) -> AdapterError {
    AdapterError::invalid_config(err.kind, target, err.line, err.column)
}

fn expected_dirs(specs: &[(PathBuf, FileSpec)]) -> BTreeSet<PathBuf> {
    let mut dirs = BTreeSet::new();
    for (relative, _) in specs {
        let mut parent = relative.parent();
        while let Some(path) = parent {
            if path.as_os_str().is_empty() {
                break;
            }
            dirs.insert(path.to_path_buf());
            parent = path.parent();
        }
    }
    dirs
}

fn tree_matches(root: &Path, specs: &[(PathBuf, FileSpec)]) -> Result<bool, AdapterError> {
    let expected_files: BTreeMap<&Path, &FileSpec> = specs
        .iter()
        .map(|(path, spec)| (path.as_path(), spec))
        .collect();
    let expected_dirs = expected_dirs(specs);
    let mut actual_dirs = BTreeSet::new();
    let mut seen_files = 0usize;

    fn walk(
        root: &Path,
        current: &Path,
        expected_files: &BTreeMap<&Path, &FileSpec>,
        expected_dirs: &BTreeSet<PathBuf>,
        actual_dirs: &mut BTreeSet<PathBuf>,
        seen_files: &mut usize,
    ) -> Result<bool, AdapterError> {
        let entries = fs::read_dir(current).map_err(|err| {
            AdapterError::Io(format!("cannot read managed directory: {}", err.kind()))
        })?;
        for entry in entries {
            let entry = entry.map_err(|err| {
                AdapterError::Io(format!("cannot read managed entry: {}", err.kind()))
            })?;
            let path = entry.path();
            let relative = path
                .strip_prefix(root)
                .map_err(|_| unsafe_err(&path, "entry outside managed directory"))?
                .to_path_buf();
            let meta = fs::symlink_metadata(&path).map_err(|err| {
                AdapterError::Io(format!("cannot inspect managed entry: {}", err.kind()))
            })?;
            let file_type = meta.file_type();
            if file_type.is_dir() {
                if !expected_dirs.contains(&relative) || !actual_dirs.insert(relative) {
                    return Ok(false);
                }
                if !walk(
                    root,
                    &path,
                    expected_files,
                    expected_dirs,
                    actual_dirs,
                    seen_files,
                )? {
                    return Ok(false);
                }
            } else if file_type.is_file() {
                let Some(spec) = expected_files.get(relative.as_path()) else {
                    return Ok(false);
                };
                if meta.permissions().mode() & 0o7777 != spec.mode {
                    return Ok(false);
                }
                let bytes = fs::read(&path).map_err(|err| {
                    AdapterError::Io(format!("cannot read managed file: {}", err.kind()))
                })?;
                if bytes != spec.bytes {
                    return Ok(false);
                }
                *seen_files += 1;
            } else {
                return Ok(false);
            }
        }
        Ok(true)
    }

    if !walk(
        root,
        root,
        &expected_files,
        &expected_dirs,
        &mut actual_dirs,
        &mut seen_files,
    )? {
        return Ok(false);
    }
    Ok(seen_files == expected_files.len() && actual_dirs == expected_dirs)
}

fn plan_tree_target(
    home: &Path,
    raw_target: &Path,
    specs: Vec<(PathBuf, FileSpec)>,
) -> Result<PlanEntry, AdapterError> {
    let target = resolve_target(home, raw_target)?;
    let relative = relative_under_home(home, &target)?;
    let desired = Desired::Tree(specs);
    let action = match fs::symlink_metadata(&target) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => PlanAction::Create,
        Err(_) => return Err(unsafe_err(&target, "target is not readable")),
        Ok(meta) => {
            let file_type = meta.file_type();
            if file_type.is_dir() {
                if matches!(&desired, Desired::Tree(specs) if tree_matches(&target, specs)?) {
                    PlanAction::Unchanged
                } else {
                    PlanAction::ReplaceDir
                }
            } else if file_type.is_symlink() || file_type.is_file() {
                PlanAction::ReplaceDir
            } else {
                return Err(unsafe_err(&target, "special file at managed target"));
            }
        }
    };
    Ok(PlanEntry {
        target,
        relative,
        action,
        desired,
    })
}

enum MergedTarget {
    ClaudeSettings,
    ClaudeState,
    CodexHooks,
    CodexConfig,
}

fn plan_merged_target(
    home: &Path,
    raw_target: &Path,
    kind: MergedTarget,
    related_command: &Path,
    warnings: &mut Vec<String>,
) -> Result<PlanEntry, AdapterError> {
    let target = resolve_target(home, raw_target)?;
    let relative = relative_under_home(home, &target)?;
    let is_state = matches!(kind, MergedTarget::ClaudeState);
    let error_kind: &'static str = match kind {
        MergedTarget::CodexConfig => "TOML",
        _ => "JSON",
    };

    let (existing, existing_mode, existed_as_regular) = match fs::symlink_metadata(&target) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => (None, None, false),
        Err(_) => return Err(unsafe_err(&target, "target is not readable")),
        Ok(meta) => {
            let file_type = meta.file_type();
            if file_type.is_file() {
                let bytes = fs::read(&target)
                    .map_err(|_| AdapterError::invalid_config(error_kind, &target, None, None))?;
                (Some(bytes), Some(meta.permissions().mode() & 0o7777), true)
            } else if file_type.is_symlink() {
                // Leaf symlink is opaque: never read through it.
                (None, None, false)
            } else if file_type.is_dir() {
                return Err(unsafe_err(
                    &target,
                    "target is a directory where a file is expected",
                ));
            } else {
                return Err(unsafe_err(&target, "special file at config target"));
            }
        }
    };

    let merged = match kind {
        MergedTarget::ClaudeSettings => merge_claude_settings(existing.as_deref(), related_command)
            .map_err(|err| map_merge_error(&target, err))?,
        MergedTarget::ClaudeState => merge_claude_state(existing.as_deref(), related_command)
            .map_err(|err| map_merge_error(&target, err))?,
        MergedTarget::CodexHooks => merge_codex_hooks(existing.as_deref(), related_command)
            .map_err(|err| map_merge_error(&target, err))?,
        MergedTarget::CodexConfig => {
            let merged = merge_codex_config(existing.as_deref(), related_command)
                .map_err(|err| map_merge_error(&target, err))?;
            if merged.inline_hooks_present {
                warnings.push(CODEX_INLINE_HOOKS_WARNING.to_string());
            }
            merged.bytes
        }
    };

    let mode = if is_state {
        0o600
    } else {
        existing_mode.unwrap_or(0o644)
    };
    let action = if existed_as_regular && existing.as_deref() == Some(merged.as_slice()) {
        if is_state && existing_mode != Some(0o600) {
            PlanAction::Update
        } else {
            PlanAction::Unchanged
        }
    } else if existed_as_regular {
        PlanAction::Update
    } else if fs::symlink_metadata(&target).is_ok() {
        // Existing leaf symlink replaced by a real file.
        PlanAction::Update
    } else {
        PlanAction::Create
    };
    Ok(PlanEntry {
        target,
        relative,
        action,
        desired: Desired::File(FileSpec {
            bytes: merged,
            mode,
        }),
    })
}

fn managed_specs(
    agent: Agent,
    paths: &HarnessPaths,
    ctx: &InstallContext,
) -> Vec<(PathBuf, FileSpec)> {
    let binary = &ctx.binary;
    let data_dir = &ctx.data_dir;
    let text = |content: String, mode: u32| FileSpec {
        bytes: content.into_bytes(),
        mode,
    };
    match agent {
        Agent::Opencode => vec![
            (
                PathBuf::from("index.js"),
                text(opencode_plugin_js(binary, data_dir), 0o644),
            ),
            (
                PathBuf::from("mcp-wrapper.sh"),
                text(mcp_wrapper_script(Agent::Opencode, binary, data_dir), 0o755),
            ),
        ],
        Agent::ClaudeCode => vec![
            (
                PathBuf::from("hook.sh"),
                text(
                    hook_launcher_script(Agent::ClaudeCode, binary, data_dir),
                    0o755,
                ),
            ),
            (
                PathBuf::from("mcp-wrapper.sh"),
                text(
                    mcp_wrapper_script(Agent::ClaudeCode, binary, data_dir),
                    0o755,
                ),
            ),
        ],
        Agent::Codex => vec![
            (
                PathBuf::from("hook"),
                text(hook_launcher_script(Agent::Codex, binary, data_dir), 0o755),
            ),
            (
                PathBuf::from("mcp-wrapper.sh"),
                text(mcp_wrapper_script(Agent::Codex, binary, data_dir), 0o755),
            ),
        ],
        Agent::Gemini => vec![
            (
                PathBuf::from("gemini-extension.json"),
                text(gemini_manifest(env!("CARGO_PKG_VERSION")), 0o644),
            ),
            (
                PathBuf::from("hooks/hooks.json"),
                text(gemini_hooks_json(), 0o644),
            ),
            (
                PathBuf::from("hook.sh"),
                text(hook_launcher_script(Agent::Gemini, binary, data_dir), 0o755),
            ),
            (
                PathBuf::from("mcp-wrapper.sh"),
                text(mcp_wrapper_script(Agent::Gemini, binary, data_dir), 0o755),
            ),
        ],
        Agent::Antigravity => vec![
            (
                PathBuf::from("plugin.json"),
                text(antigravity_manifest(env!("CARGO_PKG_VERSION")), 0o644),
            ),
            (
                PathBuf::from("mcp_config.json"),
                text(
                    antigravity_mcp_config(&paths.managed_dir.join("mcp-wrapper.sh")),
                    0o644,
                ),
            ),
            (
                PathBuf::from("hooks.json"),
                text(antigravity_hooks_json(), 0o644),
            ),
            (
                PathBuf::from("scripts/hook.sh"),
                text(
                    hook_launcher_script(Agent::Antigravity, binary, data_dir),
                    0o755,
                ),
            ),
            (
                PathBuf::from("mcp-wrapper.sh"),
                text(
                    mcp_wrapper_script(Agent::Antigravity, binary, data_dir),
                    0o755,
                ),
            ),
        ],
        Agent::GenericMcp => Vec::new(),
    }
}

/// Compute the desired install plan for `agent` without touching the filesystem.
pub fn plan_install(
    agent: Agent,
    ctx: &InstallContext,
    _now_ms: u64,
) -> Result<InstallPlan, AdapterError> {
    if agent == Agent::GenericMcp {
        return Err(AdapterError::UnsupportedAgent(
            Agent::GenericMcp.cli_name().to_string(),
        ));
    }
    let paths = ctx.harness_paths(agent)?;
    let mut entries = Vec::new();
    let mut warnings = Vec::new();
    match agent {
        Agent::Opencode | Agent::Gemini | Agent::Antigravity => {
            entries.push(plan_tree_target(
                &ctx.home,
                &paths.managed_dir,
                managed_specs(agent, &paths, ctx),
            )?);
        }
        Agent::ClaudeCode => {
            entries.push(plan_tree_target(
                &ctx.home,
                &paths.managed_dir,
                managed_specs(agent, &paths, ctx),
            )?);
            let settings = paths
                .settings_file
                .clone()
                .ok_or_else(|| unsafe_err(&paths.managed_dir, "missing settings path"))?;
            let state = paths
                .state_file
                .clone()
                .ok_or_else(|| unsafe_err(&paths.managed_dir, "missing state path"))?;
            entries.push(plan_merged_target(
                &ctx.home,
                &settings,
                MergedTarget::ClaudeSettings,
                &paths.managed_dir.join("hook.sh"),
                &mut warnings,
            )?);
            entries.push(plan_merged_target(
                &ctx.home,
                &state,
                MergedTarget::ClaudeState,
                &paths.managed_dir.join("mcp-wrapper.sh"),
                &mut warnings,
            )?);
        }
        Agent::Codex => {
            entries.push(plan_tree_target(
                &ctx.home,
                &paths.managed_dir,
                managed_specs(agent, &paths, ctx),
            )?);
            let codex_base = paths
                .hooks_file
                .as_ref()
                .and_then(|path| path.parent())
                .ok_or_else(|| unsafe_err(&paths.managed_dir, "missing codex base"))?;
            let hooks = paths
                .hooks_file
                .clone()
                .ok_or_else(|| unsafe_err(codex_base, "missing hooks path"))?;
            let config = paths
                .config_toml
                .clone()
                .ok_or_else(|| unsafe_err(codex_base, "missing config path"))?;
            entries.push(plan_merged_target(
                &ctx.home,
                &hooks,
                MergedTarget::CodexHooks,
                &paths.managed_dir.join("hook"),
                &mut warnings,
            )?);
            entries.push(plan_merged_target(
                &ctx.home,
                &config,
                MergedTarget::CodexConfig,
                &paths.managed_dir.join("mcp-wrapper.sh"),
                &mut warnings,
            )?);
        }
        Agent::GenericMcp => unreachable!(),
    }
    Ok(InstallPlan {
        agent,
        home: ctx.home.clone(),
        data_dir: ctx.data_dir.clone(),
        binary: ctx.binary.clone(),
        entries,
        warnings,
    })
}

fn cleanup_paths(paths: &[PathBuf]) {
    for path in paths.iter().rev() {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_dir() => {
                let _ = fs::remove_dir_all(path);
            }
            Ok(_) => {
                let _ = fs::remove_file(path);
            }
            Err(_) => {}
        }
    }
}

fn remove_empty_dirs(dirs: &[PathBuf]) {
    for dir in dirs.iter().rev() {
        let _ = fs::remove_dir(dir);
    }
}

fn ensure_dir_chain_tracked(
    path: &Path,
    mode: u32,
    created: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let mut missing = Vec::new();
    let mut current = path.to_path_buf();
    loop {
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if !meta.file_type().is_dir() {
                    return Err(format!(
                        "{} is not a directory",
                        display_safe_path(&current)
                    ));
                }
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = current.file_name() else {
                    return Err("cannot resolve directory ancestor".to_string());
                };
                missing.push(name.to_os_string());
                if !current.pop() {
                    return Err("cannot resolve directory ancestor".to_string());
                }
            }
            Err(_) => {
                return Err(format!("cannot inspect {}", display_safe_path(&current)));
            }
        }
    }
    let mut built = current;
    for name in missing.iter().rev() {
        built.push(name);
        match fs::DirBuilder::new().mode(mode).create(&built) {
            Ok(()) => {
                let _ = fs::set_permissions(&built, fs::Permissions::from_mode(mode));
                created.push(built.clone());
            }
            Err(err) => {
                return Err(format!(
                    "cannot create directory {}: {}",
                    display_safe_path(&built),
                    err.kind()
                ));
            }
        }
    }
    Ok(())
}

fn write_staged_file(path: &Path, spec: &FileSpec) -> Result<(), String> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(spec.mode)
        .open(path)
        .map_err(|err| format!("cannot create staged file: {}", err.kind()))?;
    let write_result = file.write_all(&spec.bytes).map(|()| {
        let _ = file.sync_all();
    });
    drop(file);
    write_result.map_err(|err| format!("cannot write staged file: {}", err.kind()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(spec.mode))
        .map_err(|err| format!("cannot set staged file mode: {}", err.kind()))?;
    Ok(())
}

fn allocate_stage_file(parent: &Path, spec: &FileSpec) -> Result<PathBuf, AdapterError> {
    for index in 0u32..10_000 {
        let candidate = parent.join(format!("{STAGE_PREFIX}-{}-{index}", std::process::id()));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(spec.mode)
            .open(&candidate)
        {
            Ok(mut file) => {
                let write_result = file.write_all(&spec.bytes).map(|()| {
                    let _ = file.sync_all();
                });
                drop(file);
                let outcome = write_result
                    .map_err(|err| {
                        AdapterError::StageFailed(format!(
                            "cannot write staged file: {}",
                            err.kind()
                        ))
                    })
                    .and_then(|()| {
                        fs::set_permissions(&candidate, fs::Permissions::from_mode(spec.mode))
                            .map_err(|err| {
                                AdapterError::StageFailed(format!(
                                    "cannot set staged file mode: {}",
                                    err.kind()
                                ))
                            })
                    });
                match outcome {
                    Ok(()) => return Ok(candidate),
                    Err(err) => {
                        let _ = fs::remove_file(&candidate);
                        return Err(err);
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(AdapterError::StageFailed(format!(
                    "cannot create staged file in {}: {}",
                    display_safe_path(parent),
                    err.kind()
                )));
            }
        }
    }
    Err(AdapterError::StageFailed(
        "stage path allocation exhausted".to_string(),
    ))
}

fn ensure_stage_subdirs(stage_root: &Path, dir: &Path) -> Result<(), AdapterError> {
    let relative = dir
        .strip_prefix(stage_root)
        .map_err(|_| AdapterError::StageFailed("stage directory escaped".to_string()))?;
    let mut current = stage_root.to_path_buf();
    for component in relative.components() {
        current.push(component.as_os_str());
        match fs::DirBuilder::new().mode(0o755).create(&current) {
            Ok(()) => {
                let _ = fs::set_permissions(&current, fs::Permissions::from_mode(0o755));
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(AdapterError::StageFailed(format!(
                    "cannot create staged directory: {}",
                    err.kind()
                )));
            }
        }
    }
    Ok(())
}

fn allocate_stage_tree(
    parent: &Path,
    specs: &[(PathBuf, FileSpec)],
) -> Result<PathBuf, AdapterError> {
    for index in 0u32..10_000 {
        let candidate = parent.join(format!("{STAGE_PREFIX}-{}-{index}", std::process::id()));
        match fs::DirBuilder::new().mode(0o755).create(&candidate) {
            Ok(()) => {
                let _ = fs::set_permissions(&candidate, fs::Permissions::from_mode(0o755));
                let mut failure: Option<AdapterError> = None;
                for (relative, spec) in specs {
                    let file_path = candidate.join(relative);
                    if let Some(dir) = file_path.parent()
                        && let Err(err) = ensure_stage_subdirs(&candidate, dir)
                    {
                        failure = Some(err);
                        break;
                    }
                    let write_result =
                        write_staged_file(&file_path, spec).map_err(AdapterError::StageFailed);
                    if let Err(err) = write_result {
                        failure = Some(err);
                        break;
                    }
                }
                if let Some(err) = failure {
                    let _ = fs::remove_dir_all(&candidate);
                    return Err(err);
                }
                return Ok(candidate);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(AdapterError::StageFailed(format!(
                    "cannot create staged directory in {}: {}",
                    display_safe_path(parent),
                    err.kind()
                )));
            }
        }
    }
    Err(AdapterError::StageFailed(
        "stage path allocation exhausted".to_string(),
    ))
}

/// Apply a plan using a two-phase stage/backup/commit/rollback sequence.
pub fn apply_install(plan: &InstallPlan, now_ms: u64) -> Result<ApplyReport, AdapterError> {
    let mut no_fault = |_event: &str| Ok(());
    apply_install_with(plan, now_ms, &mut no_fault)
}

struct CommittedStep {
    target: PathBuf,
    relative: PathBuf,
    backup: Option<PathBuf>,
    new_placed: bool,
    is_dir: bool,
}

fn apply_install_with(
    plan: &InstallPlan,
    now_ms: u64,
    fault: &mut dyn FnMut(&str) -> Result<(), AdapterError>,
) -> Result<ApplyReport, AdapterError> {
    let changed: Vec<&PlanEntry> = plan
        .entries
        .iter()
        .filter(|entry| entry.action != PlanAction::Unchanged)
        .collect();
    let unchanged = plan.entries.len() - changed.len();
    if changed.is_empty() {
        return Ok(ApplyReport {
            changed: 0,
            unchanged,
            backup_root: None,
        });
    }

    // Preflight: containment and directory-type checks before any write.
    let mut targets: Vec<(PathBuf, &PlanEntry)> = Vec::new();
    for entry in &changed {
        let resolved = resolve_target(&plan.home, &entry.target)?;
        targets.push((resolved, entry));
    }
    let backups_root_raw = plan.home.join(".peergent/backups");
    let backups_root = resolve_under_home(&plan.home, &backups_root_raw, "backups directory")?;
    ensure_chain_is_dir(&backups_root)?;

    let mut created_stage: Vec<PathBuf> = Vec::new();
    let mut created_dirs: Vec<PathBuf> = Vec::new();
    let mut created_backup_dirs: Vec<PathBuf> = Vec::new();

    let cleanup_before_commit =
        |created_stage: &[PathBuf], created_dirs: &[PathBuf], created_backup_dirs: &[PathBuf]| {
            cleanup_paths(created_stage);
            remove_empty_dirs(created_backup_dirs);
            remove_empty_dirs(created_dirs);
        };

    // Phase 1: stage every changed target in its parent directory.
    let mut staged: Vec<(PathBuf, PathBuf, &PlanEntry)> = Vec::new();
    for (target, entry) in &targets {
        let Some(parent) = target.parent() else {
            cleanup_before_commit(&created_stage, &created_dirs, &created_backup_dirs);
            return Err(unsafe_err(target, "target has no parent"));
        };
        if let Err(detail) = ensure_dir_chain_tracked(parent, 0o755, &mut created_dirs) {
            cleanup_before_commit(&created_stage, &created_dirs, &created_backup_dirs);
            return Err(AdapterError::StageFailed(detail));
        }
        let stage_result = match &entry.desired {
            Desired::File(spec) => allocate_stage_file(parent, spec),
            Desired::Tree(specs) => {
                let mut sorted = specs.clone();
                sorted.sort_by(|left, right| left.0.cmp(&right.0));
                allocate_stage_tree(parent, &sorted)
            }
        };
        match stage_result {
            Ok(stage) => {
                created_stage.push(stage.clone());
                staged.push((stage, target.clone(), entry));
            }
            Err(err) => {
                cleanup_before_commit(&created_stage, &created_dirs, &created_backup_dirs);
                return Err(err);
            }
        }
    }

    // Phase 2: create backups/ and the run dir (0700), then commit each entry.
    if let Err(detail) = ensure_dir_chain_tracked(&backups_root, 0o700, &mut created_backup_dirs) {
        cleanup_before_commit(&created_stage, &created_dirs, &created_backup_dirs);
        return Err(AdapterError::CommitFailed(detail));
    }
    if let Err(err) = fs::set_permissions(&backups_root, fs::Permissions::from_mode(0o700)) {
        cleanup_before_commit(&created_stage, &created_dirs, &created_backup_dirs);
        return Err(AdapterError::CommitFailed(format!(
            "cannot set backups directory permissions: {}",
            err.kind()
        )));
    }
    let base_name = format!("{}-{}", backup_stamp(now_ms), plan.agent.cli_name());
    let mut run_dir: Option<PathBuf> = None;
    for suffix in 0u32..10_000 {
        let name = if suffix == 0 {
            base_name.clone()
        } else {
            format!("{base_name}-{suffix}")
        };
        let candidate = backups_root.join(name);
        match fs::DirBuilder::new().mode(0o700).create(&candidate) {
            Ok(()) => {
                let _ = fs::set_permissions(&candidate, fs::Permissions::from_mode(0o700));
                run_dir = Some(candidate);
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                cleanup_before_commit(&created_stage, &created_dirs, &created_backup_dirs);
                return Err(AdapterError::CommitFailed(format!(
                    "cannot create backup directory: {}",
                    err.kind()
                )));
            }
        }
    }
    let Some(run_dir) = run_dir else {
        cleanup_before_commit(&created_stage, &created_dirs, &created_backup_dirs);
        return Err(AdapterError::CommitFailed(
            "backup directory name allocation exhausted".to_string(),
        ));
    };
    created_backup_dirs.push(run_dir.clone());
    if let Err(err) = fault("backup_dir_created") {
        cleanup_before_commit(&created_stage, &created_dirs, &created_backup_dirs);
        return Err(err);
    }

    let mut committed: Vec<CommittedStep> = Vec::new();
    let mut failure: Option<AdapterError> = None;
    for (index, (stage, target, entry)) in staged.iter().enumerate() {
        let is_dir = matches!(entry.desired, Desired::Tree(_));
        let target_exists = match fs::symlink_metadata(target) {
            Ok(_) => true,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => {
                failure = Some(AdapterError::CommitFailed(format!(
                    "cannot inspect target: {}",
                    err.kind()
                )));
                break;
            }
        };
        let mut step = CommittedStep {
            target: target.clone(),
            relative: entry.relative.clone(),
            backup: None,
            new_placed: false,
            is_dir,
        };
        if target_exists {
            let backup_dest = run_dir.join(&entry.relative);
            if let Some(backup_parent) = backup_dest.parent() {
                let mut ignored = Vec::new();
                if let Err(detail) = ensure_dir_chain_tracked(backup_parent, 0o700, &mut ignored) {
                    failure = Some(AdapterError::CommitFailed(detail));
                    break;
                }
            }
            if let Err(err) = fs::rename(target, &backup_dest) {
                failure = Some(AdapterError::CommitFailed(format!(
                    "cannot back up {}: {}",
                    display_safe_path(&entry.relative),
                    err.kind()
                )));
                break;
            }
            step.backup = Some(backup_dest);
        }
        committed.push(step);
        if let Err(err) = fs::rename(stage, target) {
            failure = Some(AdapterError::CommitFailed(format!(
                "cannot install {}: {}",
                display_safe_path(&entry.relative),
                err.kind()
            )));
            break;
        }
        if let Some(last) = committed.last_mut() {
            last.new_placed = true;
        }
        if let Err(err) = fault(&format!("after_commit_step:{index}")) {
            failure = Some(err);
            break;
        }
    }

    if let Some(err) = failure {
        let mut restored: Vec<String> = Vec::new();
        let mut rollback_failure: Option<(usize, String)> = None;
        for step_index in (0..committed.len()).rev() {
            if let Err(hook_err) = fault(&format!("during_rollback_restore:{step_index}")) {
                rollback_failure = Some((step_index, hook_err.to_string()));
                break;
            }
            let step = &committed[step_index];
            let mut step_error: Option<String> = None;
            if step.new_placed {
                let remove_result = if step.is_dir {
                    fs::remove_dir_all(&step.target)
                } else {
                    fs::remove_file(&step.target)
                };
                if let Err(remove_err) = remove_result {
                    step_error = Some(format!(
                        "cannot remove new target {}: {}",
                        display_safe_path(&step.relative),
                        remove_err.kind()
                    ));
                }
            }
            if step_error.is_none()
                && let Some(backup) = &step.backup
                && let Err(rename_err) = fs::rename(backup, &step.target)
            {
                step_error = Some(format!(
                    "cannot restore backup for {}: {}",
                    display_safe_path(&step.relative),
                    rename_err.kind()
                ));
            }
            if let Some(detail) = step_error {
                rollback_failure = Some((step_index, detail));
                break;
            }
            restored.push(display_safe_path(&step.relative));
        }
        if let Some((failed_index, detail)) = rollback_failure {
            // Stop mutating; keep backup root intact for manual restore.
            let mut remaining = Vec::new();
            for step in committed.iter().take(failed_index + 1) {
                match &step.backup {
                    Some(backup) => remaining.push(format!(
                        "{} (backup: {})",
                        display_safe_path(&step.relative),
                        display_safe_path(backup)
                    )),
                    None => remaining.push(format!(
                        "{} (no original existed; new target may remain)",
                        display_safe_path(&step.relative)
                    )),
                }
            }
            return Err(AdapterError::RollbackFailed {
                backup_root: display_safe_path(&run_dir),
                remaining_in_backup: remaining.join("; "),
                restored: restored.join("; "),
                detail,
            });
        }
        // Rollback succeeded: clean stages and newly created backup dirs.
        cleanup_paths(&created_stage);
        let _ = fs::remove_dir_all(&run_dir);
        remove_empty_dirs(&created_backup_dirs);
        remove_empty_dirs(&created_dirs);
        return Err(err);
    }

    let had_backups = committed.iter().any(|step| step.backup.is_some());
    if had_backups {
        Ok(ApplyReport {
            changed: staged.len(),
            unchanged,
            backup_root: Some(run_dir),
        })
    } else {
        // No pre-existing target needed backing up: do not leave empty dirs.
        let _ = fs::remove_dir_all(&run_dir);
        remove_empty_dirs(&created_backup_dirs);
        Ok(ApplyReport {
            changed: staged.len(),
            unchanged,
            backup_root: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HarnessPaths;
    use crate::paths::PathOverrides;

    const NOW: u64 = 1_798_502_400_123;

    struct UnitFixture {
        _dir: tempfile::TempDir,
        home: PathBuf,
        ctx: InstallContext,
    }

    impl UnitFixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let home = dir.path().join("home");
            fs::create_dir(&home).unwrap();
            let home = fs::canonicalize(&home).unwrap();
            let bin = dir.path().join("peergent");
            fs::write(&bin, "#!/bin/sh\nexit 0\n").unwrap();
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
            let ctx = InstallContext::new(
                home.clone(),
                home.join(".peergent"),
                fs::canonicalize(&bin).unwrap(),
                true,
                PathOverrides::default(),
            )
            .unwrap();
            Self {
                _dir: dir,
                home,
                ctx,
            }
        }

        fn paths(&self, agent: Agent) -> HarnessPaths {
            self.ctx.harness_paths(agent).unwrap()
        }
    }

    fn seed_claude_targets(fx: &UnitFixture) -> HarnessPaths {
        let paths = fx.paths(Agent::ClaudeCode);
        fs::create_dir_all(paths.managed_dir.join("nested")).unwrap();
        fs::write(paths.managed_dir.join("old.txt"), "old-managed").unwrap();
        fs::write(paths.managed_dir.join("nested/old2.txt"), "old-nested").unwrap();
        fs::set_permissions(
            paths.managed_dir.join("nested/old2.txt"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let settings = paths.settings_file.clone().unwrap();
        fs::write(&settings, "{\"theme\":\"old\"}\n").unwrap();
        fs::set_permissions(&settings, fs::Permissions::from_mode(0o640)).unwrap();
        let state = paths.state_file.clone().unwrap();
        fs::write(&state, "{\"numStartups\":1}\n").unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o600)).unwrap();
        paths
    }

    fn snapshot(path: &Path) -> (u32, Vec<u8>) {
        let meta = fs::symlink_metadata(path).unwrap();
        let bytes = if meta.file_type().is_dir() {
            let mut entries: Vec<_> = fs::read_dir(path)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect();
            entries.sort();
            let names: Vec<String> = entries
                .iter()
                .map(|entry| entry.file_name().unwrap().to_string_lossy().into_owned())
                .collect();
            names.join("\n").into_bytes()
        } else {
            fs::read(path).unwrap()
        };
        (meta.permissions().mode() & 0o7777, bytes)
    }

    fn find_stage_leftovers(root: &Path) -> Vec<PathBuf> {
        let mut found = Vec::new();
        fn walk(current: &Path, found: &mut Vec<PathBuf>) {
            let Ok(entries) = fs::read_dir(current) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(STAGE_PREFIX)
                {
                    found.push(path.clone());
                }
                if fs::symlink_metadata(&path)
                    .map(|meta| meta.file_type().is_dir())
                    .unwrap_or(false)
                {
                    walk(&path, found);
                }
            }
        }
        walk(root, &mut found);
        found
    }

    #[test]
    fn commit_failure_rolls_back_committed_targets_and_removes_new_dirs() {
        let fx = UnitFixture::new();
        let paths = seed_claude_targets(&fx);
        let settings = paths.settings_file.clone().unwrap();
        let state = paths.state_file.clone().unwrap();
        let before = (
            snapshot(&paths.managed_dir),
            snapshot(&settings),
            snapshot(&state),
        );
        let plan = plan_install(Agent::ClaudeCode, &fx.ctx, NOW).unwrap();
        assert_eq!(plan.changed_count(), 3);

        let mut fault = |event: &str| {
            if event == "after_commit_step:0" {
                Err(AdapterError::CommitFailed(
                    "injected commit failure".to_string(),
                ))
            } else {
                Ok(())
            }
        };
        let err = apply_install_with(&plan, NOW, &mut fault).unwrap_err();
        assert!(matches!(err, AdapterError::CommitFailed(_)), "{err:?}");
        assert_eq!(snapshot(&paths.managed_dir), before.0);
        assert_eq!(snapshot(&settings), before.1);
        assert_eq!(snapshot(&state), before.2);
        assert!(!fx.home.join(".peergent").exists());
        assert!(find_stage_leftovers(&fx.home).is_empty());
    }

    #[test]
    fn commit_failure_keeps_preexisting_backups_dir_but_removes_run_dir() {
        let fx = UnitFixture::new();
        let _paths = seed_claude_targets(&fx);
        let backups = fx.home.join(".peergent/backups");
        fs::create_dir_all(&backups).unwrap();
        fs::set_permissions(&backups, fs::Permissions::from_mode(0o755)).unwrap();
        let plan = plan_install(Agent::ClaudeCode, &fx.ctx, NOW).unwrap();
        let mut fault = |event: &str| {
            if event == "after_commit_step:1" {
                Err(AdapterError::CommitFailed("injected".to_string()))
            } else {
                Ok(())
            }
        };
        assert!(apply_install_with(&plan, NOW, &mut fault).is_err());
        assert!(backups.is_dir());
        assert_eq!(fs::read_dir(&backups).unwrap().count(), 0);
        assert!(find_stage_leftovers(&fx.home).is_empty());
    }

    #[test]
    fn rollback_restore_failure_keeps_backup_root_and_distinguishes_targets() {
        let fx = UnitFixture::new();
        let paths = seed_claude_targets(&fx);
        let settings = paths.settings_file.clone().unwrap();
        let state = paths.state_file.clone().unwrap();
        let managed_before = snapshot(&paths.managed_dir);
        let settings_before = snapshot(&settings);
        let state_before = snapshot(&state);
        let plan = plan_install(Agent::ClaudeCode, &fx.ctx, NOW).unwrap();

        let mut fault = |event: &str| match event {
            "after_commit_step:2" => Err(AdapterError::CommitFailed(
                "injected late failure".to_string(),
            )),
            "during_rollback_restore:1" => Err(AdapterError::CommitFailed(
                "injected restore failure".to_string(),
            )),
            _ => Ok(()),
        };
        let err = apply_install_with(&plan, NOW, &mut fault).unwrap_err();
        let AdapterError::RollbackFailed {
            backup_root,
            remaining_in_backup,
            restored,
            detail,
        } = err
        else {
            panic!("expected RollbackFailed, got {err:?}");
        };
        assert!(detail.contains("injected restore failure"), "{detail}");
        let backup_root = PathBuf::from(&backup_root);
        assert!(backup_root.is_dir(), "backup root must be kept");
        // Third committed step (state) was restored before step 1 failed.
        assert_eq!(snapshot(&state), state_before);
        assert!(restored.contains(".claude.json"), "{restored}");
        // Steps 0 and 1 originals remain in backup; new targets were placed.
        let managed_backup = backup_root.join(".claude/peergent");
        let settings_backup = backup_root.join(".claude/settings.json");
        assert!(managed_backup.is_dir());
        assert_eq!(
            fs::read(managed_backup.join("old.txt")).unwrap(),
            b"old-managed"
        );
        assert_eq!(snapshot(&settings_backup), settings_before);
        assert_eq!(
            fs::read_to_string(managed_backup.join("old.txt")).unwrap(),
            "old-managed"
        );
        assert_eq!(managed_before.0, 0o755);
        assert!(
            remaining_in_backup.contains(".claude/settings.json"),
            "{remaining_in_backup}"
        );
        assert!(
            remaining_in_backup.contains(&display_safe_path(&settings_backup)),
            "{remaining_in_backup}"
        );
        assert!(
            remaining_in_backup.contains(".claude/peergent"),
            "{remaining_in_backup}"
        );
        assert!(
            !remaining_in_backup.contains(".claude.json"),
            "{remaining_in_backup}"
        );
        assert!(!backup_root.join(".claude.json").exists());
        // Unrestored targets now hold the new content, not originals.
        assert!(
            fs::read_to_string(&settings)
                .unwrap()
                .contains("# peergent-adapter")
        );
        // No rollback-failure stage cleanup: backup root intact.
    }

    #[test]
    fn backup_dir_creation_failure_after_staging_cleans_everything() {
        let fx = UnitFixture::new();
        let plan = plan_install(Agent::Opencode, &fx.ctx, NOW).unwrap();
        let mut fault = |event: &str| {
            if event == "backup_dir_created" {
                Err(AdapterError::CommitFailed(
                    "injected backup creation failure".to_string(),
                ))
            } else {
                Ok(())
            }
        };
        let err = apply_install_with(&plan, NOW, &mut fault).unwrap_err();
        assert!(err.to_string().contains("injected backup creation failure"));
        let managed = fx.paths(Agent::Opencode).managed_dir;
        assert!(!managed.exists());
        assert!(!fx.home.join(".peergent").exists());
        assert!(find_stage_leftovers(&fx.home).is_empty());
        // No target parent dirs left behind either.
        assert!(!fx.home.join(".config").exists());

        // Pre-existing .peergent/backups stays (empty) and no run dir remains.
        let fx2 = UnitFixture::new();
        let plan2 = plan_install(Agent::Opencode, &fx2.ctx, NOW).unwrap();
        let backups = fx2.home.join(".peergent/backups");
        fs::create_dir_all(&backups).unwrap();
        let mut fault2 = |event: &str| {
            if event == "backup_dir_created" {
                Err(AdapterError::CommitFailed("injected".to_string()))
            } else {
                Ok(())
            }
        };
        assert!(apply_install_with(&plan2, NOW, &mut fault2).is_err());
        assert!(backups.is_dir());
        assert_eq!(fs::read_dir(&backups).unwrap().count(), 0);
        assert!(!fx2.paths(Agent::Opencode).managed_dir.exists());
        assert!(find_stage_leftovers(&fx2.home).is_empty());
    }

    #[test]
    fn rollback_failure_error_sanitizes_relative_paths() {
        let fx = UnitFixture::new();
        let weird = fx.home.join("dir\nX");
        let overrides = PathOverrides {
            codex_home: Some(weird.to_string_lossy().into_owned()),
            ..PathOverrides::default()
        };
        let ctx = InstallContext::new(
            fx.home.clone(),
            fx.home.join(".peergent"),
            fx.ctx.binary.clone(),
            false,
            overrides,
        )
        .unwrap();
        let paths = ctx.harness_paths(Agent::Codex).unwrap();
        fs::create_dir_all(&paths.managed_dir).unwrap();
        fs::write(paths.managed_dir.join("old.txt"), "old").unwrap();
        fs::write(paths.hooks_file.clone().unwrap(), "{\"hooks\":{}}\n").unwrap();
        fs::write(paths.config_toml.clone().unwrap(), "model = \"gpt-5\"\n").unwrap();
        let plan = plan_install(Agent::Codex, &ctx, NOW).unwrap();
        assert_eq!(plan.changed_count(), 3);
        let mut fault = |event: &str| match event {
            "after_commit_step:2" => Err(AdapterError::CommitFailed(
                "injected late failure".to_string(),
            )),
            "during_rollback_restore:1" => Err(AdapterError::CommitFailed(
                "injected restore failure".to_string(),
            )),
            _ => Ok(()),
        };
        let err = apply_install_with(&plan, NOW, &mut fault).unwrap_err();
        let AdapterError::RollbackFailed {
            remaining_in_backup,
            restored,
            ..
        } = &err
        else {
            panic!("expected RollbackFailed, got {err:?}");
        };
        let text = err.to_string();
        assert!(text.contains("dir?X"), "{text}");
        assert!(!text.contains("dir\nX"), "{text}");
        assert!(!remaining_in_backup.contains('\n'), "{remaining_in_backup}");
        assert!(!restored.contains('\n'), "{restored}");
        assert!(restored.contains("dir?X"), "{restored}");
    }

    #[test]
    fn rollback_without_backups_removes_new_targets_and_created_dirs() {
        let fx = UnitFixture::new();
        let plan = plan_install(Agent::ClaudeCode, &fx.ctx, NOW).unwrap();
        assert_eq!(plan.changed_count(), 3);
        let mut fault = |event: &str| {
            if event == "after_commit_step:1" {
                Err(AdapterError::CommitFailed("injected".to_string()))
            } else {
                Ok(())
            }
        };
        assert!(apply_install_with(&plan, NOW, &mut fault).is_err());
        assert!(
            fs::read_dir(&fx.home).unwrap().next().is_none(),
            "home must be empty"
        );
        assert!(find_stage_leftovers(&fx.home).is_empty());
    }
}
