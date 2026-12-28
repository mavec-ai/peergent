use std::ffi::OsString;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use crate::{AdapterError, Agent};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PathOverrides {
    pub home: Option<String>,
    pub xdg_config_home: Option<String>,
    pub claude_config_dir: Option<String>,
    pub codex_home: Option<String>,
}

impl PathOverrides {
    pub fn from_env() -> Self {
        fn get(name: &str) -> Option<String> {
            std::env::var_os(name)
                .map(|value| value.to_string_lossy().into_owned())
                .filter(|value| !value.is_empty())
        }
        Self {
            home: get("HOME"),
            xdg_config_home: get("XDG_CONFIG_HOME"),
            claude_config_dir: get("CLAUDE_CONFIG_DIR"),
            codex_home: get("CODEX_HOME"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarnessPaths {
    pub home: PathBuf,
    pub agent: Agent,
    pub managed_dir: PathBuf,
    pub settings_file: Option<PathBuf>,
    pub state_file: Option<PathBuf>,
    pub hooks_file: Option<PathBuf>,
    pub config_toml: Option<PathBuf>,
}

impl HarnessPaths {
    pub fn target_paths(&self) -> Vec<PathBuf> {
        let mut targets = vec![self.managed_dir.clone()];
        if let Some(path) = &self.settings_file {
            targets.push(path.clone());
        }
        if let Some(path) = &self.state_file {
            targets.push(path.clone());
        }
        if let Some(path) = &self.hooks_file {
            targets.push(path.clone());
        }
        if let Some(path) = &self.config_toml {
            targets.push(path.clone());
        }
        targets
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallContext {
    pub home: PathBuf,
    pub data_dir: PathBuf,
    pub binary: PathBuf,
    pub overrides: PathOverrides,
}

impl InstallContext {
    pub fn new(
        home: PathBuf,
        data_dir: PathBuf,
        binary: PathBuf,
        explicit_home: bool,
        env: PathOverrides,
    ) -> Result<Self, AdapterError> {
        let home = resolve_home(Some(&home), &PathOverrides::default())?;
        let overrides = if explicit_home {
            PathOverrides::default()
        } else {
            env
        };
        Ok(Self {
            home,
            data_dir: absolutize(&data_dir),
            binary,
            overrides,
        })
    }

    pub fn harness_paths(&self, agent: Agent) -> Result<HarnessPaths, AdapterError> {
        match agent {
            Agent::GenericMcp => Err(AdapterError::UnsupportedAgent(
                Agent::GenericMcp.cli_name().to_string(),
            )),
            Agent::Opencode => {
                let base = match &self.overrides.xdg_config_home {
                    Some(raw) => {
                        resolve_override(&self.home, raw, "XDG_CONFIG_HOME")?.join("opencode")
                    }
                    None => resolve_under_home(
                        &self.home,
                        &self.home.join(".config/opencode"),
                        "opencode config directory",
                    )?,
                };
                let plugins = resolve_under_home(
                    &self.home,
                    &base.join("plugins"),
                    "opencode plugins directory",
                )?;
                Ok(HarnessPaths {
                    home: self.home.clone(),
                    agent,
                    managed_dir: plugins.join("peergent"),
                    settings_file: None,
                    state_file: None,
                    hooks_file: None,
                    config_toml: None,
                })
            }
            Agent::ClaudeCode => {
                let override_dir = match &self.overrides.claude_config_dir {
                    Some(raw) => Some(resolve_override(&self.home, raw, "CLAUDE_CONFIG_DIR")?),
                    None => None,
                };
                let settings_dir = match &override_dir {
                    Some(dir) => dir.clone(),
                    None => resolve_under_home(
                        &self.home,
                        &self.home.join(".claude"),
                        "claude config directory",
                    )?,
                };
                let state_file = match override_dir {
                    Some(_) => settings_dir.join(".claude.json"),
                    None => self.home.join(".claude.json"),
                };
                Ok(HarnessPaths {
                    home: self.home.clone(),
                    agent,
                    managed_dir: settings_dir.join("peergent"),
                    settings_file: Some(settings_dir.join("settings.json")),
                    state_file: Some(state_file),
                    hooks_file: None,
                    config_toml: None,
                })
            }
            Agent::Codex => {
                let base = match &self.overrides.codex_home {
                    Some(raw) => resolve_override(&self.home, raw, "CODEX_HOME")?,
                    None => resolve_under_home(
                        &self.home,
                        &self.home.join(".codex"),
                        "codex config directory",
                    )?,
                };
                Ok(HarnessPaths {
                    home: self.home.clone(),
                    agent,
                    managed_dir: base.join("peergent"),
                    settings_file: None,
                    state_file: None,
                    hooks_file: Some(base.join("hooks.json")),
                    config_toml: Some(base.join("config.toml")),
                })
            }
            Agent::Gemini => {
                let extensions = resolve_under_home(
                    &self.home,
                    &self.home.join(".gemini/extensions"),
                    "gemini extensions directory",
                )?;
                Ok(HarnessPaths {
                    home: self.home.clone(),
                    agent,
                    managed_dir: extensions.join("peergent"),
                    settings_file: None,
                    state_file: None,
                    hooks_file: None,
                    config_toml: None,
                })
            }
            Agent::Antigravity => {
                let config_dir = resolve_under_home(
                    &self.home,
                    &self.home.join(".gemini/config"),
                    "antigravity config directory",
                )?;
                let plugins = resolve_under_home(
                    &self.home,
                    &config_dir.join("plugins"),
                    "antigravity plugins directory",
                )?;
                Ok(HarnessPaths {
                    home: self.home.clone(),
                    agent,
                    managed_dir: plugins.join("peergent"),
                    settings_file: None,
                    state_file: None,
                    hooks_file: None,
                    config_toml: None,
                })
            }
        }
    }
}

pub fn display_safe_path(path: &Path) -> String {
    path.to_string_lossy()
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

pub fn resolve_home(explicit: Option<&Path>, env: &PathOverrides) -> Result<PathBuf, AdapterError> {
    let raw = match explicit {
        Some(path) => absolutize(path),
        None => {
            let home = env
                .home
                .as_deref()
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
                .ok_or_else(|| AdapterError::MissingHome("HOME is not set".to_string()))?;
            absolutize(&home)
        }
    };
    let canonical = std::fs::canonicalize(&raw)
        .map_err(|_| AdapterError::MissingHome(display_safe_path(&raw)))?;
    let meta = std::fs::metadata(&canonical)
        .map_err(|_| AdapterError::MissingHome(display_safe_path(&raw)))?;
    if !meta.is_dir() {
        return Err(AdapterError::MissingHome(display_safe_path(&raw)));
    }
    Ok(canonical)
}

pub fn resolve_data_dir(
    explicit_home: Option<&Path>,
    flag: Option<&Path>,
    env_data_dir: Option<&Path>,
    env_home: Option<&Path>,
) -> PathBuf {
    let chosen = if let Some(flag) = flag.filter(|path| !path.as_os_str().is_empty()) {
        flag.to_path_buf()
    } else if let Some(home) = explicit_home {
        home.join(".peergent")
    } else if let Some(env) = env_data_dir.filter(|path| !path.as_os_str().is_empty()) {
        env.to_path_buf()
    } else if let Some(home) = env_home.filter(|path| !path.as_os_str().is_empty()) {
        home.join(".peergent")
    } else {
        PathBuf::from(".peergent")
    };
    absolutize(&chosen)
}

pub fn resolve_binary(explicit: Option<&Path>) -> Result<PathBuf, AdapterError> {
    let raw = match explicit {
        Some(path) => absolutize(path),
        None => std::env::current_exe().map_err(|err| {
            AdapterError::InvalidBinary(format!("cannot resolve current executable: {err}"))
        })?,
    };
    let canonical = std::fs::canonicalize(&raw)
        .map_err(|_| AdapterError::InvalidBinary(display_safe_path(&raw)))?;
    let meta = std::fs::metadata(&canonical)
        .map_err(|_| AdapterError::InvalidBinary(display_safe_path(&raw)))?;
    if !meta.is_file() {
        return Err(AdapterError::InvalidBinary(display_safe_path(&raw)));
    }
    if meta.permissions().mode() & 0o111 == 0 {
        return Err(AdapterError::InvalidBinary(format!(
            "{} is not executable",
            display_safe_path(&canonical)
        )));
    }
    Ok(canonical)
}

/// Resolve `candidate` (which must be absolute) to a path whose existing
/// prefix canonicalizes inside canonical `home`. Existing symlinks are allowed
/// only when they resolve inside `home`; missing trailing components are
/// appended lexically. Callers that must not follow a leaf symlink resolve the
/// leaf's parent with this helper and append the leaf name themselves.
pub fn resolve_under_home(
    home: &Path,
    candidate: &Path,
    label: &str,
) -> Result<PathBuf, AdapterError> {
    if !candidate.is_absolute() {
        return Err(AdapterError::UnsafePath {
            path: display_safe_path(candidate),
            detail: format!("{label} must be an absolute path"),
        });
    }
    let candidate = lexical_clean(candidate);
    let mut current = candidate.clone();
    let mut tail: Vec<OsString> = Vec::new();
    loop {
        match std::fs::symlink_metadata(&current) {
            Ok(_) => break,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = current.file_name().map(|name| name.to_os_string()) else {
                    return Err(AdapterError::UnsafePath {
                        path: display_safe_path(&candidate),
                        detail: format!("{label} has no existing ancestor inside home"),
                    });
                };
                tail.push(name);
                if !current.pop() {
                    return Err(AdapterError::UnsafePath {
                        path: display_safe_path(&candidate),
                        detail: format!("{label} has no existing ancestor inside home"),
                    });
                }
            }
            Err(_) => {
                return Err(AdapterError::UnsafePath {
                    path: display_safe_path(&candidate),
                    detail: format!("{label} is not readable"),
                });
            }
        }
    }
    let canonical = std::fs::canonicalize(&current).map_err(|_| AdapterError::UnsafePath {
        path: display_safe_path(&candidate),
        detail: format!("{label} cannot be resolved"),
    })?;
    if !canonical.starts_with(home) {
        return Err(AdapterError::UnsafePath {
            path: display_safe_path(&candidate),
            detail: format!("{label} resolves outside home"),
        });
    }
    let mut resolved = canonical;
    for name in tail.iter().rev() {
        resolved.push(name);
    }
    Ok(resolved)
}

fn resolve_override(home: &Path, raw: &str, var_name: &str) -> Result<PathBuf, AdapterError> {
    let path = PathBuf::from(raw);
    if !path.is_absolute() {
        return Err(AdapterError::UnsafePath {
            path: display_safe_path(&path),
            detail: format!("{var_name} must be an absolute path"),
        });
    }
    resolve_under_home(home, &path, var_name)
}

fn absolutize(path: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(path),
            Err(_) => path.to_path_buf(),
        }
    };
    lexical_clean(&joined)
}

fn lexical_clean(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}
