use std::fs;
use std::path::Path;

use serde::Serialize;

use crate::error::AdapterError;
use crate::paths::display_safe_path;
use crate::plan::{PlanAction, plan_install};
use crate::{Agent, HarnessPaths, InstallContext};

const HANDLER_MARKER: &str = "# peergent-adapter";

fn file_contains_marker(path: &Path, marker: &str) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => fs::read(path)
            .map(|bytes| String::from_utf8_lossy(&bytes).contains(marker))
            .unwrap_or(false),
        _ => false,
    }
}

fn json_has_peergent_mcp(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
            .and_then(|value| {
                value
                    .get("mcpServers")
                    .and_then(|servers| servers.get("peergent"))
                    .map(|_| ())
            })
            .is_some(),
        _ => false,
    }
}

fn toml_has_peergent_mcp(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => fs::read_to_string(path)
            .ok()
            .and_then(|text| text.parse::<toml_edit::DocumentMut>().ok())
            .map(|doc| match doc.as_table().get("mcp_servers") {
                Some(toml_edit::Item::Table(table)) => table.get("peergent").is_some(),
                Some(toml_edit::Item::Value(toml_edit::Value::InlineTable(inline))) => {
                    inline.get("peergent").is_some()
                }
                _ => false,
            })
            .unwrap_or(false),
        _ => false,
    }
}

/// Whether any Peergent adapter artifact exists: the managed directory or a
/// Peergent entry/marker inside one of the merged config files. Plain user
/// configs that merely exist are not evidence of installation.
fn peergent_installed(paths: &HarnessPaths) -> bool {
    if fs::symlink_metadata(&paths.managed_dir).is_ok() {
        return true;
    }
    match paths.agent {
        Agent::Opencode | Agent::Gemini | Agent::Antigravity => false,
        Agent::ClaudeCode => {
            paths
                .settings_file
                .as_deref()
                .is_some_and(|path| file_contains_marker(path, HANDLER_MARKER))
                || paths
                    .state_file
                    .as_deref()
                    .is_some_and(json_has_peergent_mcp)
        }
        Agent::Codex => {
            paths
                .hooks_file
                .as_deref()
                .is_some_and(|path| file_contains_marker(path, HANDLER_MARKER))
                || paths
                    .config_toml
                    .as_deref()
                    .is_some_and(toml_has_peergent_mcp)
        }
        Agent::GenericMcp => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterStatusKind {
    NotInstalled,
    Installed,
    Stale,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdapterDiagnosis {
    pub status: AdapterStatusKind,
    pub paths: Vec<String>,
    pub detail: String,
}

fn fallback_paths(agent: Agent) -> Vec<&'static str> {
    match agent {
        Agent::Opencode => vec![".config/opencode/plugins/peergent"],
        Agent::ClaudeCode => vec![".claude/peergent", ".claude/settings.json", ".claude.json"],
        Agent::Codex => vec![".codex/peergent", ".codex/hooks.json", ".codex/config.toml"],
        Agent::Gemini => vec![".gemini/extensions/peergent"],
        Agent::Antigravity => vec![".gemini/config/plugins/peergent"],
        Agent::GenericMcp => vec![],
    }
}

fn display_paths(home: &Path, targets: &[std::path::PathBuf]) -> Vec<String> {
    targets
        .iter()
        .map(|target| match target.strip_prefix(home) {
            Ok(relative) => display_safe_path(relative),
            Err(_) => display_safe_path(target),
        })
        .collect()
}

/// Total, read-only adapter diagnosis for `peergent doctor`. Never returns an
/// error, never panics, and never writes or creates anything.
pub fn diagnose(agent: Agent, ctx: &InstallContext, now_ms: u64) -> AdapterDiagnosis {
    if agent == Agent::GenericMcp {
        return AdapterDiagnosis {
            status: AdapterStatusKind::Stale,
            paths: Vec::new(),
            detail: "unsupported agent".to_string(),
        };
    }
    let paths = match ctx.harness_paths(agent) {
        Ok(harness) => harness,
        Err(AdapterError::UnsafePath { .. } | AdapterError::MissingHome(_)) => {
            return AdapterDiagnosis {
                status: AdapterStatusKind::Stale,
                paths: fallback_paths(agent)
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
                detail: "unsafe target path".to_string(),
            };
        }
        Err(_) => {
            return AdapterDiagnosis {
                status: AdapterStatusKind::Stale,
                paths: fallback_paths(agent)
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
                detail: "configuration differs from current setup".to_string(),
            };
        }
    };
    let display = display_paths(&ctx.home, &paths.target_paths());
    let installed = peergent_installed(&paths);
    match plan_install(agent, ctx, now_ms) {
        Ok(plan) => {
            if plan
                .entries
                .iter()
                .all(|entry| entry.action == PlanAction::Unchanged)
            {
                AdapterDiagnosis {
                    status: AdapterStatusKind::Installed,
                    paths: display,
                    detail: "installed".to_string(),
                }
            } else if installed {
                AdapterDiagnosis {
                    status: AdapterStatusKind::Stale,
                    paths: display,
                    detail: "configuration differs from current setup".to_string(),
                }
            } else {
                AdapterDiagnosis {
                    status: AdapterStatusKind::NotInstalled,
                    paths: display,
                    detail: "not installed".to_string(),
                }
            }
        }
        Err(AdapterError::InvalidConfig { .. }) => {
            if installed {
                AdapterDiagnosis {
                    status: AdapterStatusKind::Stale,
                    paths: display,
                    detail: "invalid or unreadable configuration file".to_string(),
                }
            } else {
                AdapterDiagnosis {
                    status: AdapterStatusKind::NotInstalled,
                    paths: display,
                    detail: "not installed".to_string(),
                }
            }
        }
        Err(AdapterError::UnsafePath { .. } | AdapterError::MissingHome(_)) => AdapterDiagnosis {
            status: AdapterStatusKind::Stale,
            paths: display,
            detail: "unsafe target path".to_string(),
        },
        Err(_) => {
            if installed {
                AdapterDiagnosis {
                    status: AdapterStatusKind::Stale,
                    paths: display,
                    detail: "configuration differs from current setup".to_string(),
                }
            } else {
                AdapterDiagnosis {
                    status: AdapterStatusKind::NotInstalled,
                    paths: display,
                    detail: "not installed".to_string(),
                }
            }
        }
    }
}
