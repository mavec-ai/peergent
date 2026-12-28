use std::fs;
use std::path::Path;

use serde::Serialize;

use crate::error::AdapterError;
use crate::paths::display_safe_path;
use crate::plan::plan_install;
use crate::{Agent, InstallContext};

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
    let target_exists = paths
        .target_paths()
        .iter()
        .any(|target| fs::symlink_metadata(target).is_ok());
    match plan_install(agent, ctx, now_ms) {
        Ok(plan) => {
            if plan
                .entries
                .iter()
                .all(|entry| entry.action == crate::plan::PlanAction::Unchanged)
            {
                AdapterDiagnosis {
                    status: AdapterStatusKind::Installed,
                    paths: display,
                    detail: "installed".to_string(),
                }
            } else if target_exists {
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
        Err(AdapterError::InvalidConfig { .. }) => AdapterDiagnosis {
            status: AdapterStatusKind::Stale,
            paths: display,
            detail: "invalid or unreadable configuration file".to_string(),
        },
        Err(AdapterError::UnsafePath { .. } | AdapterError::MissingHome(_)) => AdapterDiagnosis {
            status: AdapterStatusKind::Stale,
            paths: display,
            detail: "unsafe target path".to_string(),
        },
        Err(_) => {
            if target_exists {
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
