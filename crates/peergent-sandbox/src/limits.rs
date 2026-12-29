//! Per-run resource limits for sandboxed ACP harnesses.

use std::time::Duration;

use serde::Serialize;

use crate::error::SandboxError;

const MIB: u64 = 1024 * 1024;
const MIN_HEADROOM_MIB: u64 = 256;
const MAX_TIMEOUT_SECS: u64 = 86_400;

/// Default CPU quota in percent of one CPU (100 = one full core).
pub const DEFAULT_CPU_PERCENT: u32 = 100;
/// Lowest accepted CPU quota in percent.
pub const MIN_CPU_PERCENT: u32 = 25;
/// Highest accepted CPU quota in percent.
pub const MAX_CPU_PERCENT: u32 = 400;
/// Default memory cap for one run in MiB.
pub const DEFAULT_MEMORY_MIB: u64 = 1024;
/// Lowest accepted memory cap in MiB (real OpenCode 2.7 peaks near 430 MiB).
pub const MIN_MEMORY_MIB: u64 = 768;
/// Highest accepted memory cap in MiB.
pub const MAX_MEMORY_MIB: u64 = 8192;
/// Default task/thread cap for one run.
pub const DEFAULT_TASKS_MAX: u32 = 128;
/// Lowest accepted task/thread cap.
pub const MIN_TASKS_MAX: u32 = 96;
/// Highest accepted task/thread cap.
pub const MAX_TASKS_MAX: u32 = 1024;
/// Default writable tmpfs workspace size in MiB.
pub const DEFAULT_WORKSPACE_MIB: u64 = 256;
/// Lowest accepted workspace size in MiB.
pub const MIN_WORKSPACE_MIB: u64 = 16;
/// Highest accepted workspace size in MiB.
pub const MAX_WORKSPACE_MIB: u64 = 2048;
/// Fixed sandbox `/tmp` tmpfs size in MiB.
pub const DEFAULT_TMP_MIB: u64 = 64;
/// Default per-file size cap in MiB (capped to workspace size).
pub const DEFAULT_FILE_MIB: u64 = 64;
/// Extra seconds after the ACP timeout for the systemd manager backstop.
pub const RUNTIME_MAX_MARGIN_SECS: u64 = 5;

/// Resource limits enforced for one sandboxed ACP run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ResourceLimits {
    /// CPUQuota percentage (aggregate for the run scope).
    pub cpu_percent: u32,
    /// MemoryMax in MiB (includes tmpfs pages).
    pub memory_mib: u64,
    /// TasksMax (threads/processes) for the run scope.
    pub tasks_max: u32,
    /// Maximum writable workspace tmpfs size in MiB.
    pub workspace_mib: u64,
    /// Fixed `/tmp` tmpfs size in MiB.
    pub tmp_mib: u64,
    /// Per-file RLIMIT_FSIZE cap in MiB (soft and hard).
    pub file_mib: u64,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            cpu_percent: DEFAULT_CPU_PERCENT,
            memory_mib: DEFAULT_MEMORY_MIB,
            tasks_max: DEFAULT_TASKS_MAX,
            workspace_mib: DEFAULT_WORKSPACE_MIB,
            tmp_mib: DEFAULT_TMP_MIB,
            file_mib: DEFAULT_FILE_MIB,
        }
    }
}

impl ResourceLimits {
    /// Validate all bounds and cross-field invariants.
    pub fn validate(&self) -> Result<(), SandboxError> {
        if !(MIN_CPU_PERCENT..=MAX_CPU_PERCENT).contains(&self.cpu_percent) {
            return Err(SandboxError::InvalidConfig(format!(
                "CPU limit must be between {MIN_CPU_PERCENT} and {MAX_CPU_PERCENT} percent"
            )));
        }
        if !(MIN_MEMORY_MIB..=MAX_MEMORY_MIB).contains(&self.memory_mib) {
            return Err(SandboxError::InvalidConfig(format!(
                "memory limit must be between {MIN_MEMORY_MIB} and {MAX_MEMORY_MIB} MiB"
            )));
        }
        if !(MIN_TASKS_MAX..=MAX_TASKS_MAX).contains(&self.tasks_max) {
            return Err(SandboxError::InvalidConfig(format!(
                "task limit must be between {MIN_TASKS_MAX} and {MAX_TASKS_MAX}"
            )));
        }
        if !(MIN_WORKSPACE_MIB..=MAX_WORKSPACE_MIB).contains(&self.workspace_mib) {
            return Err(SandboxError::InvalidConfig(format!(
                "workspace limit must be between {MIN_WORKSPACE_MIB} and {MAX_WORKSPACE_MIB} MiB"
            )));
        }
        if self.tmp_mib != DEFAULT_TMP_MIB {
            return Err(SandboxError::InvalidConfig(format!(
                "sandbox /tmp size is fixed at {DEFAULT_TMP_MIB} MiB"
            )));
        }
        if self.file_mib == 0 || self.file_mib > self.workspace_mib {
            return Err(SandboxError::InvalidConfig(
                "file limit must be at least 1 MiB and no larger than the workspace limit"
                    .to_string(),
            ));
        }
        let minimum_memory = self
            .workspace_mib
            .saturating_add(self.tmp_mib)
            .saturating_add(MIN_HEADROOM_MIB);
        if self.memory_mib < minimum_memory {
            return Err(SandboxError::InvalidConfig(format!(
                "memory limit must leave at least {MIN_HEADROOM_MIB} MiB of process headroom above workspace + /tmp ({minimum_memory} MiB required)"
            )));
        }
        Ok(())
    }

    /// MemoryMax in bytes.
    pub fn memory_bytes(&self) -> u64 {
        self.memory_mib.saturating_mul(MIB)
    }

    /// Writable workspace tmpfs size in bytes.
    pub fn workspace_bytes(&self) -> u64 {
        self.workspace_mib.saturating_mul(MIB)
    }

    /// Fixed sandbox `/tmp` tmpfs size in bytes.
    pub fn tmp_bytes(&self) -> u64 {
        self.tmp_mib.saturating_mul(MIB)
    }

    /// Per-file RLIMIT_FSIZE cap in bytes.
    pub fn file_bytes(&self) -> u64 {
        self.file_mib.saturating_mul(MIB)
    }

    /// Manager-side RuntimeMaxSec backstop: ceil(timeout) + 5 seconds.
    pub fn runtime_max_secs(&self, timeout: Duration) -> Result<u64, SandboxError> {
        if timeout.is_zero() || timeout > Duration::from_secs(MAX_TIMEOUT_SECS) {
            return Err(SandboxError::InvalidConfig(format!(
                "run timeout must be between 1 ms and {MAX_TIMEOUT_SECS} seconds"
            )));
        }
        let whole = timeout.as_secs();
        let ceil = whole.saturating_add(u64::from(timeout.subsec_nanos() > 0));
        Ok(ceil.saturating_add(RUNTIME_MAX_MARGIN_SECS))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_validate_and_convert_bytes() {
        let limits = ResourceLimits::default();
        limits.validate().unwrap();
        assert_eq!(limits.memory_bytes(), 1024 * 1024 * 1024);
        assert_eq!(limits.workspace_bytes(), 256 * 1024 * 1024);
        assert_eq!(limits.tmp_bytes(), 64 * 1024 * 1024);
        assert_eq!(limits.file_bytes(), 64 * 1024 * 1024);
    }

    #[test]
    fn validation_rejects_bad_bounds_and_insufficient_headroom() {
        let base = ResourceLimits::default();
        for bad in [
            ResourceLimits {
                cpu_percent: 24,
                ..base
            },
            ResourceLimits {
                cpu_percent: 401,
                ..base
            },
            ResourceLimits {
                memory_mib: 767,
                ..base
            },
            ResourceLimits {
                memory_mib: 8193,
                ..base
            },
            ResourceLimits {
                tasks_max: 95,
                ..base
            },
            ResourceLimits {
                tasks_max: 1025,
                ..base
            },
            ResourceLimits {
                workspace_mib: 15,
                ..base
            },
            ResourceLimits {
                workspace_mib: 2049,
                ..base
            },
            ResourceLimits {
                tmp_mib: 128,
                ..base
            },
            ResourceLimits {
                file_mib: 0,
                ..base
            },
            ResourceLimits {
                file_mib: 257,
                ..base
            },
            ResourceLimits {
                memory_mib: 768,
                workspace_mib: 512,
                ..base
            },
        ] {
            assert!(bad.validate().is_err(), "expected invalid: {bad:?}");
        }
        let minimum = ResourceLimits {
            memory_mib: 768,
            workspace_mib: 16,
            file_mib: 16,
            tasks_max: 96,
            ..base
        };
        minimum.validate().unwrap();
    }

    #[test]
    fn runtime_backstop_ceils_subsecond_and_bounds_timeouts() {
        let limits = ResourceLimits::default();
        assert_eq!(
            limits.runtime_max_secs(Duration::from_secs(120)).unwrap(),
            125
        );
        assert_eq!(
            limits.runtime_max_secs(Duration::from_millis(250)).unwrap(),
            6
        );
        assert_eq!(
            limits
                .runtime_max_secs(Duration::from_millis(1_001))
                .unwrap(),
            7
        );
        assert!(limits.runtime_max_secs(Duration::ZERO).is_err());
        assert!(
            limits
                .runtime_max_secs(Duration::from_secs(MAX_TIMEOUT_SECS + 1))
                .is_err()
        );
    }
}
