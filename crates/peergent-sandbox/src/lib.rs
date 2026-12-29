#![forbid(unsafe_code)]
//! OS sandbox launcher, egress mediation, and Linux bubblewrap backend for
//! Peergent ACP harnesses.
//!
//! Phase 1.5 supports Linux only, strictly: bubblewrap namespaces, narrow
//! filesystem mounts, seccomp BPF, systemd user-scope resource containment,
//! size-capped tmpfs workspaces, a per-run authenticated CONNECT proxy, and an
//! in-sandbox relay. macOS fails closed because OpenCode v2 ACP requires an
//! internal loopback server on an ephemeral port that Seatbelt cannot confine
//! without exposing host loopback services and local-address listeners (an
//! Apple Containerization microVM backend is parked as Phase 1b for M4).
//! Unsupported platforms fail closed too.

mod diagnostics;
mod error;
pub mod limits;
#[cfg(not(unix))]
mod non_unix;
pub mod policy;
#[cfg(unix)]
pub mod proxy;
#[cfg(unix)]
pub mod relay;
pub mod seccomp;

#[cfg(target_os = "linux")]
mod linux;

use std::{fs::File, path::PathBuf, time::Duration};

pub use diagnostics::{ContainmentDiagnostics, SandboxDiagnostics};
pub use error::SandboxError;
pub use limits::{
    DEFAULT_CPU_PERCENT, DEFAULT_FILE_MIB, DEFAULT_MEMORY_MIB, DEFAULT_TASKS_MAX, DEFAULT_TMP_MIB,
    DEFAULT_WORKSPACE_MIB, MAX_CPU_PERCENT, MAX_MEMORY_MIB, MAX_TASKS_MAX, MAX_WORKSPACE_MIB,
    MIN_CPU_PERCENT, MIN_MEMORY_MIB, MIN_TASKS_MAX, MIN_WORKSPACE_MIB, RUNTIME_MAX_MARGIN_SECS,
    ResourceLimits,
};
#[cfg(not(unix))]
pub use non_unix::{
    EgressProxy, run_relay, run_relay_with_file_limit, validate_relay_args,
    validate_relay_args_with_limit,
};
pub use policy::{
    EgressEvent, EgressOutcome, EgressReport, MAX_ALLOWED_HOSTS, MAX_EGRESS_EVENTS, MAX_HOST_LEN,
    MAX_PROXY_CONNECTIONS, MAX_PROXY_HANDSHAKE_BYTES, MAX_PROXY_HEADERS, MAX_PROXY_LINE_BYTES,
    PROXY_CONNECT_TIMEOUT_MS, PROXY_HANDSHAKE_TIMEOUT_MS, PROXY_TOKEN_HEX_LEN, ProxyReject,
    constant_time_eq, generate_proxy_token, is_public_ip, is_public_ipv4, is_public_ipv6,
    normalize_allowed_host, parse_allowed_hosts, validate_resolved_addrs,
};
#[cfg(unix)]
pub use proxy::{Connector, EgressProxy, ProxyEndpoint, RelayStream};
#[cfg(unix)]
pub use relay::{
    run_relay, run_relay_with_file_limit, validate_relay_args, validate_relay_args_with_limit,
};
pub use seccomp::{SeccompArch, seccomp_filter_bytes, seccomp_filter_bytes_for};

/// One host-owned staged file copied into the sandbox tmpfs HOME at launch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxSeedFile {
    /// Canonical/regular host file (0600, current owner, bounded size).
    pub host_path: PathBuf,
    /// Absolute guest destination under `/workspace/home/`.
    pub guest_path: PathBuf,
}

/// Inputs to prepare one sandboxed Linux launch.
#[derive(Debug, Clone)]
pub struct SandboxConfig {
    /// Canonical host staging directory containing `home/`, `work/`, and
    /// `tmp/` subdirectories. It is **not** mounted writable; only validated
    /// `seed_files` are copied into the guest tmpfs.
    pub workspace_host: PathBuf,
    /// Canonical host path of the ELF harness executable. Bound read-only at
    /// `/run/peergent/harness`.
    pub harness_host: PathBuf,
    /// Arguments passed to the harness inside the sandbox (production ACP
    /// sets `["acp"]`; tests may pass probe flags).
    pub harness_args: Vec<String>,
    /// Canonical host path of the Peergent executable providing the hidden
    /// `sandbox-relay` subcommand. Bound read-only at `/run/peergent/relay`.
    pub relay_host: PathBuf,
    /// Canonical host path of the 0700 control directory containing
    /// `proxy.sock`, `token`, and synthetic etc files. Bound read-only at
    /// `/run/peergent-proxy`.
    pub control_dir_host: PathBuf,
    /// Host staging files to copy into the guest tmpfs HOME (`auth.json`,
    /// `opencode.json` in production; may be empty for probe launches).
    pub seed_files: Vec<SandboxSeedFile>,
    /// Per-run resource containment limits (validated before spawn).
    pub resource_limits: ResourceLimits,
    /// Overall ACP run timeout; `RuntimeMaxSec` is ceil(timeout) + 5 s.
    pub timeout: Duration,
}

/// Cleanup handle for the per-run systemd user scope owning bwrap and all
/// descendants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeHandle {
    systemctl: PathBuf,
    unit: String,
    runtime_dir: String,
}

impl ScopeHandle {
    #[cfg(target_os = "linux")]
    pub(crate) fn new(systemctl: PathBuf, unit: String, runtime_dir: String) -> Self {
        Self {
            systemctl,
            unit,
            runtime_dir,
        }
    }

    /// Scope unit name (diagnostics/tests only; no secrets).
    pub fn unit(&self) -> &str {
        &self.unit
    }

    /// Best-effort, bounded scope-wide SIGKILL. Never hangs longer than ~500 ms;
    /// tries the modern `--kill-whom` spelling then the older `--kill-who`.
    pub fn kill(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            use std::{
                process::{Command, Stdio},
                thread,
                time::Instant,
            };
            let deadline = Instant::now() + Duration::from_millis(500);
            for option in ["--kill-whom=all", "--kill-who=all"] {
                if Instant::now() >= deadline {
                    break;
                }
                let mut command = Command::new(&self.systemctl);
                command
                    .args([
                        "--user",
                        "kill",
                        option,
                        "--signal=SIGKILL",
                        self.unit.as_str(),
                    ])
                    .env_clear()
                    .env("XDG_RUNTIME_DIR", &self.runtime_dir)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                let Ok(mut child) = command.spawn() else {
                    continue;
                };
                loop {
                    match child.try_wait() {
                        Ok(Some(status)) => {
                            if status.success() {
                                return true;
                            }
                            break;
                        }
                        Ok(None) => {
                            if Instant::now() >= deadline {
                                let _ = child.kill();
                                let _ = child.wait();
                                return false;
                            }
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => {
                            let _ = child.kill();
                            let _ = child.wait();
                            break;
                        }
                    }
                }
            }
            false
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }
}

/// Prepared command + guards for one sandboxed launch.
///
/// The caller must keep this value alive until after the child is spawned so
/// inherited file descriptors (seccomp and seed files) stay open, and should
/// apply [`SandboxLaunch::env`] after clearing the spawn environment.
pub struct SandboxLaunch {
    /// Host executable to spawn (`systemd-run --user --scope` on Linux).
    pub program: PathBuf,
    /// Arguments including scope properties, bwrap flags, and harness argv.
    pub args: Vec<String>,
    /// Host working directory for the wrapper process (staging workspace root).
    pub host_cwd: PathBuf,
    /// Workspace working directory as seen inside the sandbox.
    pub guest_cwd: PathBuf,
    /// Closed backend label (`"bubblewrap"`).
    pub backend: &'static str,
    /// Minimal environment required for the wrapper (`XDG_RUNTIME_DIR` only).
    pub env: Vec<(String, String)>,
    /// Per-run systemd scope cleanup handle.
    pub scope: Option<ScopeHandle>,
    /// File guards that must stay alive across spawn.
    guards: Vec<File>,
}

impl std::fmt::Debug for SandboxLaunch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SandboxLaunch")
            .field("program", &self.program)
            .field("args", &self.args)
            .field("host_cwd", &self.host_cwd)
            .field("guest_cwd", &self.guest_cwd)
            .field("backend", &self.backend)
            .field(
                "env_keys",
                &self.env.iter().map(|(key, _)| key).collect::<Vec<_>>(),
            )
            .field("scope_unit", &self.scope.as_ref().map(ScopeHandle::unit))
            .field("guard_count", &self.guards.len())
            .finish()
    }
}

impl SandboxLaunch {
    /// Number of live file-descriptor guards.
    pub fn guard_count(&self) -> usize {
        self.guards.len()
    }

    /// Clone of the scope cleanup handle, if any.
    pub fn scope_handle(&self) -> Option<ScopeHandle> {
        self.scope.clone()
    }
}

/// Probe the host sandbox backend with default limits and return honest doctor
/// diagnostics. This spawns benign local probes (`sandbox-exec` is never used
/// on macOS because OpenCode v2 cannot run under a strict Seatbelt profile).
pub fn diagnose() -> SandboxDiagnostics {
    diagnose_with_limits(&ResourceLimits::default())
}

/// Probe the host sandbox backend with explicit resource limits.
pub fn diagnose_with_limits(limits: &ResourceLimits) -> SandboxDiagnostics {
    #[cfg(target_os = "linux")]
    {
        linux::diagnose(limits)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = limits;
        diagnostics::unsupported_diagnostics()
    }
}

/// Validate that a harness path is a canonical, regular, executable ELF file
/// with no setuid/setgid bits and not a script. Used on Linux before binding it
/// into the sandbox.
pub fn validate_linux_elf_executable(path: &std::path::Path) -> Result<PathBuf, SandboxError> {
    #[cfg(target_os = "linux")]
    {
        linux::validate_elf_executable(path)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        Err(SandboxError::UnsupportedPlatform)
    }
}

/// Prepare a fail-closed sandbox launch for the host platform.
pub fn prepare_launch(config: &SandboxConfig) -> Result<SandboxLaunch, SandboxError> {
    #[cfg(target_os = "linux")]
    {
        linux::prepare(config)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = config;
        Err(SandboxError::BackendUnavailable(
            diagnostics::unsupported_reason().to_string(),
        ))
    }
}
