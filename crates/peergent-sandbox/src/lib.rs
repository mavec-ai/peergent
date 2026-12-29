#![forbid(unsafe_code)]
//! OS sandbox launcher, egress mediation, and Linux bubblewrap backend for
//! Peergent ACP harnesses.
//!
//! Phase 1 supports Linux only, strictly: bubblewrap namespaces, minimal
//! filesystem mounts, seccomp BPF, a per-run authenticated CONNECT proxy, and an
//! in-sandbox relay. macOS fails closed because OpenCode v2 ACP requires an
//! internal loopback server on an ephemeral port that Seatbelt cannot confine
//! without exposing host loopback services and local-address listeners (a
//! microVM backend is future work). Unsupported platforms fail closed too.

mod diagnostics;
mod error;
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

use std::{fs::File, path::PathBuf};

pub use diagnostics::SandboxDiagnostics;
pub use error::SandboxError;
#[cfg(not(unix))]
pub use non_unix::{EgressProxy, run_relay, validate_relay_args};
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
pub use relay::{run_relay, validate_relay_args};
pub use seccomp::{SeccompArch, seccomp_filter_bytes, seccomp_filter_bytes_for};

/// Inputs to prepare one sandboxed Linux launch.
#[derive(Debug, Clone)]
pub struct SandboxConfig {
    /// Canonical host path of the ephemeral writable workspace root containing
    /// `home/`, `work/`, and `tmp/` subdirectories. Bound at `/workspace`.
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
}

/// Prepared command + guards for one sandboxed launch.
///
/// The caller must keep this value alive until after the child is spawned so
/// inherited file descriptors (for example the seccomp filter fd) stay open.
pub struct SandboxLaunch {
    /// Host executable to spawn (`bwrap`).
    pub program: PathBuf,
    /// Arguments including namespace/mount/seccomp flags and harness argv.
    pub args: Vec<String>,
    /// Host working directory for the bwrap process (workspace root).
    pub host_cwd: PathBuf,
    /// Workspace working directory as seen inside the sandbox.
    pub guest_cwd: PathBuf,
    /// Closed backend label (`"bubblewrap"`).
    pub backend: &'static str,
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
            .field("guard_count", &self.guards.len())
            .finish()
    }
}

impl SandboxLaunch {
    /// Number of live file-descriptor guards.
    pub fn guard_count(&self) -> usize {
        self.guards.len()
    }
}

/// Probe the host sandbox backend and return honest doctor diagnostics. This
/// spawns a benign local probe (`sandbox-exec` is never used on macOS because
/// OpenCode v2 cannot run under a strict Seatbelt profile).
pub fn diagnose() -> SandboxDiagnostics {
    #[cfg(target_os = "linux")]
    {
        linux::diagnose()
    }
    #[cfg(not(target_os = "linux"))]
    {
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
