//! Closed error vocabulary for sandbox, proxy, and relay operations.

use thiserror::Error;

/// Safe, closed errors returned by `peergent-sandbox`.
///
/// Display strings never include auth contents, tokens, unvalidated proxy
/// targets, or arbitrary child output.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SandboxError {
    /// The host platform has no supported OS sandbox backend.
    #[error("OS sandbox is not supported on this platform")]
    UnsupportedPlatform,
    /// The backend binary or required kernel facility is unavailable.
    #[error("OS sandbox backend is unavailable: {0}")]
    BackendUnavailable(String),
    /// The requested harness is not supported by the sandboxed runtime.
    #[error("harness is not supported by the sandboxed runtime: {0}")]
    UnsupportedHarness(String),
    /// Invalid sandbox/proxy configuration supplied by the caller.
    #[error("invalid sandbox configuration: {0}")]
    InvalidConfig(String),
    /// Workspace or launch-control directory setup failed.
    #[error("sandbox workspace setup failed: {0}")]
    Workspace(String),
    /// Host proxy startup or operation failed.
    #[error("egress proxy failed: {0}")]
    Proxy(String),
    /// The Linux in-sandbox relay failed.
    #[error("sandbox relay failed: {0}")]
    Relay(String),
    /// Seccomp filter preparation failed.
    #[error("seccomp filter setup failed: {0}")]
    Seccomp(String),
    /// Launching the sandboxed command failed.
    #[error("sandbox spawn failed: {0}")]
    Spawn(String),
    /// A backend capability probe failed.
    #[error("sandbox capability probe failed: {0}")]
    ProbeFailed(String),
}

impl SandboxError {
    /// Closed, log/audit-safe error code.
    pub const fn code(&self) -> &'static str {
        match self {
            SandboxError::UnsupportedPlatform => "unsupported_platform",
            SandboxError::BackendUnavailable(_) => "backend_unavailable",
            SandboxError::UnsupportedHarness(_) => "unsupported_harness",
            SandboxError::InvalidConfig(_) => "invalid_config",
            SandboxError::Workspace(_) => "workspace",
            SandboxError::Proxy(_) => "proxy",
            SandboxError::Relay(_) => "relay",
            SandboxError::Seccomp(_) => "seccomp",
            SandboxError::Spawn(_) => "spawn",
            SandboxError::ProbeFailed(_) => "probe_failed",
        }
    }
}
