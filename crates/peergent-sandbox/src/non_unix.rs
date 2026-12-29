//! Fail-closed stubs for non-Unix targets (Windows and other unsupported OSes).
//!
//! Production ACP on non-Linux already fails closed; these stubs keep the public
//! sandbox/ACP/CLI types compiling without exposing any unsandboxed fallback.

use std::path::Path;

use crate::{EgressReport, SandboxError};

/// Fail-closed proxy placeholder (never starts a proxy on unsupported OSes).
#[derive(Debug)]
pub struct EgressProxy;

impl EgressProxy {
    /// Unsupported on non-Unix platforms.
    pub fn start_tcp(
        _allowed_hosts: Vec<String>,
    ) -> Result<(Self, std::net::SocketAddr), SandboxError> {
        Err(SandboxError::UnsupportedPlatform)
    }

    /// Unsupported on non-Unix platforms.
    pub fn start_unix(_allowed_hosts: Vec<String>, _path: &Path) -> Result<Self, SandboxError> {
        Err(SandboxError::UnsupportedPlatform)
    }

    /// Unsupported on non-Unix platforms.
    pub fn write_token_file(&self, _path: &Path) -> Result<(), SandboxError> {
        Err(SandboxError::UnsupportedPlatform)
    }

    /// No-op telemetry for an unstarted proxy.
    pub fn shutdown(self) -> EgressReport {
        EgressReport::default()
    }

    /// No-op telemetry for an unstarted proxy.
    pub fn report_snapshot(&self) -> EgressReport {
        EgressReport::default()
    }
}

/// Fail-closed relay placeholder.
pub fn run_relay(
    _unix_socket: &Path,
    _token_file: &Path,
    _command: &[String],
) -> Result<i32, SandboxError> {
    Err(SandboxError::UnsupportedPlatform)
}

/// Fail-closed relay argument validation placeholder.
pub fn validate_relay_args(
    _unix_socket: &Path,
    _token_file: &Path,
    _command: &[String],
) -> Result<(), SandboxError> {
    Err(SandboxError::UnsupportedPlatform)
}

/// Fail-closed relay with file-limit placeholder.
pub fn run_relay_with_file_limit(
    _unix_socket: &Path,
    _token_file: &Path,
    _file_limit_bytes: u64,
    _command: &[String],
) -> Result<i32, SandboxError> {
    Err(SandboxError::UnsupportedPlatform)
}

/// Fail-closed relay argument + file-limit validation placeholder.
pub fn validate_relay_args_with_limit(
    _unix_socket: &Path,
    _token_file: &Path,
    _file_limit_bytes: u64,
    _command: &[String],
) -> Result<(), SandboxError> {
    Err(SandboxError::UnsupportedPlatform)
}
