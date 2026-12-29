//! Sandbox diagnostics exposed by `peergent doctor`.

use serde::Serialize;

/// Closed diagnostic result for the ACP sandbox backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SandboxDiagnostics {
    /// Whether a supported strict backend is actually usable on this host.
    pub available: bool,
    /// `"bubblewrap"` or `"none"`.
    pub backend: String,
    /// Closed reason code (`"ok"` when available).
    pub reason: String,
    /// Sanitized human-readable explanation (no secrets, no raw child output).
    pub detail: String,
    /// One-line remediation guidance for the user/administrator.
    pub remediation: String,
    /// Resolved canonical bwrap path when found.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bwrap_path: Option<String>,
    /// Sanitized bwrap version string when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bwrap_version: Option<String>,
    /// Whether the unprivileged userns/loopback probe succeeded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub userns_available: Option<bool>,
    /// `/proc/sys/kernel/apparmor_restrict_unprivileged_userns` when readable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub apparmor_restricted_userns: Option<bool>,
    /// Seccomp ABI architecture label when supported (`"aarch64"`/`"x86_64"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seccomp_arch: Option<String>,
    /// Harnesses supported by this backend (empty when unavailable).
    pub supported_harnesses: Vec<String>,
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn unsupported_reason() -> &'static str {
    if cfg!(target_os = "macos") {
        "opencode_loopback_incompatible"
    } else {
        "unsupported_platform"
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn unsupported_diagnostics() -> SandboxDiagnostics {
    if cfg!(target_os = "macos") {
        SandboxDiagnostics {
            available: false,
            backend: "none".to_string(),
            reason: "opencode_loopback_incompatible".to_string(),
            detail: "macOS Phase 1 fails closed: OpenCode v2 ACP unconditionally spawns an internal loopback server on an ephemeral port; strict Seatbelt cannot allow that without exposing host loopback services and local-address listeners".to_string(),
            remediation: "Use Linux (bubblewrap) for sandboxed OpenCode ACP; a macOS microVM backend is not shipped in Phase 1".to_string(),
            bwrap_path: None,
            bwrap_version: None,
            userns_available: None,
            apparmor_restricted_userns: None,
            seccomp_arch: None,
            supported_harnesses: Vec::new(),
        }
    } else {
        SandboxDiagnostics {
            available: false,
            backend: "none".to_string(),
            reason: "unsupported_platform".to_string(),
            detail: "OS sandbox for ACP is only supported on Linux in Phase 1".to_string(),
            remediation: "Use Linux (bubblewrap) for sandboxed OpenCode ACP".to_string(),
            bwrap_path: None,
            bwrap_version: None,
            userns_available: None,
            apparmor_restricted_userns: None,
            seccomp_arch: None,
            supported_harnesses: Vec::new(),
        }
    }
}
