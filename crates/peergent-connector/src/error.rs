//! Closed connector error vocabulary (never carries secrets, provider bodies,
//! paths, or raw peer text).

use std::fmt;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectorErrorCode {
    WorkerAuthFailed,
    WorkerProtocolError,
    WorkerUnavailable,
    WorkerTimeout,
    VaultLocked,
    VaultCorrupt,
    VaultMissing,
    VaultKeyUnavailable,
    CatalogMissing,
    CatalogStale,
    CatalogCorrupt,
    AccountNotFound,
    AccountExists,
    ActionNotAllowed,
    InvalidAction,
    InvalidWindow,
    WindowTooLarge,
    ActionUnavailable,
    ActionNotFound,
    ActionExpired,
    ActionHashMismatch,
    ReplayDenied,
    RateLimited,
    EgressBlocked,
    SsrfBlocked,
    DnsFailed,
    TlsFailed,
    ProviderUnreachable,
    ProviderAuthFailed,
    ProviderRateLimited,
    ProviderRejected,
    ProviderBadResponse,
    ResponseTooLarge,
    Timeout,
    WorkerCrashed,
    Internal,
}

impl ConnectorErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WorkerAuthFailed => "worker_auth_failed",
            Self::WorkerProtocolError => "worker_protocol_error",
            Self::WorkerUnavailable => "worker_unavailable",
            Self::WorkerTimeout => "worker_timeout",
            Self::VaultLocked => "vault_locked",
            Self::VaultCorrupt => "vault_corrupt",
            Self::VaultMissing => "vault_missing",
            Self::VaultKeyUnavailable => "vault_key_unavailable",
            Self::CatalogMissing => "catalog_missing",
            Self::CatalogStale => "catalog_stale",
            Self::CatalogCorrupt => "catalog_corrupt",
            Self::AccountNotFound => "account_not_found",
            Self::AccountExists => "account_exists",
            Self::ActionNotAllowed => "action_not_allowed",
            Self::InvalidAction => "invalid_action",
            Self::InvalidWindow => "invalid_window",
            Self::WindowTooLarge => "window_too_large",
            Self::ActionUnavailable => "action_unavailable",
            Self::ActionNotFound => "action_not_found",
            Self::ActionExpired => "action_expired",
            Self::ActionHashMismatch => "action_hash_mismatch",
            Self::ReplayDenied => "replay_denied",
            Self::RateLimited => "rate_limited",
            Self::EgressBlocked => "egress_blocked",
            Self::SsrfBlocked => "ssrf_blocked",
            Self::DnsFailed => "dns_failed",
            Self::TlsFailed => "tls_failed",
            Self::ProviderUnreachable => "provider_unreachable",
            Self::ProviderAuthFailed => "provider_auth_failed",
            Self::ProviderRateLimited => "provider_rate_limited",
            Self::ProviderRejected => "provider_rejected",
            Self::ProviderBadResponse => "provider_bad_response",
            Self::ResponseTooLarge => "response_too_large",
            Self::Timeout => "timeout",
            Self::WorkerCrashed => "worker_crashed",
            Self::Internal => "internal",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Some(match raw {
            "worker_auth_failed" => Self::WorkerAuthFailed,
            "worker_protocol_error" => Self::WorkerProtocolError,
            "worker_unavailable" => Self::WorkerUnavailable,
            "worker_timeout" => Self::WorkerTimeout,
            "vault_locked" => Self::VaultLocked,
            "vault_corrupt" => Self::VaultCorrupt,
            "vault_missing" => Self::VaultMissing,
            "vault_key_unavailable" => Self::VaultKeyUnavailable,
            "catalog_missing" => Self::CatalogMissing,
            "catalog_stale" => Self::CatalogStale,
            "catalog_corrupt" => Self::CatalogCorrupt,
            "account_not_found" => Self::AccountNotFound,
            "account_exists" => Self::AccountExists,
            "action_not_allowed" => Self::ActionNotAllowed,
            "invalid_action" => Self::InvalidAction,
            "invalid_window" => Self::InvalidWindow,
            "window_too_large" => Self::WindowTooLarge,
            "action_unavailable" => Self::ActionUnavailable,
            "action_not_found" => Self::ActionNotFound,
            "action_expired" => Self::ActionExpired,
            "action_hash_mismatch" => Self::ActionHashMismatch,
            "replay_denied" => Self::ReplayDenied,
            "rate_limited" => Self::RateLimited,
            "egress_blocked" => Self::EgressBlocked,
            "ssrf_blocked" => Self::SsrfBlocked,
            "dns_failed" => Self::DnsFailed,
            "tls_failed" => Self::TlsFailed,
            "provider_unreachable" => Self::ProviderUnreachable,
            "provider_auth_failed" => Self::ProviderAuthFailed,
            "provider_rate_limited" => Self::ProviderRateLimited,
            "provider_rejected" => Self::ProviderRejected,
            "provider_bad_response" => Self::ProviderBadResponse,
            "response_too_large" => Self::ResponseTooLarge,
            "timeout" => Self::Timeout,
            "worker_crashed" => Self::WorkerCrashed,
            "internal" => Self::Internal,
            _ => return None,
        })
    }

    pub const fn message(self) -> &'static str {
        match self {
            Self::WorkerAuthFailed => "connector worker authentication failed",
            Self::WorkerProtocolError => "connector worker protocol error",
            Self::WorkerUnavailable => "connector worker is unavailable",
            Self::WorkerTimeout => "connector worker request timed out",
            Self::VaultLocked => "connector vault could not be unlocked",
            Self::VaultCorrupt => "connector vault is corrupt",
            Self::VaultMissing => "connector vault is not configured",
            Self::VaultKeyUnavailable => "connector vault passphrase file is unavailable",
            Self::CatalogMissing => "connector catalog is missing",
            Self::CatalogStale => "connector catalog is stale; run connectors sync",
            Self::CatalogCorrupt => "connector catalog is corrupt",
            Self::AccountNotFound => "connector account not found",
            Self::AccountExists => "connector account already exists",
            Self::ActionNotAllowed => "connector action is not allowed",
            Self::InvalidAction => "invalid connector action",
            Self::InvalidWindow => "invalid connector action window",
            Self::WindowTooLarge => "connector action window is too large",
            Self::ActionUnavailable => "connector action is unavailable",
            Self::ActionNotFound => "connector action was not found",
            Self::ActionExpired => "connector action expired",
            Self::ActionHashMismatch => "connector action hash mismatch",
            Self::ReplayDenied => "connector action replay denied",
            Self::RateLimited => "connector worker is rate limited",
            Self::EgressBlocked => "connector egress is blocked",
            Self::SsrfBlocked => "connector egress target is not allowed",
            Self::DnsFailed => "connector egress DNS resolution failed",
            Self::TlsFailed => "connector egress TLS failed",
            Self::ProviderUnreachable => "connector provider is unreachable",
            Self::ProviderAuthFailed => "connector provider rejected credentials",
            Self::ProviderRateLimited => "connector provider rate limited",
            Self::ProviderRejected => "connector provider rejected the request",
            Self::ProviderBadResponse => "connector provider returned an invalid response",
            Self::ResponseTooLarge => "connector provider response is too large",
            Self::Timeout => "connector request timed out",
            Self::WorkerCrashed => "connector worker crashed",
            Self::Internal => "connector internal error",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ConnectorError {
    code: ConnectorErrorCode,
}

impl ConnectorError {
    pub const fn new(code: ConnectorErrorCode) -> Self {
        Self { code }
    }

    pub const fn code(&self) -> ConnectorErrorCode {
        self.code
    }

    pub const fn code_str(&self) -> &'static str {
        self.code.as_str()
    }

    pub const fn message(&self) -> &'static str {
        self.code.message()
    }
}

impl fmt::Display for ConnectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.code.message())
    }
}

impl fmt::Debug for ConnectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ConnectorError({})", self.code.as_str())
    }
}

impl std::error::Error for ConnectorError {}

impl From<ConnectorErrorCode> for ConnectorError {
    fn from(code: ConnectorErrorCode) -> Self {
        Self::new(code)
    }
}

pub type ConnectorResult<T> = Result<T, ConnectorError>;
