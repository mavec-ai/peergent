//! Typed Postbox relay errors and wire error codes.

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Stable error codes exchanged in [`crate::PostboxResponse::Error`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostboxErrorCode {
    InvalidRequest,
    UnsupportedVersion,
    InvalidRecord,
    RecordTooLarge,
    Expired,
    Conflict,
    QuotaExceeded,
    TooManyRoutingIds,
    InternalError,
}

impl PostboxErrorCode {
    /// Stable snake_case wire/audit name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::UnsupportedVersion => "unsupported_version",
            Self::InvalidRecord => "invalid_record",
            Self::RecordTooLarge => "record_too_large",
            Self::Expired => "expired",
            Self::Conflict => "conflict",
            Self::QuotaExceeded => "quota_exceeded",
            Self::TooManyRoutingIds => "too_many_routing_ids",
            Self::InternalError => "internal_error",
        }
    }
}

impl fmt::Display for PostboxErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Client-side Postbox failures. The enum is payload-free (except the relay error
/// code) so Display never leaks ciphertext, routing/deposit IDs, or raw peer text.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PostboxError {
    #[error("invalid postbox endpoint (expected tcp://host:port)")]
    Endpoint,
    #[error("postbox I/O error")]
    Io,
    #[error("postbox I/O timed out")]
    Timeout,
    #[error("postbox frame exceeds size limit")]
    FrameTooLarge,
    #[error("postbox protocol error")]
    Protocol,
    #[error("postbox connection closed")]
    ConnectionClosed,
    #[error("postbox server error: {0}")]
    Server(PostboxErrorCode),
}

impl PostboxError {
    /// Retryable transport/transient failures. Everything else is terminal for the
    /// caller's delivery logic (`Server(Expired)` expires the outbox row; permanent
    /// server codes cancel it; [`Self::Endpoint`] and [`Self::FrameTooLarge`] are
    /// configuration/protocol defects).
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Io | Self::Timeout | Self::ConnectionClosed | Self::Protocol => true,
            Self::Server(PostboxErrorCode::QuotaExceeded | PostboxErrorCode::InternalError) => true,
            Self::Endpoint | Self::FrameTooLarge | Self::Server(_) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retryable_classification_is_exact() {
        for err in [
            PostboxError::Io,
            PostboxError::Timeout,
            PostboxError::ConnectionClosed,
            PostboxError::Protocol,
            PostboxError::Server(PostboxErrorCode::QuotaExceeded),
            PostboxError::Server(PostboxErrorCode::InternalError),
        ] {
            assert!(err.is_retryable(), "{err:?} should be retryable");
        }
        for err in [
            PostboxError::Endpoint,
            PostboxError::FrameTooLarge,
            PostboxError::Server(PostboxErrorCode::InvalidRequest),
            PostboxError::Server(PostboxErrorCode::UnsupportedVersion),
            PostboxError::Server(PostboxErrorCode::InvalidRecord),
            PostboxError::Server(PostboxErrorCode::RecordTooLarge),
            PostboxError::Server(PostboxErrorCode::Expired),
            PostboxError::Server(PostboxErrorCode::Conflict),
            PostboxError::Server(PostboxErrorCode::TooManyRoutingIds),
        ] {
            assert!(!err.is_retryable(), "{err:?} should not be retryable");
        }
    }

    #[test]
    fn error_codes_use_stable_snake_case() {
        assert_eq!(
            serde_json::to_string(&PostboxErrorCode::TooManyRoutingIds).unwrap(),
            "\"too_many_routing_ids\""
        );
        assert_eq!(
            serde_json::from_str::<PostboxErrorCode>("\"quota_exceeded\"").unwrap(),
            PostboxErrorCode::QuotaExceeded
        );
        assert!(serde_json::from_str::<PostboxErrorCode>("\"nope\"").is_err());
    }
}
