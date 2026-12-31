use axum::{
    Json,
    extract::rejection::JsonRejection,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use peergent::DaemonError;
use serde::Serialize;

/// Public API error with a stable machine code and a safe human message.
#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    pub fn bad_request(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message)
    }

    pub fn unauthenticated() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "Sign in with a one-time link from `peergent web`.",
        )
    }

    pub fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "Internal error",
        )
    }
}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    error: ErrorBody<'a>,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'a str,
    message: &'a str,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = ErrorEnvelope {
            error: ErrorBody {
                code: self.code,
                message: &self.message,
            },
        };
        (self.status, Json(body)).into_response()
    }
}

fn safe_detail(input: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for ch in input.chars().take(max_chars) {
        match ch {
            '\n' | '\t' => out.push(' '),
            c if c.is_control() || peergent_core::is_invisible_format_char(c) => {
                out.push_str(&format!("\\u{{{:X}}}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

impl From<DaemonError> for ApiError {
    fn from(err: DaemonError) -> Self {
        match err {
            DaemonError::RelationshipNotFound(_) => ApiError::new(
                StatusCode::NOT_FOUND,
                "relationship_not_found",
                "Relationship not found.",
            ),
            DaemonError::ApprovalNotFound(_) => ApiError::new(
                StatusCode::NOT_FOUND,
                "approval_not_found",
                "Approval not found.",
            ),
            DaemonError::RuleProposalNotFound(_) => ApiError::new(
                StatusCode::NOT_FOUND,
                "proposal_not_found",
                "Rule proposal not found.",
            ),
            DaemonError::OngoingJobNotFound(_) => ApiError::new(
                StatusCode::NOT_FOUND,
                "job_not_found",
                "Ongoing job not found.",
            ),
            DaemonError::SuggestionNotFound(_) => ApiError::new(
                StatusCode::NOT_FOUND,
                "suggestion_not_found",
                "Standing-rule suggestion not found.",
            ),
            DaemonError::RelationshipNotActive => ApiError::new(
                StatusCode::CONFLICT,
                "relationship_inactive",
                "Relationship is not active.",
            ),
            DaemonError::LegacyRelationship => ApiError::new(
                StatusCode::CONFLICT,
                "legacy_relationship",
                "Relationship uses legacy protocol v2; re-pair both sides to upgrade.",
            ),
            DaemonError::ApprovalAlreadyResolved(_) => ApiError::new(
                StatusCode::CONFLICT,
                "approval_resolved",
                "Approval is already resolved.",
            ),
            DaemonError::ApprovalClaimLost(_) => ApiError::new(
                StatusCode::CONFLICT,
                "approval_claim_lost",
                "Approval claim was lost to another resolver.",
            ),
            DaemonError::DraftIntegrity(_) => ApiError::new(
                StatusCode::CONFLICT,
                "draft_integrity_failed",
                "Held draft failed its integrity check.",
            ),
            DaemonError::RuleProposalAlreadyResolved(_) => ApiError::new(
                StatusCode::CONFLICT,
                "proposal_resolved",
                "Rule proposal is already resolved.",
            ),
            DaemonError::RuleProposalHashMismatch { .. } => ApiError::new(
                StatusCode::CONFLICT,
                "proposal_hash_mismatch",
                "Rule proposal hash does not match the current card.",
            ),
            DaemonError::ActiveOngoingJobExists(_) => ApiError::new(
                StatusCode::CONFLICT,
                "active_job_exists",
                "An active ongoing job already exists for this relationship.",
            ),
            DaemonError::InviteExpired => ApiError::new(
                StatusCode::CONFLICT,
                "invite_expired",
                "Invite has expired.",
            ),
            DaemonError::InviteUnavailable => ApiError::new(
                StatusCode::CONFLICT,
                "invite_unavailable",
                "Invite is unavailable or already consumed.",
            ),
            DaemonError::SasRejected | DaemonError::PeerRejected(_) => ApiError::new(
                StatusCode::CONFLICT,
                "pairing_rejected",
                "Pairing was rejected.",
            ),
            DaemonError::RuleAuthoring(err) => ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                err.code(),
                safe_detail(&err.to_string(), 300),
            ),
            DaemonError::RuleValidation(err) => ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                err.code(),
                safe_detail(&err.to_string(), 300),
            ),
            DaemonError::JobValidation(err) => ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                err.code(),
                safe_detail(&err.to_string(), 300),
            ),
            DaemonError::ApprovalCitation(err) | DaemonError::RuleConfirmationCitation(err) => {
                ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    err.code(),
                    safe_detail(&err.to_string(), 300),
                )
            }
            DaemonError::QuickReplyValidation(err) => ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                err.code(),
                safe_detail(&err.to_string(), 300),
            ),
            DaemonError::QuickReplyNotFound(_) => ApiError::new(
                StatusCode::NOT_FOUND,
                "quick_reply_not_found",
                "Quick reply not found.",
            ),
            DaemonError::QuickReplyLimit(scope) => ApiError::new(
                StatusCode::CONFLICT,
                match scope {
                    "per_relationship" => "quick_reply_limit_per_relationship",
                    "global" => "quick_reply_limit_global",
                    _ => "quick_reply_limit_stored",
                },
                "Quick reply limit reached.",
            ),
            DaemonError::QuickReplyStale => ApiError::new(
                StatusCode::CONFLICT,
                "template_stale",
                "Quick reply preview is stale; refresh and confirm again.",
            ),
            DaemonError::FlagLatchChanged => ApiError::new(
                StatusCode::CONFLICT,
                "flag_latch_changed",
                "The flagged-inbound hold changed; review the current flagged message and retry.",
            ),
            DaemonError::QuickReplyBlocked(_) => ApiError::new(
                StatusCode::CONFLICT,
                "quick_reply_blocked",
                "Quick reply is blocked by the current outbound policy.",
            ),
            DaemonError::InvalidRequest(message) => ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_request",
                safe_detail(&message, 300),
            ),
            DaemonError::Broker(message) => ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "broker_unavailable",
                safe_detail(&message, 300),
            ),
            DaemonError::Transport(_)
            | DaemonError::Timeout
            | DaemonError::MissingPeerAddress
            | DaemonError::TransportDisabled
            | DaemonError::Postbox(_) => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "delivery_failed",
                "Delivery failed; the held draft remains pending.",
            ),
            DaemonError::PostboxNotConfigured => ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_request",
                "Postbox is not configured.",
            ),
            DaemonError::ConnectorValidation(err) => ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                err.code(),
                "Connector request is invalid.",
            ),
            DaemonError::ConnectorGrantNotFound(_) => ApiError::new(
                StatusCode::NOT_FOUND,
                "connector_grant_not_found",
                "Connector grant not found.",
            ),
            DaemonError::ConnectorGrantStale => ApiError::new(
                StatusCode::CONFLICT,
                "connector_grant_stale",
                "Connector grant changed; refresh and confirm again.",
            ),
            DaemonError::ConnectorAccountNotFound => ApiError::new(
                StatusCode::NOT_FOUND,
                "account_not_found",
                "Connector account not found.",
            ),
            DaemonError::ConnectorCapabilityNotGranted => ApiError::new(
                StatusCode::FORBIDDEN,
                "capability_not_granted",
                "Relationship does not grant calendar.freebusy.read.",
            ),
            DaemonError::ConnectorGrantLimit(_) => ApiError::new(
                StatusCode::CONFLICT,
                "connector_grant_limit",
                "Connector grant limit reached.",
            ),
            DaemonError::ConnectorCatalog(state) => ApiError::new(
                StatusCode::CONFLICT,
                "connector_catalog_unavailable",
                format!("Connector catalog is {state}."),
            ),
            DaemonError::ConnectorVaultMissing => ApiError::new(
                StatusCode::CONFLICT,
                "connector_unavailable",
                "Connector vault is not configured.",
            ),
            DaemonError::ConnectorUnavailable(_) => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "connector_unavailable",
                "Connector is unavailable.",
            ),
            DaemonError::ConnectorRollbackFailed => ApiError::internal(),
            DaemonError::Store(_)
            | DaemonError::Crypto(_)
            | DaemonError::Core(_)
            | DaemonError::Llm(_)
            | DaemonError::Acp(_)
            | DaemonError::Io(_)
            | DaemonError::Json(_)
            | DaemonError::AlreadyInitialized(_)
            | DaemonError::NotInitialized(_)
            | DaemonError::IdentityMismatch
            | DaemonError::IdentityBusy
            | DaemonError::DeviceEnrollmentUnavailable
            | DaemonError::DeviceEnrollmentExpired
            | DaemonError::DeviceEnrollmentRejected(_)
            | DaemonError::DeviceNotFound(_)
            | DaemonError::DeviceNotRevocable(_)
            | DaemonError::Protocol(_)
            | DaemonError::LockPoisoned => ApiError::internal(),
        }
    }
}

/// Convert an axum JSON extractor result into our stable error envelope.
pub fn parse_json<T: serde::de::DeserializeOwned>(
    payload: Result<Json<T>, JsonRejection>,
) -> Result<T, ApiError> {
    match payload {
        Ok(Json(value)) => Ok(value),
        Err(rejection) => {
            let status = rejection.status();
            if status == StatusCode::PAYLOAD_TOO_LARGE {
                return Err(ApiError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "payload_too_large",
                    "Request body is too large.",
                ));
            }
            if status == StatusCode::UNSUPPORTED_MEDIA_TYPE {
                return Err(ApiError::new(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "unsupported_media_type",
                    "Content-Type must be application/json.",
                ));
            }
            if matches!(rejection, JsonRejection::JsonSyntaxError(_)) {
                return Err(ApiError::bad_request(
                    "invalid_json",
                    "Request body is not valid JSON.",
                ));
            }
            Err(ApiError::bad_request(
                "invalid_request",
                "Request JSON is missing required fields or has unexpected fields.",
            ))
        }
    }
}

/// Server startup errors (never exposes bootstrap/session secrets).
#[derive(Debug, thiserror::Error)]
pub enum WebError {
    #[error("web bind address must be loopback 127.0.0.1 or ::1: {0}")]
    InvalidBind(String),
    #[error("invalid --public-url: {0}")]
    InvalidPublicUrl(String),
    #[error("failed to bind web listener: {0}")]
    Bind(#[from] std::io::Error),
    #[error("daemon error: {0}")]
    Daemon(#[from] DaemonError),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connector_rollback_failed_maps_to_closed_internal_500() {
        let err = ApiError::from(DaemonError::ConnectorRollbackFailed);
        assert_eq!(err.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(err.code, "internal_error");
        assert_eq!(err.message, "Internal error");
        assert!(!err.message.contains("connector"));
        assert!(!err.message.contains("rollback"));
    }
}
