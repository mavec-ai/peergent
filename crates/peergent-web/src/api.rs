use std::sync::Arc;

use axum::{
    Json,
    extract::{Extension, State},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

use crate::{
    WebState,
    auth::{AuthContext, BootstrapAttemptError, clear_cookie_header, session_cookie_header},
    error::{ApiError, parse_json},
    util::now_ms,
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapRequest {
    pub token: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionResponse {
    pub csrf_token: String,
    pub agent_id: String,
    pub display_name: String,
    pub version: String,
    pub protocol_version: u32,
    pub expires_at_ms: u64,
}

fn session_response(state: &WebState, csrf_token: String, expires_at_ms: u64) -> SessionResponse {
    SessionResponse {
        csrf_token,
        agent_id: state.daemon.agent_id().to_string(),
        display_name: state.daemon.display_name().to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        protocol_version: peergent::PROTOCOL_VERSION,
        expires_at_ms,
    }
}

fn rate_limited_response() -> Response {
    let mut response = (
        StatusCode::TOO_MANY_REQUESTS,
        Json(serde_json::json!({
            "error": {
                "code": "rate_limited",
                "message": "Too many sign-in attempts. Try again later."
            }
        })),
    )
        .into_response();
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
    response
}

pub async fn bootstrap(
    State(state): State<Arc<WebState>>,
    payload: Result<Json<BootstrapRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let request = match parse_json(payload) {
        Ok(request) => request,
        Err(error) => return error.into_response(),
    };
    let now = now_ms();
    match state.auth.consume_bootstrap(&request.token, now) {
        Ok(()) => {
            let session = state.auth.create_session(now);
            let max_age_secs = session
                .expires_at_ms
                .saturating_sub(now)
                .div_ceil(1000)
                .clamp(1, 86_400);
            let cookie =
                session_cookie_header(&session.raw_token, state.access.public_mode(), max_age_secs);
            let mut response = Json(session_response(
                &state,
                session.csrf_token,
                session.expires_at_ms,
            ))
            .into_response();
            if let Ok(value) = HeaderValue::from_str(&cookie) {
                response.headers_mut().append(header::SET_COOKIE, value);
            }
            response
        }
        Err(BootstrapAttemptError::RateLimited) => rate_limited_response(),
        Err(BootstrapAttemptError::Invalid) => ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_bootstrap",
            "Sign-in link is invalid or expired.",
        )
        .into_response(),
    }
}

pub async fn session(
    State(state): State<Arc<WebState>>,
    Extension(ctx): Extension<AuthContext>,
) -> Json<SessionResponse> {
    Json(session_response(&state, ctx.csrf_token, ctx.expires_at_ms))
}

pub async fn logout(
    State(state): State<Arc<WebState>>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    state.auth.remove_session(&ctx.session_key);
    let mut response = Json(serde_json::json!({"ok": true})).into_response();
    if let Ok(value) = HeaderValue::from_str(&clear_cookie_header(state.access.public_mode())) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}
