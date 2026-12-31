use std::sync::Arc;

use axum::{
    Json,
    extract::{Extension, Path, Query, State, rejection::QueryRejection},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    WebState,
    auth::{AuthContext, BootstrapAttemptError, clear_cookie_header, session_cookie_header},
    dto::{
        ApprovalResponse, ApprovalsResponse, AuditResponse, AuditVerifyResponse, DoctorView,
        InboundListenerView, JobsResponse, MessagesResponse, PairingSessionResponse,
        PairingSessionsResponse, PeerResponse, PeersResponse, RulesResponse, StatusView,
        TemplatesResponse, UserMessageView, UserMessagesResponse,
    },
    error::{ApiError, parse_json},
    pairing::HostStart,
    util::now_ms,
    views,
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

/// JSON-enveloped 405 for defined routes called with the wrong HTTP method.
pub async fn method_not_allowed() -> ApiError {
    ApiError::new(
        StatusCode::METHOD_NOT_ALLOWED,
        "method_not_allowed",
        "Method not allowed for this route.",
    )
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
            // The cookie lives for the session's absolute lifetime cap (default 24h),
            // not the shorter sliding idle window; server-side idle/absolute expiry
            // remains authoritative.
            let max_age_secs = state
                .options
                .session_absolute_ms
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
    // Wake open SSE streams so they revalidate and close promptly without a change.
    state.events.notify();
    let mut response = Json(serde_json::json!({"ok": true})).into_response();
    if let Ok(value) = HeaderValue::from_str(&clear_cookie_header(state.access.public_mode())) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalsQuery {
    pub peer: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditQuery {
    pub peer: Option<String>,
    pub event: Option<String>,
    pub job: Option<String>,
    pub limit: Option<usize>,
}

fn parse_query<T: DeserializeOwned>(
    query: Result<Query<T>, QueryRejection>,
) -> Result<T, ApiError> {
    match query {
        Ok(Query(value)) => Ok(value),
        Err(_) => Err(ApiError::bad_request(
            "invalid_request",
            "Invalid query parameters.",
        )),
    }
}

fn validate_filter(label: &str, value: Option<&str>) -> Result<(), ApiError> {
    if let Some(value) = value
        && (value.len() > 128 || value.chars().any(char::is_control))
    {
        return Err(ApiError::bad_request(
            "invalid_request",
            format!("Invalid {label} filter."),
        ));
    }
    Ok(())
}

fn validate_id(label: &str, value: &str) -> Result<(), ApiError> {
    if value.is_empty() || value.len() > 128 || value.chars().any(char::is_control) {
        return Err(ApiError::bad_request(
            "invalid_request",
            format!("Invalid {label}."),
        ));
    }
    Ok(())
}

// Placeholder listener integration until the pairing manager lands (Task 4).
fn listener_views(state: &WebState) -> Vec<InboundListenerView> {
    state.pairing.listener_views()
}

fn inbound_listener_active(state: &WebState, peer_agent_id: &str, relationship_id: &str) -> bool {
    state.pairing.inbound_active(peer_agent_id, relationship_id)
}

fn scoped_pending_for(
    daemon: &peergent::Daemon,
    peer: &peergent::StoredRelationship,
) -> Result<usize, ApiError> {
    if !matches!(
        peer.relationship.state,
        peergent_core::RelationshipState::Active | peergent_core::RelationshipState::Paused
    ) {
        return Ok(0);
    }
    Ok(daemon
        .pending_approvals()?
        .into_iter()
        .filter(|approval| approval.relationship_id == peer.relationship.id)
        .count())
}

pub async fn status(State(state): State<Arc<WebState>>) -> Result<Json<StatusView>, ApiError> {
    let now = now_ms();
    let view = views::status_view(&state.daemon, now, listener_views(&state))?;
    Ok(Json(view))
}

pub async fn doctor(State(state): State<Arc<WebState>>) -> Result<Json<DoctorView>, ApiError> {
    let now = now_ms();
    let status = views::status_view(&state.daemon, now, listener_views(&state))?;
    let view = views::doctor_view(&state.daemon, status, now);
    Ok(Json(view))
}

pub async fn peers(State(state): State<Arc<WebState>>) -> Result<Json<PeersResponse>, ApiError> {
    let now = now_ms();
    let state_clone = state.clone();
    let peers = views::list_peer_views(&state.daemon, now, &|peer, rel| {
        inbound_listener_active(&state_clone, peer, rel)
    })?;
    Ok(Json(PeersResponse { peers }))
}

pub async fn peer_detail(
    State(state): State<Arc<WebState>>,
    Path(peer): Path<String>,
) -> Result<Json<PeerResponse>, ApiError> {
    validate_id("peer", &peer)?;
    let stored = state.daemon.peer(&peer)?;
    let pending = scoped_pending_for(&state.daemon, &stored)?;
    let inbound = inbound_listener_active(&state, &peer, &stored.relationship.id);
    let view = views::peer_view(&state.daemon, &stored, pending, inbound, now_ms())?;
    Ok(Json(PeerResponse { peer: view }))
}

pub async fn peer_messages(
    State(state): State<Arc<WebState>>,
    Path(peer): Path<String>,
) -> Result<Json<MessagesResponse>, ApiError> {
    validate_id("peer", &peer)?;
    let messages = state.daemon.messages(&peer)?;
    Ok(Json(views::messages_response(&state.daemon, &messages)))
}

pub async fn peer_rules(
    State(state): State<Arc<WebState>>,
    Path(peer): Path<String>,
) -> Result<Json<RulesResponse>, ApiError> {
    validate_id("peer", &peer)?;
    let view = views::rules_response(&state.daemon, &peer, now_ms())?;
    Ok(Json(view))
}

pub async fn peer_user_messages(
    State(state): State<Arc<WebState>>,
    Path(peer): Path<String>,
) -> Result<Json<UserMessagesResponse>, ApiError> {
    validate_id("peer", &peer)?;
    let messages = state.daemon.user_messages(&peer)?;
    Ok(Json(UserMessagesResponse {
        messages: messages
            .iter()
            .map(views::user_message_view)
            .collect::<Vec<UserMessageView>>(),
    }))
}

pub async fn peer_jobs(
    State(state): State<Arc<WebState>>,
    Path(peer): Path<String>,
) -> Result<Json<JobsResponse>, ApiError> {
    validate_id("peer", &peer)?;
    let view = views::jobs_response(&state.daemon, &peer, now_ms())?;
    Ok(Json(view))
}

pub async fn approvals(
    State(state): State<Arc<WebState>>,
    query: Result<Query<ApprovalsQuery>, QueryRejection>,
) -> Result<Json<ApprovalsResponse>, ApiError> {
    let query = parse_query(query)?;
    validate_filter("peer", query.peer.as_deref())?;
    if let Some(peer) = &query.peer {
        let _ = state.daemon.peer(peer)?;
    }
    let scoped = views::actionable_pending_approvals(&state.daemon)?;
    let approvals = scoped
        .into_iter()
        .filter(|(approval, _, _)| {
            query
                .peer
                .as_deref()
                .is_none_or(|peer| approval.peer_agent_id == peer)
        })
        .map(|(approval, peer, blocked)| {
            let mut view =
                views::approval_view(&approval, Some(&peer), &peer.relationship.peer_display_name);
            view.blocked_reason = blocked;
            view.quick_reply_provenance =
                views::approval_quick_reply_provenance_view(&state.daemon, &approval.id, now_ms());
            view
        })
        .collect();
    Ok(Json(ApprovalsResponse { approvals }))
}

pub async fn approval_detail(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
) -> Result<Json<ApprovalResponse>, ApiError> {
    validate_id("approval", &id)?;
    let approval = state
        .daemon
        .approval(&id)?
        .ok_or_else(|| ApiError::from(peergent::DaemonError::ApprovalNotFound(id.clone())))?;
    let view = views::approval_view_for(&state.daemon, &approval)?;
    Ok(Json(ApprovalResponse { approval: view }))
}

pub async fn audit(
    State(state): State<Arc<WebState>>,
    query: Result<Query<AuditQuery>, QueryRejection>,
) -> Result<Json<AuditResponse>, ApiError> {
    let query = parse_query(query)?;
    validate_filter("peer", query.peer.as_deref())?;
    validate_filter("event", query.event.as_deref())?;
    validate_filter("job", query.job.as_deref())?;
    let limit = query.limit.unwrap_or(100);
    if !(1..=500).contains(&limit) {
        return Err(ApiError::bad_request(
            "invalid_request",
            "limit must be within 1..=500.",
        ));
    }
    let peer_filter = match query.peer.as_deref() {
        Some(peer) => {
            let _ = state.daemon.peer(peer)?;
            let rel_ids = state.daemon.peer_relationship_ids(peer)?;
            Some((peer.to_string(), rel_ids))
        }
        None => None,
    };
    let peer_ref = peer_filter
        .as_ref()
        .map(|(peer, rel_ids)| (peer.as_str(), rel_ids.as_slice()));
    let (entries, total_matched) = state.daemon.audit_page(
        query.event.as_deref(),
        query.job.as_deref(),
        peer_ref,
        limit,
    )?;
    let event_options = state.daemon.audit_event_names()?;
    Ok(Json(AuditResponse {
        entries: entries.iter().map(views::audit_entry_view).collect(),
        total_matched,
        limit,
        event_options,
    }))
}

pub async fn audit_verify(
    State(state): State<Arc<WebState>>,
) -> Result<Json<AuditVerifyResponse>, ApiError> {
    let entries = state.daemon.audit_verify()?;
    Ok(Json(AuditVerifyResponse { ok: true, entries }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PairingHostRequest {
    pub display_name: Option<String>,
    pub listen: Option<String>,
    pub advertise: Option<String>,
    pub ttl_hours: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PairingJoinRequest {
    pub invite: String,
    pub listen: Option<String>,
    pub advertise: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairingDecisionRequest {
    pub accept: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmptyRequest {}

pub async fn pairing_sessions(State(state): State<Arc<WebState>>) -> Json<PairingSessionsResponse> {
    Json(PairingSessionsResponse {
        sessions: state.pairing.list(),
    })
}

pub async fn pairing_host(
    State(state): State<Arc<WebState>>,
    payload: Result<Json<PairingHostRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<(StatusCode, Json<PairingSessionResponse>), ApiError> {
    let request = parse_json(payload)?;
    let session = state
        .pairing
        .start_host(HostStart {
            display_name: request.display_name,
            listen: request.listen,
            advertise: request.advertise,
            ttl_hours: request.ttl_hours,
        })
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(PairingSessionResponse { session }),
    ))
}

pub async fn pairing_join(
    State(state): State<Arc<WebState>>,
    payload: Result<Json<PairingJoinRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<(StatusCode, Json<PairingSessionResponse>), ApiError> {
    let request = parse_json(payload)?;
    let session = state
        .pairing
        .start_join(&request.invite, request.listen, request.advertise)?;
    Ok((
        StatusCode::CREATED,
        Json(PairingSessionResponse { session }),
    ))
}

pub async fn pairing_session(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
) -> Result<Json<PairingSessionResponse>, ApiError> {
    validate_id("pairing session", &id)?;
    let session = state.pairing.get(&id)?;
    Ok(Json(PairingSessionResponse { session }))
}

pub async fn pairing_decision(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    payload: Result<Json<PairingDecisionRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<PairingSessionResponse>, ApiError> {
    validate_id("pairing session", &id)?;
    let request = parse_json(payload)?;
    let session = state.pairing.decide(&id, request.accept)?;
    Ok(Json(PairingSessionResponse { session }))
}

pub async fn pairing_cancel(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    payload: Result<Json<EmptyRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<PairingSessionResponse>, ApiError> {
    validate_id("pairing session", &id)?;
    let _: EmptyRequest = parse_json(payload)?;
    let session = state.pairing.cancel(&id)?;
    Ok(Json(PairingSessionResponse { session }))
}

pub async fn peer_templates(
    State(state): State<Arc<WebState>>,
    Path(peer): Path<String>,
) -> Result<Json<TemplatesResponse>, ApiError> {
    validate_id("peer", &peer)?;
    let stored = state.daemon.peer(&peer)?;
    let now = now_ms();
    let templates = state.daemon.list_quick_reply_templates(&peer)?;
    let templates = templates
        .iter()
        .map(|template| {
            views::quick_reply_template_view(
                template,
                Some(&stored),
                &stored.relationship.peer_display_name,
                now,
            )
        })
        .collect();
    let flagged_inbound = state
        .daemon
        .quick_reply_flag_latch(&peer)?
        .as_ref()
        .map(views::flag_latch_view);
    Ok(Json(TemplatesResponse {
        templates,
        flagged_inbound,
    }))
}
