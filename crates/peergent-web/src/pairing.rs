use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use axum::http::StatusCode;
use peergent::{Daemon, DaemonError, PairingHost, PairingPrompt, TransportListener, util::now_ms};
use tokio::runtime::Builder;

use crate::{
    dto::{
        EndpointDto, InboundListenerView, PairingErrorView, PairingPeerView, PairingPromptView,
        PairingReplacementView, PairingSasView, PairingSessionView, PeerView,
    },
    error::ApiError,
    events::RevisionBus,
    views,
};

const HUMAN_CONFIRM_TIMEOUT: Duration = Duration::from_secs(300);
const ACTIVE_STATE_CAP_ERROR: &str = "pairing_limit";
const SETUP_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionRole {
    Host,
    Join,
}

impl SessionRole {
    fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Join => "join",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionState {
    Starting,
    Waiting,
    Dialing,
    AwaitingConfirmation,
    Pairing,
    Paired,
    Rejected,
    Cancelled,
    Expired,
    Failed,
}

impl SessionState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Waiting => "waiting",
            Self::Dialing => "dialing",
            Self::AwaitingConfirmation => "awaiting_confirmation",
            Self::Pairing => "pairing",
            Self::Paired => "paired",
            Self::Rejected => "rejected",
            Self::Cancelled => "cancelled",
            Self::Expired => "expired",
            Self::Failed => "failed",
        }
    }

    fn is_active(self) -> bool {
        matches!(
            self,
            Self::Starting
                | Self::Waiting
                | Self::Dialing
                | Self::AwaitingConfirmation
                | Self::Pairing
        )
    }

    fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Paired | Self::Rejected | Self::Cancelled | Self::Expired | Self::Failed
        )
    }
}

#[derive(Default)]
struct CancelSignal {
    cancelled: AtomicBool,
    notify: tokio::sync::Notify,
}

impl CancelSignal {
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

async fn wait_cancelled(signal: &CancelSignal) {
    loop {
        if signal.is_cancelled() {
            return;
        }
        let notified = signal.notify.notified();
        if signal.is_cancelled() {
            return;
        }
        notified.await;
    }
}

struct SessionInner {
    state: SessionState,
    invite_link: Option<String>,
    expires_at_ms: Option<u64>,
    prompt: Option<PairingPromptView>,
    peer: Option<PeerView>,
    inbound_endpoints: Option<Vec<EndpointDto>>,
    error: Option<PairingErrorView>,
    created_at_ms: u64,
    updated_at_ms: u64,
    decision_tx: Option<std::sync::mpsc::Sender<bool>>,
}

struct PairingSession {
    id: String,
    role: SessionRole,
    inner: Mutex<SessionInner>,
    cancel: Arc<CancelSignal>,
    events: Arc<RevisionBus>,
}

impl PairingSession {
    fn new(id: String, role: SessionRole, events: Arc<RevisionBus>) -> Self {
        let now = now_ms();
        Self {
            id,
            role,
            inner: Mutex::new(SessionInner {
                state: SessionState::Starting,
                invite_link: None,
                expires_at_ms: None,
                prompt: None,
                peer: None,
                inbound_endpoints: None,
                error: None,
                created_at_ms: now,
                updated_at_ms: now,
                decision_tx: None,
            }),
            cancel: Arc::new(CancelSignal::default()),
            events,
        }
    }

    fn view(&self) -> PairingSessionView {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        PairingSessionView {
            session_id: self.id.clone(),
            role: self.role.as_str().to_string(),
            state: inner.state.as_str().to_string(),
            invite_link: inner.invite_link.clone(),
            expires_at_ms: inner.expires_at_ms,
            prompt: inner.prompt.clone(),
            peer: inner.peer.clone(),
            inbound_endpoints: inner.inbound_endpoints.clone(),
            error: inner.error.clone(),
            created_at_ms: inner.created_at_ms,
            updated_at_ms: inner.updated_at_ms,
        }
    }

    fn set_state(&self, state: SessionState, error: Option<PairingErrorView>) {
        {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if inner.state.is_terminal() && state != SessionState::Failed {
                // Never overwrite a terminal decision (reject/cancel/expired).
                return;
            }
            if inner.state == SessionState::Cancelled || inner.state == SessionState::Rejected {
                return;
            }
            inner.state = state;
            inner.updated_at_ms = now_ms();
            if state.is_terminal() {
                inner.invite_link = None;
                inner.prompt = None;
                inner.decision_tx = None;
            }
            if error.is_some() {
                inner.error = error;
            }
        }
        self.events.notify();
    }

    fn finish_wait_error(&self, err: &DaemonError) {
        let (code, message) = pairing_error_for(err);
        let invite_wait_error = matches!(
            err,
            DaemonError::InviteExpired | DaemonError::InviteUnavailable
        );
        let state = if invite_wait_error && self.role == SessionRole::Host {
            SessionState::Expired
        } else if code == "pairing_rejected" {
            SessionState::Rejected
        } else {
            SessionState::Failed
        };
        {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if inner.state.is_terminal() {
                return;
            }
            inner.state = state;
            inner.updated_at_ms = now_ms();
            inner.invite_link = None;
            inner.prompt = None;
            inner.decision_tx = None;
            inner.error = Some(PairingErrorView {
                code: code.to_string(),
                message: message.to_string(),
            });
        }
        self.events.notify();
    }

    fn fail_with_code(&self, code: &str, message: &str) {
        self.set_state(
            SessionState::Failed,
            Some(PairingErrorView {
                code: code.to_string(),
                message: message.to_string(),
            }),
        );
    }

    fn set_waiting(&self, invite_link: String, expires_at_ms: u64) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.state != SessionState::Starting || self.cancel.is_cancelled() {
            return false;
        }
        inner.state = SessionState::Waiting;
        inner.invite_link = Some(invite_link);
        inner.expires_at_ms = Some(expires_at_ms);
        inner.updated_at_ms = now_ms();
        drop(inner);
        self.events.notify();
        true
    }

    fn set_dialing(&self) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.state != SessionState::Starting || self.cancel.is_cancelled() {
            return false;
        }
        inner.state = SessionState::Dialing;
        inner.updated_at_ms = now_ms();
        drop(inner);
        self.events.notify();
        true
    }

    fn set_paired(&self, peer: Option<PeerView>, endpoints: Vec<EndpointDto>) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.state.is_terminal() || self.cancel.is_cancelled() {
            return false;
        }
        inner.state = SessionState::Paired;
        inner.updated_at_ms = now_ms();
        inner.invite_link = None;
        inner.prompt = None;
        inner.decision_tx = None;
        inner.peer = peer;
        inner.inbound_endpoints = Some(endpoints);
        drop(inner);
        self.events.notify();
        true
    }
}

struct ListenerEntry {
    listener_id: String,
    relationship_id: String,
    peer_agent_id: String,
    endpoints: Vec<EndpointDto>,
    cancel: Arc<CancelSignal>,
}

/// Pairing session manager + process-lifetime inbound listener registry.
pub struct PairingManager {
    daemon: Daemon,
    events: Arc<RevisionBus>,
    sessions: Arc<Mutex<HashMap<String, Arc<PairingSession>>>>,
    listeners: Arc<Mutex<HashMap<String, ListenerEntry>>>,
    max_active: usize,
    retention_ms: u64,
}

pub struct HostStart {
    pub display_name: Option<String>,
    pub listen: Option<String>,
    pub advertise: Option<String>,
    pub ttl_hours: Option<u64>,
}

impl PairingManager {
    pub fn new(
        daemon: Daemon,
        events: Arc<RevisionBus>,
        max_active: usize,
        retention_ms: u64,
    ) -> Self {
        Self {
            daemon,
            events,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            listeners: Arc::new(Mutex::new(HashMap::new())),
            max_active: max_active.max(1),
            retention_ms,
        }
    }

    pub fn listener_views(&self) -> Vec<InboundListenerView> {
        let listeners = self.listeners.lock().unwrap_or_else(|e| e.into_inner());
        let mut views: Vec<InboundListenerView> = listeners
            .values()
            .map(|entry| InboundListenerView {
                listener_id: entry.listener_id.clone(),
                peer_agent_id: entry.peer_agent_id.clone(),
                relationship_id: entry.relationship_id.clone(),
                endpoints: entry.endpoints.clone(),
            })
            .collect();
        views.sort_by(|left, right| left.listener_id.cmp(&right.listener_id));
        views
    }

    pub fn inbound_active(&self, peer_agent_id: &str, relationship_id: &str) -> bool {
        let listeners = self.listeners.lock().unwrap_or_else(|e| e.into_inner());
        listeners.values().any(|entry| {
            entry.peer_agent_id == peer_agent_id && entry.relationship_id == relationship_id
        })
    }

    fn active_session_count(sessions: &HashMap<String, Arc<PairingSession>>) -> usize {
        sessions
            .values()
            .filter(|session| {
                let inner = session.inner.lock().unwrap_or_else(|e| e.into_inner());
                inner.state.is_active()
            })
            .count()
    }

    fn insert_session(&self, session: Arc<PairingSession>) -> Result<(), ApiError> {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if Self::active_session_count(&sessions) >= self.max_active {
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                ACTIVE_STATE_CAP_ERROR,
                "Too many active pairing sessions; cancel an existing session first.",
            ));
        }
        sessions.insert(session.id.clone(), session);
        Ok(())
    }

    pub fn list(&self) -> Vec<PairingSessionView> {
        let sessions: Vec<Arc<PairingSession>> = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        let mut views: Vec<PairingSessionView> = sessions.iter().map(|s| s.view()).collect();
        views.sort_by(|left, right| {
            right
                .created_at_ms
                .cmp(&left.created_at_ms)
                .then_with(|| right.session_id.cmp(&left.session_id))
        });
        views
    }

    pub fn get(&self, session_id: &str) -> Result<PairingSessionView, ApiError> {
        let session = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(session_id)
            .cloned()
            .ok_or_else(pairing_session_not_found)?;
        Ok(session.view())
    }

    fn remove_session(&self, session_id: &str) {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(session_id);
    }

    pub async fn start_host(&self, request: HostStart) -> Result<PairingSessionView, ApiError> {
        let display = request
            .display_name
            .unwrap_or_else(|| self.daemon.display_name().to_string());
        let display = display.trim().to_string();
        if display.is_empty()
            || display.chars().count() > 80
            || display.chars().any(char::is_control)
        {
            return Err(ApiError::bad_request(
                "invalid_request",
                "Display name must be 1..=80 non-control characters.",
            ));
        }
        let ttl_hours = request.ttl_hours.unwrap_or(24);
        if !(1..=168).contains(&ttl_hours) {
            return Err(ApiError::bad_request(
                "invalid_request",
                "ttlHours must be within 1..=168.",
            ));
        }
        let listen = request.listen.unwrap_or_else(|| "127.0.0.1:0".to_string());
        validate_address_field("listen", &listen)?;
        if let Some(advertise) = &request.advertise {
            validate_address_field("advertise", advertise)?;
        }
        let advertise = request.advertise;
        let session = Arc::new(PairingSession::new(
            crate::auth::random_token(),
            SessionRole::Host,
            self.events.clone(),
        ));
        self.insert_session(session.clone())?;
        let (setup_tx, setup_rx) = tokio::sync::oneshot::channel();
        let daemon = self.daemon.clone();
        let events = self.events.clone();
        let listeners_map = self.listeners.clone();
        let session_clone = session.clone();
        let ttl_ms = ttl_hours.saturating_mul(3_600_000);
        let spawn_result = std::thread::Builder::new()
            .name("peergent-pair-host".to_string())
            .spawn(move || {
                run_host_worker(
                    daemon,
                    events,
                    listeners_map,
                    session_clone,
                    listen,
                    advertise,
                    display,
                    ttl_ms,
                    setup_tx,
                );
            });
        if spawn_result.is_err() {
            self.remove_session(&session.id);
            session.cancel.cancel();
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "pairing_setup_failed",
                "Could not start pairing worker.",
            ));
        }
        let setup = tokio::time::timeout(SETUP_TIMEOUT, setup_rx).await;
        match setup {
            Ok(Ok(Ok(()))) => Ok(session.view()),
            _ => {
                session.cancel.cancel();
                // Give the worker a moment to release the listener, then drop record.
                self.remove_session(&session.id);
                Err(ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "pairing_setup_failed",
                    "Could not bind the pairing listener or create an invite.",
                ))
            }
        }
    }

    pub fn start_join(
        &self,
        invite: &str,
        listen: Option<String>,
        advertise: Option<String>,
    ) -> Result<PairingSessionView, ApiError> {
        let invite = invite.trim().to_string();
        if invite.is_empty()
            || invite.len() > 33 * 1024
            || invite.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_invite",
                "Invite link or code is invalid.",
            ));
        }
        let listen = listen.unwrap_or_else(|| "127.0.0.1:0".to_string());
        validate_address_field("listen", &listen)?;
        if let Some(advertise) = &advertise {
            validate_address_field("advertise", advertise)?;
        }
        let session = Arc::new(PairingSession::new(
            crate::auth::random_token(),
            SessionRole::Join,
            self.events.clone(),
        ));
        self.insert_session(session.clone())?;
        let daemon = self.daemon.clone();
        let events = self.events.clone();
        let listeners_map = self.listeners.clone();
        let session_clone = session.clone();
        let spawn_result = std::thread::Builder::new()
            .name("peergent-pair-join".to_string())
            .spawn(move || {
                run_join_worker(
                    daemon,
                    events,
                    listeners_map,
                    session_clone,
                    invite,
                    listen,
                    advertise,
                );
            });
        if spawn_result.is_err() {
            self.remove_session(&session.id);
            session.cancel.cancel();
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "pairing_setup_failed",
                "Could not start pairing worker.",
            ));
        }
        Ok(session.view())
    }

    pub fn decide(&self, session_id: &str, accept: bool) -> Result<PairingSessionView, ApiError> {
        let session = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(session_id)
            .cloned()
            .ok_or_else(pairing_session_not_found)?;
        let changed = {
            let mut inner = session.inner.lock().unwrap_or_else(|e| e.into_inner());
            if inner.state != SessionState::AwaitingConfirmation {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "pairing_not_awaiting_confirmation",
                    "Pairing session is not awaiting confirmation.",
                ));
            }
            inner.state = if accept {
                SessionState::Pairing
            } else {
                SessionState::Rejected
            };
            inner.updated_at_ms = now_ms();
            inner.prompt = None;
            if !accept {
                inner.invite_link = None;
                inner.inbound_endpoints = None;
            }
            if let Some(tx) = inner.decision_tx.take() {
                let _ = tx.send(accept);
            }
            true
        };
        if changed {
            session.events.notify();
        }
        Ok(session.view())
    }

    pub fn cancel(&self, session_id: &str) -> Result<PairingSessionView, ApiError> {
        let session = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(session_id)
            .cloned()
            .ok_or_else(pairing_session_not_found)?;
        let mut notify = false;
        {
            let mut inner = session.inner.lock().unwrap_or_else(|e| e.into_inner());
            match inner.state {
                SessionState::Starting
                | SessionState::Waiting
                | SessionState::Dialing
                | SessionState::AwaitingConfirmation => {
                    inner.state = SessionState::Cancelled;
                    inner.updated_at_ms = now_ms();
                    inner.invite_link = None;
                    inner.prompt = None;
                    inner.inbound_endpoints = None;
                    if let Some(tx) = inner.decision_tx.take() {
                        let _ = tx.send(false);
                    }
                    session.cancel.cancel();
                    notify = true;
                }
                SessionState::Pairing => {
                    return Err(ApiError::new(
                        StatusCode::CONFLICT,
                        "pairing_in_progress",
                        "Pairing is completing and can no longer be cancelled.",
                    ));
                }
                SessionState::Paired => {
                    return Err(ApiError::new(
                        StatusCode::CONFLICT,
                        "pairing_already_paired",
                        "Pairing is already complete.",
                    ));
                }
                // Terminal states are idempotent.
                SessionState::Rejected
                | SessionState::Cancelled
                | SessionState::Expired
                | SessionState::Failed => {}
            }
        }
        if notify {
            session.events.notify();
        }
        Ok(session.view())
    }

    pub fn shutdown(&self) {
        let sessions: Vec<Arc<PairingSession>> = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        for session in sessions {
            session.cancel.cancel();
        }
        let listeners: Vec<Arc<CancelSignal>> = self
            .listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|entry| entry.cancel.clone())
            .collect();
        for cancel in listeners {
            cancel.cancel();
        }
    }

    /// Periodic cleanup + listener reconciliation against current relationships.
    pub fn housekeep(&self) {
        let now = now_ms();
        let mut notify = false;
        // 1. Clean terminal/paired session records past retention.
        {
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let stale: Vec<String> = sessions
                .iter()
                .filter_map(|(id, session)| {
                    let inner = session.inner.lock().unwrap_or_else(|e| e.into_inner());
                    let terminal_past_retention = inner.state.is_terminal()
                        && now.saturating_sub(inner.updated_at_ms) >= self.retention_ms;
                    let host_expired = matches!(
                        inner.state,
                        SessionState::Waiting | SessionState::AwaitingConfirmation
                    ) && inner
                        .expires_at_ms
                        .is_some_and(|expiry| now >= expiry.saturating_add(60_000));
                    (terminal_past_retention || host_expired).then(|| id.clone())
                })
                .collect();
            for id in stale {
                if let Some(session) = sessions.remove(&id) {
                    session.cancel.cancel();
                    notify = true;
                }
            }
        }
        // 2. Reconcile listeners: close if relationship no longer current or revoked/expired.
        let current = views::current_relationships(&self.daemon).unwrap_or_default();
        let entries: Vec<(String, String, String, Arc<CancelSignal>)> = self
            .listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|entry| {
                (
                    entry.listener_id.clone(),
                    entry.relationship_id.clone(),
                    entry.peer_agent_id.clone(),
                    entry.cancel.clone(),
                )
            })
            .collect();
        for (listener_id, relationship_id, peer_agent_id, cancel) in entries {
            let still_current = current.get(&peer_agent_id).is_some_and(|peer| {
                peer.relationship.id == relationship_id
                    && !matches!(
                        peer.relationship.state,
                        peergent_core::RelationshipState::Revoked
                            | peergent_core::RelationshipState::Expired
                    )
            });
            if !still_current {
                cancel.cancel();
                let removed = self
                    .listeners
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&listener_id)
                    .is_some();
                notify |= removed;
            }
        }
        if notify {
            self.events.notify();
        }
    }
}

fn pairing_session_not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "pairing_session_not_found",
        "Pairing session not found.",
    )
}

fn validate_address_field(name: &str, value: &str) -> Result<(), ApiError> {
    if value.is_empty() || value.len() > 255 || value.chars().any(char::is_control) {
        return Err(ApiError::bad_request(
            "invalid_request",
            format!("{name} must be a reachable host:port address."),
        ));
    }
    Ok(())
}

fn prompt_to_view(prompt: &PairingPrompt) -> PairingPromptView {
    PairingPromptView {
        sas: PairingSasView {
            display: prompt.sas.display(),
            digits: prompt.sas.digits.clone(),
            words: prompt.sas.words.clone(),
        },
        peer: PairingPeerView {
            display_name: prompt.peer.display_name.clone(),
            agent_id: prompt.peer.agent_id.clone(),
            key_generation: prompt.peer.key_generation,
            ml_dsa_fingerprint: prompt.peer.ml_dsa_fingerprint.clone(),
        },
        replacement: prompt
            .replacement
            .as_ref()
            .map(|replacement| PairingReplacementView {
                old_rel_id: replacement.old_rel_id.clone(),
                new_rel_id: replacement.new_rel_id.clone(),
                new_key_generation: replacement.new_key_generation,
                old_key_generation: replacement.old_key_generation,
                keys_rotated: replacement.keys_rotated,
                pq_keys_changed: replacement.pq_keys_changed,
                old_ml_dsa_fingerprint: replacement.old_ml_dsa_fingerprint.clone(),
                new_ml_dsa_fingerprint: replacement.new_ml_dsa_fingerprint.clone(),
            }),
    }
}

fn pairing_error_for(err: &DaemonError) -> (&'static str, &'static str) {
    match err {
        DaemonError::InviteExpired => ("invite_expired", "Invite has expired."),
        DaemonError::InviteUnavailable => (
            "invite_unavailable",
            "Invite is unavailable, expired, or already consumed.",
        ),
        DaemonError::SasRejected | DaemonError::PeerRejected(_) => {
            ("pairing_rejected", "Pairing was rejected.")
        }
        DaemonError::Timeout => ("pairing_timeout", "Pairing timed out."),
        DaemonError::InvalidRequest(message) => {
            let lower = message.to_ascii_lowercase();
            if lower.contains("own invite") {
                ("self_invite", "You cannot accept your own invite.")
            } else if lower.contains("invalid invite") || lower.contains("invite code") {
                ("invalid_invite", "Invite link or code is invalid.")
            } else {
                ("pairing_failed", "Pairing failed.")
            }
        }
        _ => ("pairing_failed", "Pairing failed."),
    }
}

fn confirm_callback(session: &Arc<PairingSession>, prompt: &PairingPrompt) -> bool {
    let cancel = session.cancel.clone();
    let rx = {
        let mut inner = session.inner.lock().unwrap_or_else(|e| e.into_inner());
        if cancel.is_cancelled()
            || !matches!(
                inner.state,
                SessionState::Starting | SessionState::Waiting | SessionState::Dialing
            )
        {
            return false;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        inner.decision_tx = Some(tx);
        inner.state = SessionState::AwaitingConfirmation;
        inner.prompt = Some(prompt_to_view(prompt));
        inner.updated_at_ms = now_ms();
        rx
    };
    session.events.notify();
    let deadline = Instant::now() + HUMAN_CONFIRM_TIMEOUT;
    loop {
        if cancel.is_cancelled() {
            let mut inner = session.inner.lock().unwrap_or_else(|e| e.into_inner());
            if inner.state == SessionState::AwaitingConfirmation {
                inner.state = SessionState::Cancelled;
                inner.prompt = None;
                inner.decision_tx = None;
                inner.updated_at_ms = now_ms();
            }
            drop(inner);
            session.events.notify();
            return false;
        }
        if Instant::now() >= deadline {
            let mut inner = session.inner.lock().unwrap_or_else(|e| e.into_inner());
            if inner.state == SessionState::AwaitingConfirmation {
                inner.state = SessionState::Failed;
                inner.prompt = None;
                inner.decision_tx = None;
                inner.error = Some(PairingErrorView {
                    code: "pairing_timeout".to_string(),
                    message: "Pairing confirmation timed out.".to_string(),
                });
                inner.updated_at_ms = now_ms();
            }
            drop(inner);
            session.events.notify();
            return false;
        }
        match rx.recv_timeout(Duration::from_millis(25)) {
            Ok(accept) => return accept,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return false,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_host_worker(
    daemon: Daemon,
    events: Arc<RevisionBus>,
    listeners_map: Arc<Mutex<HashMap<String, ListenerEntry>>>,
    session: Arc<PairingSession>,
    listen: String,
    advertise: Option<String>,
    display: String,
    ttl_ms: u64,
    setup_tx: tokio::sync::oneshot::Sender<Result<(), String>>,
) {
    let runtime = match Builder::new_current_thread().enable_all().build() {
        Ok(runtime) => runtime,
        Err(_) => {
            let _ = setup_tx.send(Err("pairing_setup_failed".to_string()));
            session.fail_with_code("pairing_setup_failed", "Could not start pairing runtime.");
            return;
        }
    };
    runtime.block_on(async move {
        let setup = async {
            let listener = daemon
                .transport_listener(Some((&listen, advertise.as_deref())), false)
                .await?;
            let host = PairingHost::start_with_listener(
                &daemon,
                listener,
                &display,
                ttl_ms,
                now_ms(),
                false,
            )
            .await?;
            Ok::<_, DaemonError>(host)
        }
        .await;
        let host = match setup {
            Ok(host) => host,
            Err(_) => {
                let _ = setup_tx.send(Err("pairing_setup_failed".to_string()));
                session.fail_with_code(
                    "pairing_setup_failed",
                    "Could not bind the pairing listener or create an invite.",
                );
                return;
            }
        };
        let invite_link = format!("peergent://pair#{}", host.invite_code());
        let expires_at_ms = host.invite_payload().expires_at_ms;
        if !session.set_waiting(invite_link.clone(), expires_at_ms) {
            let _ = setup_tx.send(Err("cancelled".to_string()));
            return;
        }
        if setup_tx.send(Ok(())).is_err() {
            session.cancel.cancel();
            return;
        }
        let cancel = session.cancel.clone();
        let cb_session = session.clone();
        let result = {
            let wait = host.wait_for_peer(move |prompt| confirm_callback(&cb_session, prompt));
            tokio::pin!(wait);
            tokio::select! {
                result = &mut wait => Some(result),
                _ = wait_cancelled(&cancel) => None,
            }
        };
        match result {
            None => {
                // Cancelled while waiting; state is already Cancelled, listener drops here.
            }
            Some(Ok(relationship)) => {
                if cancel.is_cancelled() {
                    return;
                }
                let listener = host.into_listener();
                serve_paired_listener(
                    daemon,
                    events,
                    listeners_map,
                    session,
                    relationship,
                    listener,
                )
                .await;
            }
            Some(Err(err)) => {
                session.finish_wait_error(&err);
            }
        }
    });
}

fn run_join_worker(
    daemon: Daemon,
    events: Arc<RevisionBus>,
    listeners_map: Arc<Mutex<HashMap<String, ListenerEntry>>>,
    session: Arc<PairingSession>,
    invite: String,
    listen: String,
    advertise: Option<String>,
) {
    let runtime = match Builder::new_current_thread().enable_all().build() {
        Ok(runtime) => runtime,
        Err(_) => {
            session.fail_with_code("pairing_setup_failed", "Could not start pairing runtime.");
            return;
        }
    };
    runtime.block_on(async move {
        if !session.set_dialing() {
            return;
        }
        let listener = match daemon
            .transport_listener(Some((&listen, advertise.as_deref())), false)
            .await
        {
            Ok(listener) => listener,
            Err(_) => {
                session.fail_with_code(
                    "pairing_setup_failed",
                    "Could not bind the pairing listener or dial the invite.",
                );
                return;
            }
        };
        let endpoints = listener.descriptors();
        let cancel = session.cancel.clone();
        let cb_session = session.clone();
        let result = {
            let join = daemon.join_invite_with_endpoints(&invite, &endpoints, move |prompt| {
                confirm_callback(&cb_session, prompt)
            });
            tokio::pin!(join);
            tokio::select! {
                result = &mut join => Some(result),
                _ = wait_cancelled(&cancel) => None,
            }
        };
        match result {
            None => {}
            Some(Ok(relationship)) => {
                if cancel.is_cancelled() {
                    return;
                }
                serve_paired_listener(
                    daemon,
                    events,
                    listeners_map,
                    session,
                    relationship,
                    listener,
                )
                .await;
            }
            Some(Err(err)) => session.finish_wait_error(&err),
        }
    });
}

async fn serve_paired_listener(
    daemon: Daemon,
    events: Arc<RevisionBus>,
    listeners_map: Arc<Mutex<HashMap<String, ListenerEntry>>>,
    session: Arc<PairingSession>,
    relationship: peergent::StoredRelationship,
    listener: TransportListener,
) {
    let endpoint_dtos = views::endpoints_to_dto(&listener.descriptors());
    let peer_view = views::peer_view(&daemon, &relationship, 0, true, now_ms()).ok();
    let listener_id = crate::auth::random_token();
    let listener_cancel = Arc::new(CancelSignal::default());
    listeners_map
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(
            listener_id.clone(),
            ListenerEntry {
                listener_id: listener_id.clone(),
                relationship_id: relationship.relationship.id.clone(),
                peer_agent_id: relationship.relationship.peer_agent_id.clone(),
                endpoints: endpoint_dtos.clone(),
                cancel: listener_cancel.clone(),
            },
        );
    if !session.set_paired(peer_view, endpoint_dtos) {
        listeners_map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&listener_id);
        return;
    }
    events.notify();
    run_inbound_listener(
        daemon,
        listener,
        listener_cancel,
        listeners_map,
        listener_id,
        events,
    )
    .await;
}

async fn run_inbound_listener(
    daemon: Daemon,
    listener: TransportListener,
    cancel: Arc<CancelSignal>,
    listeners: Arc<Mutex<HashMap<String, ListenerEntry>>>,
    listener_id: String,
    events: Arc<RevisionBus>,
) {
    loop {
        tokio::select! {
            _ = wait_cancelled(&cancel) => break,
            result = daemon.accept_inbound(&listener, Duration::from_millis(500)) => {
                match result {
                    Ok(_) => {
                        events.notify();
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            }
        }
    }
    listeners
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&listener_id);
}
