#![forbid(unsafe_code)]
//! Local web human control plane for the Peergent daemon.

mod api;
mod assets;
mod auth;
mod dto;
mod error;
mod events;
mod mutate;
mod pairing;
mod security;
mod util;
mod views;

pub use error::{ApiError, WebError};

/// Validate and normalize the `--public-url` value for `peergent web`.
/// Accepts only an absolute `https://` origin (no userinfo/query/fragment/path).
pub fn validate_public_url(raw: &str) -> Result<Url, WebError> {
    let url = Url::parse(raw).map_err(|error| WebError::InvalidPublicUrl(error.to_string()))?;
    let _ = AccessPolicy::public(url.clone())?;
    Ok(url)
}

/// Whether this build embedded the real built frontend bundle.
pub fn has_real_assets() -> bool {
    assets::HAS_REAL_ASSETS
}

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use axum::{
    Router,
    extract::DefaultBodyLimit,
    middleware,
    routing::{delete, get, post},
};
use peergent::Daemon;
use tokio::{
    net::TcpListener,
    sync::{oneshot, watch},
    task::JoinHandle,
};
use url::Url;

use crate::{auth::AuthState, pairing::PairingManager, security::AccessPolicy};

/// Configuration for the local web server.
#[derive(Debug, Clone)]
pub struct WebOptions {
    pub bind: SocketAddr,
    pub public_url: Option<Url>,
    pub bootstrap_ttl_ms: u64,
    pub session_idle_ms: u64,
    pub session_absolute_ms: u64,
    pub pairing_max_active: usize,
    pub pairing_session_retention_ms: u64,
    pub pairing_housekeeping_ms: u64,
    pub event_poll_ms: u64,
    pub sse_keepalive_ms: u64,
}

impl Default for WebOptions {
    fn default() -> Self {
        Self {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7778),
            public_url: None,
            bootstrap_ttl_ms: 10 * 60 * 1000,
            session_idle_ms: 12 * 60 * 60 * 1000,
            session_absolute_ms: 24 * 60 * 60 * 1000,
            pairing_max_active: 4,
            pairing_session_retention_ms: 10 * 60 * 1000,
            pairing_housekeeping_ms: 2_000,
            event_poll_ms: 750,
            sse_keepalive_ms: 15_000,
        }
    }
}

impl WebOptions {
    pub fn new(bind: SocketAddr) -> Self {
        Self {
            bind,
            ..Self::default()
        }
    }

    pub fn with_public_url(mut self, public_url: Url) -> Self {
        self.public_url = Some(public_url);
        self
    }
}

pub(crate) struct WebState {
    pub daemon: Daemon,
    pub options: WebOptions,
    pub access: AccessPolicy,
    pub auth: AuthState,
    pub events: Arc<events::RevisionBus>,
    pub pairing: Arc<PairingManager>,
    /// Broadcast shutdown to long-lived handlers (SSE streams) so graceful
    /// server shutdown cannot hang on an open EventSource.
    pub shutdown: watch::Sender<bool>,
}

/// Running loopback web server. Dropping it aborts the server task.
pub struct RunningWebServer {
    local_addr: SocketAddr,
    bootstrap_url: String,
    state: Arc<WebState>,
    shutdown: Option<oneshot::Sender<()>>,
    join: Option<JoinHandle<()>>,
    poller: Option<JoinHandle<()>>,
    housekeeping: Option<JoinHandle<()>>,
}

impl RunningWebServer {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Initial one-time sign-in URL printed by the CLI.
    pub fn bootstrap_url(&self) -> &str {
        &self.bootstrap_url
    }

    /// Mint a fresh one-time sign-in link, invalidating the previous unconsumed
    /// token while keeping existing sessions and listeners alive.
    pub fn reissue_bootstrap_link(&self) -> String {
        let token = self.state.auth.issue_bootstrap(peergent::util::now_ms());
        self.state.access.bootstrap_url(&token)
    }

    /// Stop the HTTP server gracefully.
    pub async fn shutdown(mut self) {
        self.state.shutdown.send_replace(true);
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(poller) = self.poller.take() {
            poller.abort();
        }
        if let Some(housekeeping) = self.housekeeping.take() {
            housekeeping.abort();
        }
        self.state.pairing.shutdown();
        if let Some(join) = self.join.take() {
            let _ = join.await;
        }
    }
}

impl Drop for RunningWebServer {
    fn drop(&mut self) {
        self.state.shutdown.send_replace(true);
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(poller) = self.poller.take() {
            poller.abort();
        }
        if let Some(housekeeping) = self.housekeeping.take() {
            housekeeping.abort();
        }
        self.state.pairing.shutdown();
        if let Some(join) = self.join.take() {
            join.abort();
        }
    }
}

pub struct WebServer;

impl WebServer {
    /// Bind the loopback web server and start serving. `options.bind` must be
    /// `127.0.0.1` or `::1`; non-loopback binding is rejected.
    pub async fn bind(daemon: Daemon, options: WebOptions) -> Result<RunningWebServer, WebError> {
        let ip = options.bind.ip();
        if !matches!(
            ip,
            IpAddr::V4(Ipv4Addr::LOCALHOST) | IpAddr::V6(Ipv6Addr::LOCALHOST)
        ) {
            return Err(WebError::InvalidBind(options.bind.to_string()));
        }
        let access = match &options.public_url {
            Some(url) => AccessPolicy::public(url.clone())?,
            None => AccessPolicy::loopback(options.bind.port()),
        };
        let listener = TcpListener::bind(options.bind).await?;
        let local_addr = listener.local_addr()?;
        // With port 0 the loopback policy must use the actual bound port.
        let access = if options.public_url.is_none() {
            AccessPolicy::loopback(local_addr.port())
        } else {
            access
        };
        let auth = AuthState::new(
            &access,
            options.bootstrap_ttl_ms,
            options.session_idle_ms,
            options.session_absolute_ms,
        );
        let initial_token = auth.issue_bootstrap(peergent::util::now_ms());
        let bootstrap_url = access.bootstrap_url(&initial_token);
        let initial_revision = daemon.latest_audit_seq().unwrap_or(0);
        let events = Arc::new(events::RevisionBus::new(initial_revision));
        let pairing = Arc::new(PairingManager::new(
            daemon.clone(),
            events.clone(),
            options.pairing_max_active,
            options.pairing_session_retention_ms,
        ));
        let (shutdown_watch, _) = watch::channel(false);
        let state = Arc::new(WebState {
            daemon: daemon.clone(),
            options: options.clone(),
            access,
            auth,
            events,
            pairing,
            shutdown: shutdown_watch,
        });
        let poller = events::spawn_audit_poller(
            daemon,
            state.events.clone(),
            options.event_poll_ms,
            state.pairing.clone(),
        );
        let housekeeping = {
            let pairing = state.pairing.clone();
            let interval_ms = options.pairing_housekeeping_ms.clamp(10, 60_000);
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_millis(interval_ms)).await;
                    pairing.housekeep();
                }
            })
        };
        let app = build_router(state.clone());
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let join = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await;
        });
        Ok(RunningWebServer {
            local_addr,
            bootstrap_url,
            state,
            shutdown: Some(shutdown_tx),
            join: Some(join),
            poller: Some(poller),
            housekeeping: Some(housekeeping),
        })
    }
}

fn build_router(state: Arc<WebState>) -> Router {
    Router::new()
        .route("/api/auth/bootstrap", post(api::bootstrap))
        .route("/api/session", get(api::session))
        .route("/api/auth/logout", post(api::logout))
        .route("/api/status", get(api::status))
        .route("/api/doctor", get(api::doctor))
        .route("/api/peers", get(api::peers))
        .route("/api/peers/{peer}", get(api::peer_detail))
        .route("/api/peers/{peer}/messages", get(api::peer_messages))
        .route("/api/peers/{peer}/rules", get(api::peer_rules))
        .route(
            "/api/peers/{peer}/user-messages",
            get(api::peer_user_messages),
        )
        .route("/api/peers/{peer}/jobs", get(api::peer_jobs))
        .route(
            "/api/peers/{peer}/templates",
            get(api::peer_templates).post(mutate::template_create),
        )
        .route(
            "/api/peers/{peer}/templates/preview",
            post(mutate::template_preview),
        )
        .route("/api/peers/{peer}/flags/clear", post(mutate::flags_clear))
        .route("/api/templates/{id}/revoke", post(mutate::template_revoke))
        .route("/api/approvals", get(api::approvals))
        .route("/api/approvals/{id}", get(api::approval_detail))
        .route("/api/audit", get(api::audit))
        .route("/api/audit/verify", get(api::audit_verify))
        .route("/api/events", get(events::events))
        .route("/api/pairing/sessions", get(api::pairing_sessions))
        .route("/api/pairing/host", post(api::pairing_host))
        .route(
            "/api/pairing/join",
            post(api::pairing_join).layer(DefaultBodyLimit::max(PAIRING_JOIN_BODY_LIMIT)),
        )
        .route("/api/pairing/sessions/{id}", get(api::pairing_session))
        .route(
            "/api/pairing/sessions/{id}/decision",
            post(api::pairing_decision),
        )
        .route(
            "/api/pairing/sessions/{id}/cancel",
            post(api::pairing_cancel),
        )
        .route(
            "/api/peers/{peer}/rules/propose",
            post(mutate::rule_propose),
        )
        .route("/api/proposals/{id}/edit", post(mutate::proposal_edit))
        .route(
            "/api/proposals/{id}/confirm",
            post(mutate::proposal_confirm),
        )
        .route("/api/proposals/{id}/reject", post(mutate::proposal_reject))
        .route("/api/rules/{id}", delete(mutate::rule_delete))
        .route("/api/peers/{peer}/setup", post(mutate::setup_create))
        .route(
            "/api/peers/{peer}/suggestions/{id}/promote",
            post(mutate::suggestion_promote),
        )
        .route(
            "/api/approvals/{id}/approve",
            post(mutate::approval_approve),
        )
        .route("/api/approvals/{id}/deny", post(mutate::approval_deny))
        .route("/api/approvals/{id}/drop", post(mutate::approval_drop))
        .route("/api/peers/{peer}/jobs", post(mutate::job_create))
        .route("/api/jobs/{id}/cancel", post(mutate::job_cancel))
        .route("/api/peers/{peer}/pause", post(mutate::peer_pause))
        .route("/api/peers/{peer}/resume", post(mutate::peer_resume))
        .route("/api/peers/{peer}/preset", post(mutate::peer_preset))
        .route("/api/peers/{peer}/revoke", post(mutate::peer_revoke))
        .method_not_allowed_fallback(api::method_not_allowed)
        .fallback(assets::fallback_handler)
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security::security_middleware,
        ))
        .with_state(state)
}

/// Build the bootstrap URL for an origin/token pair (used by CLI/tests).
pub fn bootstrap_url_for(origin: &str, token: &str) -> String {
    format!("{origin}/#bootstrap={token}")
}

/// Default HTTP body limit used for normal JSON requests.
pub const JSON_BODY_LIMIT: usize = 64 * 1024;
/// HTTP body limit used by pairing join (invite codes up to 32 KiB).
pub const PAIRING_JOIN_BODY_LIMIT: usize = 128 * 1024;
/// Default poll interval for the O(1) audit-tail revision poller.
pub const DEFAULT_EVENT_POLL_MS: u64 = 750;

#[allow(dead_code)]
fn _type_check_server_future_is_send() {
    fn assert_send<T: Send>(_: T) {}
    let _ = Duration::from_millis(DEFAULT_EVENT_POLL_MS);
    assert_send(async {});
}
