use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use axum::{
    extract::{Extension, State},
    http::header,
    response::{
        IntoResponse, Response,
        sse::{Event, Sse},
    },
};
use peergent::Daemon;
use tokio::sync::broadcast;
use tokio_stream::wrappers::ReceiverStream;

use crate::{
    WebState,
    auth::{AuthContext, parse_cookie},
    error::ApiError,
    util::now_ms,
};

const BROADCAST_CAPACITY: usize = 64;
const RECOVERY_INTERVAL_MS: u64 = 60_000;

/// Monotonic revision + broadcast channel for live UI change notifications.
pub struct RevisionBus {
    revision: AtomicU64,
    tx: broadcast::Sender<u64>,
}

impl RevisionBus {
    pub fn new(initial_revision: u64) -> Self {
        let (tx, _rx) = broadcast::channel(BROADCAST_CAPACITY);
        Self {
            revision: AtomicU64::new(initial_revision),
            tx,
        }
    }

    pub fn current(&self) -> u64 {
        self.revision.load(Ordering::SeqCst)
    }

    pub fn notify(&self) -> u64 {
        let revision = self.revision.fetch_add(1, Ordering::SeqCst) + 1;
        let _ = self.tx.send(revision);
        revision
    }

    pub fn subscribe(&self) -> broadcast::Receiver<u64> {
        self.tx.subscribe()
    }
}

/// O(1) audit-tail poller catching external CLI/serve process mutations, plus a
/// periodic stale-approval recovery sweep. Returns a task handle owned by the server.
pub fn spawn_audit_poller(
    daemon: Daemon,
    events: Arc<RevisionBus>,
    poll_ms: u64,
    pairing: Arc<crate::pairing::PairingManager>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut last_seq = daemon.latest_audit_seq().unwrap_or(0);
        let mut last_recovery_check = now_ms();
        let interval = Duration::from_millis(poll_ms.clamp(10, 60_000));
        loop {
            tokio::time::sleep(interval).await;
            let now = now_ms();
            if now.saturating_sub(last_recovery_check) >= RECOVERY_INTERVAL_MS {
                last_recovery_check = now;
                let _ = daemon.recover_stale_approvals(now);
            }
            if let Ok(seq) = daemon.latest_audit_seq()
                && seq != last_seq
            {
                last_seq = seq;
                // External CLI/serve revocations/supersessions must reconcile web
                // listener records promptly, not only on the slower housekeeping tick.
                pairing.housekeep();
                events.notify();
            }
        }
    })
}

/// SSE stream: `ready` then `change` with revision only (no secrets), keepalive
/// comments, and closure when the session expires or is logged out.
pub async fn events(
    State(state): State<Arc<WebState>>,
    Extension(ctx): Extension<AuthContext>,
    headers: axum::http::HeaderMap,
) -> Response {
    let raw_cookie = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| parse_cookie(value, state.auth.cookie_name()));
    let Some(raw_cookie) = raw_cookie else {
        return ApiError::unauthenticated().into_response();
    };
    let mut receiver = state.events.subscribe();
    let mut shutdown = state.shutdown.subscribe();
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Event, std::convert::Infallible>>(32);
    let state_clone = state.clone();
    let keepalive_ms = state.options.sse_keepalive_ms.max(10);
    tokio::spawn(async move {
        let ready = serde_json::json!({"revision": state_clone.events.current()});
        if tx
            .send(Ok(Event::default().event("ready").data(ready.to_string())))
            .await
            .is_err()
        {
            return;
        }
        loop {
            if *shutdown.borrow() {
                break;
            }
            let now = now_ms();
            if now >= ctx.expires_at_ms
                || state_clone
                    .auth
                    .validate_session(&raw_cookie, now, false)
                    .is_none()
            {
                break;
            }
            let wake_at = now.saturating_add(keepalive_ms).min(ctx.expires_at_ms);
            let sleep = tokio::time::sleep(Duration::from_millis(wake_at.saturating_sub(now)));
            tokio::pin!(sleep);
            tokio::select! {
                _ = shutdown.changed() => break,
                received = receiver.recv() => match received {
                    Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {
                        // Session may have been logged out since the loop top; never
                        // deliver a change event to an invalidated stream.
                        let now = now_ms();
                        if now >= ctx.expires_at_ms
                            || state_clone
                                .auth
                                .validate_session(&raw_cookie, now, false)
                                .is_none()
                        {
                            break;
                        }
                        let payload = serde_json::json!({
                            "revision": state_clone.events.current(),
                            "atMs": now_ms(),
                        });
                        if tx
                            .send(Ok(Event::default().event("change").data(payload.to_string())))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                },
                _ = &mut sleep => {
                    let now = now_ms();
                    if now >= ctx.expires_at_ms
                        || state_clone
                            .auth
                            .validate_session(&raw_cookie, now, false)
                            .is_none()
                    {
                        break;
                    }
                    if tx
                        .send(Ok(Event::default().comment("keepalive")))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    });
    Sse::new(ReceiverStream::new(rx)).into_response()
}
