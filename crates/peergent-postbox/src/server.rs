//! Reference blind relay server: TCP accept loop + per-connection framed
//! request handling over [`PostboxQueue`].
//!
//! Scope note: this server is in-memory, unauthenticated, and plain TCP. It
//! exists to make Task 6 testable end to end and to bound DoS behavior; the M6
//! Concierge owns the durable, TLS/QUIC, admission-controlled deployment.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, oneshot};
use tokio::task::{JoinHandle, JoinSet};

use crate::error::{PostboxError, PostboxErrorCode};
use crate::frame::{map_io_error, read_frame, write_frame};
use crate::protocol::{
    POSTBOX_MAX_REQUEST_FRAME_BYTES, POSTBOX_MAX_RESPONSE_FRAME_BYTES, POSTBOX_PROTOCOL_VERSION,
    PostboxRequest, PostboxResponse,
};
use crate::queue::{PostboxQueue, PostboxServerConfig};

/// Injectable relay wall-clock returning Unix milliseconds.
pub type PostboxClock = Arc<dyn Fn() -> u64 + Send + Sync>;

fn system_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn error_response(code: PostboxErrorCode) -> PostboxResponse {
    PostboxResponse::Error {
        v: POSTBOX_PROTOCOL_VERSION,
        code,
    }
}

/// Decode one request frame, checking the top-level version before strict
/// shape parsing so a future-version client with unknown fields/ops still gets
/// `UnsupportedVersion` instead of `InvalidRequest`.
pub(crate) fn decode_request(frame: &[u8]) -> Result<PostboxRequest, PostboxErrorCode> {
    let value: serde_json::Value =
        serde_json::from_slice(frame).map_err(|_| PostboxErrorCode::InvalidRequest)?;
    let Some(object) = value.as_object() else {
        return Err(PostboxErrorCode::InvalidRequest);
    };
    match object.get("v") {
        Some(version) if version.as_u64() == Some(POSTBOX_PROTOCOL_VERSION as u64) => {}
        Some(version) if version.is_number() => return Err(PostboxErrorCode::UnsupportedVersion),
        _ => return Err(PostboxErrorCode::InvalidRequest),
    }
    serde_json::from_value::<PostboxRequest>(value).map_err(|_| PostboxErrorCode::InvalidRequest)
}

async fn handle_connection(
    mut stream: TcpStream,
    queue: Arc<PostboxQueue>,
    config: &PostboxServerConfig,
    clock: &PostboxClock,
) {
    let _ = stream.set_nodelay(true);
    let timeout = Duration::from_millis(config.io_timeout_ms.max(1));

    let request_frame = match tokio::time::timeout(
        timeout,
        read_frame(&mut stream, POSTBOX_MAX_REQUEST_FRAME_BYTES),
    )
    .await
    {
        Ok(Ok(frame)) => frame,
        Ok(Err(PostboxError::FrameTooLarge)) => {
            let _ = tokio::time::timeout(
                timeout,
                write_frame(
                    &mut stream,
                    &error_response(PostboxErrorCode::InvalidRequest),
                    POSTBOX_MAX_RESPONSE_FRAME_BYTES,
                ),
            )
            .await;
            return;
        }
        Ok(Err(_)) | Err(_) => return,
    };

    let response = match decode_request(&request_frame) {
        Ok(request) => queue.handle_request(&request, (clock)()),
        Err(code) => error_response(code),
    };
    let _ = tokio::time::timeout(
        timeout,
        write_frame(&mut stream, &response, POSTBOX_MAX_RESPONSE_FRAME_BYTES),
    )
    .await;
}

/// Running reference relay server. Dropping it aborts the accept loop.
pub struct PostboxServer {
    local_addr: SocketAddr,
    shutdown: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl PostboxServer {
    /// Start the relay using the system clock.
    pub async fn start(bind_addr: &str, config: PostboxServerConfig) -> Result<Self, PostboxError> {
        Self::start_with_clock(bind_addr, config, Arc::new(system_now_ms)).await
    }

    /// Start the relay with an injectable clock (Unix milliseconds).
    pub async fn start_with_clock(
        bind_addr: &str,
        config: PostboxServerConfig,
        clock: PostboxClock,
    ) -> Result<Self, PostboxError> {
        let listener = TcpListener::bind(bind_addr).await.map_err(map_io_error)?;
        let local_addr = listener.local_addr().map_err(map_io_error)?;
        let queue = Arc::new(PostboxQueue::new(config.clone()));
        let semaphore = Arc::new(Semaphore::new(config.max_connections.max(1)));
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        connections.abort_all();
                        break;
                    }
                    Some(_) = connections.join_next(), if !connections.is_empty() => {}
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _peer)) => {
                                match Arc::clone(&semaphore).try_acquire_owned() {
                                    Ok(permit) => {
                                        let queue = Arc::clone(&queue);
                                        let config = config.clone();
                                        let clock = Arc::clone(&clock);
                                        connections.spawn(async move {
                                            let _permit = permit;
                                            handle_connection(stream, queue, &config, &clock).await;
                                        });
                                    }
                                    Err(_) => drop(stream),
                                }
                            }
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(20)).await;
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            shutdown: Some(shutdown_tx),
            task,
        })
    }

    /// Bound address (useful with `127.0.0.1:0` in tests).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Gracefully stop accepting, abort in-flight connections, and wait for the
    /// accept loop task.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        let _ = (&mut self.task).await;
    }
}

impl Drop for PostboxServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        self.task.abort();
    }
}
