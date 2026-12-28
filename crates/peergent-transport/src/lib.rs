#![forbid(unsafe_code)]
//! Transport layer for Peergent: hybrid PQNoise XX over TCP and iroh QUIC/TLS
//! behind one unified connection/listener API.
//!
//! Pattern for TCP: `Noise_hybridXX_25519+MLKEM768_ChaChaPoly_SHA256` (X25519 +
//! ML-KEM-768 hybrid static authentication and ephemeral key exchange), with a
//! 4-byte big-endian plaintext length prefix on encrypted frames. The iroh
//! backend uses QUIC/TLS authenticated by the Ed25519 endpoint id and requires
//! TLS 1.3 `X25519MLKEM768`; both backends expose a 32-byte channel binding
//! that pairing transcripts, channel auth, and SAS bind to. Application
//! plaintext frames are capped at [`MAX_FRAME_LEN`] on both transports.

use std::{fmt, net::SocketAddr, sync::Arc, time::Duration};

use peergent_core::{EndpointDescriptor, resolve_advertised_addr};
use serde::{Serialize, de::DeserializeOwned};
use thiserror::Error;
use tokio::{
    sync::{Mutex as AsyncMutex, Semaphore, mpsc},
    task::{JoinHandle, JoinSet},
    time::timeout,
};

pub mod iroh_transport;
pub mod noise;

pub use iroh_transport::{IROH_ALPN, IrohConfig, IrohConnection, IrohRelayMode, IrohTransport};
pub use noise::{ExpectedTcpPeer, NoiseConnection, NoiseListener, NoiseStaticKeys, connect_tcp};

/// Noise protocol parameters for every peergent TCP connection.
pub const NOISE_PARAMS: &str = "Noise_hybridXX_25519+MLKEM768_ChaChaPoly_SHA256";
/// Noise prologue mixed into every peergent TCP handshake.
pub const NOISE_PROLOGUE: &[u8] = b"peergent/transport/v3\0";
/// Maximum handshake frame length (clatter `MAX_MESSAGE_LEN`).
pub const MAX_NOISE_HANDSHAKE_FRAME_BYTES: usize = 65_535;
/// Maximum plaintext bytes in one application frame (65,535 - 16-byte tag).
pub const MAX_FRAME_LEN: usize = 65_519;

const TCP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PENDING_TCP_HANDSHAKES: usize = 16;
const ACCEPT_QUEUE_CAPACITY: usize = 16;

/// Errors produced by peergent-transport.
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("noise error: {0}")]
    Noise(String),
    #[error("iroh error: {0}")]
    Iroh(String),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("remote static key does not match the expected pinned key")]
    RemoteKeyMismatch,
    #[error("frame is {len} bytes (max {max})")]
    MessageTooLarge { len: usize, max: usize },
    #[error("invalid address: {0}")]
    InvalidAddress(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("timed out")]
    Timeout,
    #[error("connection or listener is closed")]
    Closed,
}

/// Cryptographic identity authenticated by the transport channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthenticatedPeer {
    /// Hybrid Noise/TCP: the peer's pinned X25519 + ML-KEM-768 static keys.
    NoiseHybrid {
        x25519: [u8; 32],
        ml_kem: Box<[u8; 1184]>,
    },
    /// iroh/QUIC: the peer's Ed25519 endpoint id (TLS-authenticated; v3
    /// application channel auth adds the required ML-DSA proof).
    IrohEd25519([u8; 32]),
}

/// Which transport carries a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    Tcp,
    Iroh,
}

/// A transport-agnostic, framed, encrypted peer connection.
// TCP `NoiseConnection` embeds hybrid cipher state (~488 bytes); the enum is
// moved once per accepted connection, so boxing only adds indirection.
#[allow(clippy::large_enum_variant)]
pub enum Connection {
    Tcp(NoiseConnection),
    Iroh(IrohConnection),
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp(conn) => f.debug_tuple("Tcp").field(conn).finish(),
            Self::Iroh(conn) => f.debug_tuple("Iroh").field(conn).finish(),
        }
    }
}

impl Connection {
    /// Transport kind of this connection.
    pub fn transport(&self) -> TransportKind {
        match self {
            Self::Tcp(_) => TransportKind::Tcp,
            Self::Iroh(_) => TransportKind::Iroh,
        }
    }

    /// Peer identity authenticated by the channel itself.
    pub fn authenticated_peer(&self) -> AuthenticatedPeer {
        match self {
            Self::Tcp(conn) => conn.authenticated_peer(),
            Self::Iroh(conn) => AuthenticatedPeer::IrohEd25519(conn.remote_ed25519()),
        }
    }

    /// Per-connection channel binding used for pairing SAS and transcripts.
    pub fn channel_binding(&self) -> [u8; 32] {
        match self {
            Self::Tcp(conn) => conn.handshake_hash(),
            Self::Iroh(conn) => conn.channel_binding(),
        }
    }

    /// Close immediately when supported (iroh QUIC); TCP closes on drop.
    pub fn close(&self) {
        if let Self::Iroh(conn) = self {
            conn.close();
        }
    }

    /// Send one application frame.
    pub async fn send_bytes(&mut self, payload: &[u8]) -> Result<(), TransportError> {
        match self {
            Self::Tcp(conn) => conn.send_bytes(payload).await,
            Self::Iroh(conn) => conn.send_bytes(payload).await,
        }
    }

    /// Receive one application frame.
    pub async fn recv_bytes(&mut self) -> Result<Vec<u8>, TransportError> {
        match self {
            Self::Tcp(conn) => conn.recv_bytes().await,
            Self::Iroh(conn) => conn.recv_bytes().await,
        }
    }

    /// Serialize `value` as JSON and send it as one frame.
    pub async fn send_json<T: Serialize>(&mut self, value: &T) -> Result<(), TransportError> {
        match self {
            Self::Tcp(conn) => conn.send_json(value).await,
            Self::Iroh(conn) => conn.send_json(value).await,
        }
    }

    /// Receive one frame and deserialize it as JSON.
    pub async fn recv_json<T: DeserializeOwned>(&mut self) -> Result<T, TransportError> {
        match self {
            Self::Tcp(conn) => conn.recv_json().await,
            Self::Iroh(conn) => conn.recv_json().await,
        }
    }
}

/// A listener that can accept connections from TCP and/or iroh and exposes
/// the reachable endpoint descriptors to advertise in invites.
///
/// Accepted connections are buffered in a bounded per-transport queue fed by
/// persistent accept loops, so concurrent peers are served in order instead of
/// the first completed handshake aborting the others.
pub struct TransportListener {
    tcp: Option<Arc<NoiseListener>>,
    tcp_advertised: Option<String>,
    tcp_rx: Option<AsyncMutex<mpsc::Receiver<Connection>>>,
    tcp_accept_task: Option<JoinHandle<()>>,
    iroh: Option<Arc<IrohTransport>>,
}

impl fmt::Debug for TransportListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransportListener")
            .field("tcp_advertised", &self.tcp_advertised)
            .field("iroh", &self.iroh.as_ref().map(|t| t.endpoint_id_bytes()))
            .finish_non_exhaustive()
    }
}

impl Drop for TransportListener {
    fn drop(&mut self) {
        if let Some(task) = &self.tcp_accept_task {
            task.abort();
        }
    }
}

/// Continuously accept TCP sockets and run Noise responder handshakes
/// concurrently (bounded by a semaphore), queueing completed connections.
async fn tcp_accept_loop(listener: Arc<NoiseListener>, tx: mpsc::Sender<Connection>) {
    let mut handshakes: JoinSet<Option<NoiseConnection>> = JoinSet::new();
    let permits = Arc::new(Semaphore::new(MAX_PENDING_TCP_HANDSHAKES));
    loop {
        tokio::select! {
            stream = listener.accept_stream() => match stream {
                Ok(stream) => {
                    let Ok(permit) = permits.clone().try_acquire_owned() else {
                        // Too many pending handshakes: drop the excess connection.
                        continue;
                    };
                    let listener = listener.clone();
                    handshakes.spawn(async move {
                        let _permit = permit;
                        match timeout(TCP_HANDSHAKE_TIMEOUT, listener.handshake_responder(stream)).await {
                            Ok(Ok(conn)) => Some(conn),
                            _ => None,
                        }
                    });
                }
                Err(_) => {
                    // Transient accept error (e.g. fd pressure): back off briefly.
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            },
            Some(joined) = handshakes.join_next() => {
                if let Ok(Some(conn)) = joined
                    && tx.send(Connection::Tcp(conn)).await.is_err()
                {
                    break;
                }
            }
        }
    }
    handshakes.abort_all();
}

impl TransportListener {
    /// Bind a Noise/TCP listener and resolve its advertised address.
    ///
    /// Wildcard binds (`0.0.0.0`, `[::]`) are rejected unless an explicit
    /// reachable `advertise` host:port is provided.
    pub async fn bind_tcp(
        listen_addr: &str,
        advertise: Option<&str>,
        static_keys: &NoiseStaticKeys,
    ) -> Result<Self, TransportError> {
        let listener = Arc::new(NoiseListener::bind(listen_addr, static_keys).await?);
        let bound = listener.local_addr()?;
        let advertised =
            resolve_advertised_addr(&bound, advertise).map_err(TransportError::InvalidAddress)?;
        let (tx, rx) = mpsc::channel(ACCEPT_QUEUE_CAPACITY);
        let accept_task = tokio::spawn(tcp_accept_loop(listener.clone(), tx));
        Ok(Self {
            tcp: Some(listener),
            tcp_advertised: Some(advertised),
            tcp_rx: Some(AsyncMutex::new(rx)),
            tcp_accept_task: Some(accept_task),
            iroh: None,
        })
    }

    /// Create an iroh-only listener (no TCP endpoint).
    pub fn from_iroh(iroh: Arc<IrohTransport>) -> Result<Self, TransportError> {
        let mut empty = Self {
            tcp: None,
            tcp_advertised: None,
            tcp_rx: None,
            tcp_accept_task: None,
            iroh: None,
        };
        empty.with_iroh(iroh)?;
        Ok(empty)
    }

    /// Attach an iroh endpoint to this listener (both transports are accepted).
    ///
    /// On error the listener is left unchanged, so callers can keep serving
    /// TCP-only as a fallback.
    pub fn with_iroh(&mut self, iroh: Arc<IrohTransport>) -> Result<(), TransportError> {
        // Validate that the endpoint can produce a dialable descriptor now.
        let _ = iroh.descriptor()?;
        self.iroh = Some(iroh);
        Ok(())
    }

    /// Reachable endpoint descriptors to advertise in an invite (TCP first,
    /// then a live iroh descriptor).
    pub fn descriptors(&self) -> Vec<EndpointDescriptor> {
        let mut out = Vec::new();
        if let Some(addr) = &self.tcp_advertised {
            out.push(EndpointDescriptor::tcp(addr.clone()));
        }
        if let Some(iroh) = &self.iroh
            && let Ok(descriptor) = iroh.descriptor()
        {
            out.push(descriptor);
        }
        out
    }

    /// Bound TCP address, if a TCP listener is attached.
    pub fn tcp_local_addr(&self) -> Option<SocketAddr> {
        self.tcp.as_ref().and_then(|l| l.local_addr().ok())
    }

    /// Attached iroh transport, if any.
    pub fn iroh(&self) -> Option<&Arc<IrohTransport>> {
        self.iroh.as_ref()
    }

    /// Accept the next established connection from any attached transport.
    ///
    /// Both sources are cancel-safe queues: dropping this future on a timeout
    /// or `select!` never discards an already accepted connection or aborts an
    /// in-progress handshake.
    pub async fn accept(&self) -> Result<Connection, TransportError> {
        match (&self.tcp_rx, &self.iroh) {
            (Some(tcp_rx), Some(iroh)) => {
                let mut rx = tcp_rx.lock().await;
                tokio::select! {
                    conn = rx.recv() => conn.ok_or(TransportError::Closed),
                    conn = iroh.accept() => conn.map(Connection::Iroh),
                }
            }
            (Some(tcp_rx), None) => {
                let mut rx = tcp_rx.lock().await;
                rx.recv().await.ok_or(TransportError::Closed)
            }
            (None, Some(iroh)) => iroh.accept().await.map(Connection::Iroh),
            (None, None) => Err(TransportError::Protocol(
                "no transport listener configured".to_string(),
            )),
        }
    }

    /// Accept one connection within an overall deadline. A timeout does not
    /// discard connections that finish handshaking in the background.
    pub async fn accept_timeout(&self, max_wait: Duration) -> Result<Connection, TransportError> {
        timeout(max_wait, self.accept())
            .await
            .map_err(|_| TransportError::Timeout)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noise_frame_validation_rejects_oversize() {
        assert!(noise::validate_incoming_len(0).is_ok());
        assert!(noise::validate_incoming_len(MAX_FRAME_LEN).is_ok());
        assert!(matches!(
            noise::validate_incoming_len(MAX_FRAME_LEN + 1),
            Err(TransportError::MessageTooLarge { .. })
        ));
    }
}
