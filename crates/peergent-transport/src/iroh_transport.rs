//! iroh QUIC transport backend (NAT traversal, relay fallback, discovery).
//!
//! Each iroh endpoint uses the peergent Ed25519 identity as its iroh
//! [`EndpointId`], so the TLS-authenticated QUIC peer id is exactly
//! `identity.ed25519_pub`. Pairing transcript signatures bind a channel binding
//! derived from the TLS exporter of the connection (`export_keying_material`),
//! mirroring the Noise handshake hash used on the TCP path.

use std::{
    collections::BTreeSet,
    fmt,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMode, RelayUrl, SecretKey,
    endpoint::{Connection, RecvStream, SendStream, presets},
    tls::CaTlsConfig,
};
use peergent_core::EndpointDescriptor;
use rustls_pki_types::CertificateDer;
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{Mutex as AsyncMutex, Semaphore, mpsc},
    task::{JoinHandle, JoinSet},
    time::timeout,
};
use zeroize::Zeroizing;

use crate::{AuthenticatedPeer, MAX_FRAME_LEN, TransportError};

/// ALPN protocol identifier for peergent v3 connections over iroh.
pub const IROH_ALPN: &[u8] = b"peergent/transport/3";

// RFC 8446 §7.5: exporter labels must not start with "EXPORTER-".
const CHANNEL_BINDING_LABEL: &[u8] = b"peergent/iroh/channel-binding/v3";
const CHANNEL_BINDING_CONTEXT: &[u8] = b"peergent/iroh/v3";
const CHANNEL_BINDING_DOMAIN: &[u8] = b"peergent/iroh/channel-binding/v3\0";
const ACCEPT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const LINGER_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PENDING_ACCEPTS: usize = 16;
const ACCEPT_QUEUE_CAPACITY: usize = 16;
const MAX_DIRECT_ADDRS: usize = 16;
const MAX_RELAY_URL_LEN: usize = 512;
const DEFAULT_ONLINE_TIMEOUT: Duration = Duration::from_secs(10);

/// Relay / discovery configuration for the iroh endpoint.
#[derive(Debug, Clone)]
pub enum IrohRelayMode {
    /// Use the n0 production relays and DNS/PKARR discovery (default CLI mode).
    N0,
    /// Use an explicit relay map (self-hosted relay or tests). No discovery is
    /// configured; peers are dialed from their invite/stored descriptors.
    Custom {
        /// Relay base URLs (must parse as iroh `RelayUrl`, e.g. `https://...`).
        urls: Vec<String>,
        /// When non-empty, **only** these DER-encoded root certificates are
        /// trusted for the relay TLS connection (local test relays or private
        /// CAs). When empty, the default embedded web PKI roots are used.
        tls_roots_der: Vec<Vec<u8>>,
        /// Remove direct IP transports, forcing all traffic through the relay
        /// (simulates a peer with no reachable direct path, e.g. symmetric NAT).
        relay_only: bool,
    },
}

/// Configuration for the iroh transport backend.
#[derive(Debug, Clone)]
pub struct IrohConfig {
    /// Relay/discovery mode.
    pub relay: IrohRelayMode,
    /// Maximum time to wait for the endpoint to become online on its relay.
    pub online_timeout: Duration,
}

impl Default for IrohConfig {
    fn default() -> Self {
        Self {
            relay: IrohRelayMode::N0,
            online_timeout: DEFAULT_ONLINE_TIMEOUT,
        }
    }
}

impl IrohConfig {
    /// Production defaults: n0 relays + DNS/PKARR discovery.
    pub fn n0() -> Self {
        Self::default()
    }

    /// Explicit relay map, with no discovery.
    pub fn custom_relay(urls: Vec<String>, tls_roots_der: Vec<Vec<u8>>, relay_only: bool) -> Self {
        Self {
            relay: IrohRelayMode::Custom {
                urls,
                tls_roots_der,
                relay_only,
            },
            online_timeout: DEFAULT_ONLINE_TIMEOUT,
        }
    }

    /// Override the relay online timeout.
    pub fn with_online_timeout(mut self, online_timeout: Duration) -> Self {
        self.online_timeout = online_timeout;
        self
    }
}

/// A bound iroh QUIC endpoint that can dial descriptors and accept incoming
/// peergent connections. Accepted connections are buffered in a bounded queue
/// fed by a persistent accept loop.
pub struct IrohTransport {
    endpoint: Endpoint,
    relay_only: bool,
    inbox: AsyncMutex<mpsc::Receiver<IrohConnection>>,
    accept_task: JoinHandle<()>,
}

impl Drop for IrohTransport {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

impl fmt::Debug for IrohTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let endpoint_id = self.endpoint.id().to_string();
        f.debug_struct("IrohTransport")
            .field("endpoint_id", &endpoint_id)
            .field("relay_only", &self.relay_only)
            .finish_non_exhaustive()
    }
}

impl IrohTransport {
    /// Bind an iroh endpoint using the peergent Ed25519 identity secret.
    ///
    /// The endpoint id (`NodeId`) is the Ed25519 public key derived from
    /// `ed25519_secret`. When relays are configured this waits (bounded by
    /// [`IrohConfig::online_timeout`]) until a home relay is connected, so
    /// generated descriptors are dialable.
    pub async fn bind(
        ed25519_secret: &[u8; 32],
        config: IrohConfig,
    ) -> Result<Self, TransportError> {
        let seed = Zeroizing::new(*ed25519_secret);
        let secret_key = SecretKey::from_bytes(&seed);
        let expected_id = secret_key.public();
        let relay_only = matches!(
            config.relay,
            IrohRelayMode::Custom {
                relay_only: true,
                ..
            }
        );
        let builder = match &config.relay {
            IrohRelayMode::N0 => Endpoint::builder(presets::N0),
            IrohRelayMode::Custom {
                urls,
                tls_roots_der,
                ..
            } => {
                if urls.is_empty() {
                    return Err(TransportError::InvalidAddress(
                        "iroh relay URL list is empty".to_string(),
                    ));
                }
                let relay_urls = urls
                    .iter()
                    .map(|url| {
                        url.parse::<RelayUrl>().map_err(|e| {
                            TransportError::InvalidAddress(format!(
                                "invalid iroh relay URL '{url}': {e}"
                            ))
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let mut builder =
                    Endpoint::builder(presets::Minimal).relay_mode(RelayMode::custom(relay_urls));
                if !tls_roots_der.is_empty() {
                    let roots = tls_roots_der
                        .iter()
                        .map(|der| CertificateDer::from(der.clone()));
                    builder = builder.ca_tls_config(CaTlsConfig::custom_roots(roots));
                }
                if relay_only {
                    builder = builder.clear_ip_transports();
                }
                builder
            }
        };
        let endpoint = builder
            .secret_key(secret_key)
            .alpns(vec![IROH_ALPN.to_vec()])
            .bind()
            .await
            .map_err(|e| TransportError::Iroh(e.to_string()))?;
        if endpoint.id() != expected_id {
            endpoint.close().await;
            return Err(TransportError::RemoteKeyMismatch);
        }
        // Never let relay unavailability abort the endpoint itself: if the
        // relay cannot be reached within the timeout we keep the bound endpoint
        // (direct addresses may still make it reachable on a LAN). Descriptor
        // generation reports an error only if neither a relay URL nor a direct
        // address is available (e.g. relay_only mode while offline).
        let _ = timeout(config.online_timeout, endpoint.online()).await;
        let (tx, rx) = mpsc::channel(ACCEPT_QUEUE_CAPACITY);
        let accept_task = tokio::spawn(iroh_accept_loop(endpoint.clone(), tx));
        Ok(Self {
            endpoint,
            relay_only,
            inbox: AsyncMutex::new(rx),
            accept_task,
        })
    }

    /// The 32-byte Ed25519 public key that identifies this endpoint.
    pub fn endpoint_id_bytes(&self) -> [u8; 32] {
        *self.endpoint.id().as_bytes()
    }

    /// Build the endpoint descriptor for invites and pairing.
    ///
    /// The descriptor is computed from the endpoint's current addresses and
    /// always passes core shape validation (bounded relay URL/direct addrs).
    pub fn descriptor(&self) -> Result<EndpointDescriptor, TransportError> {
        let addr = self.endpoint.addr();
        let relay_url = match addr.relay_urls().next() {
            Some(url) => {
                let value = url.to_string();
                if value.len() > MAX_RELAY_URL_LEN {
                    return Err(TransportError::InvalidAddress(
                        "iroh relay URL is too long".to_string(),
                    ));
                }
                Some(value)
            }
            None => None,
        };
        let mut direct_addrs = BTreeSet::new();
        if !self.relay_only {
            for socket in addr.ip_addrs() {
                if socket.port() != 0 && !ip_is_wildcard(socket.ip()) {
                    direct_addrs.insert(socket.to_string());
                }
            }
        }
        let direct_addrs: Vec<String> = direct_addrs.into_iter().take(MAX_DIRECT_ADDRS).collect();
        let descriptor = EndpointDescriptor::iroh(
            encode_endpoint_id(&self.endpoint_id_bytes()),
            relay_url,
            direct_addrs,
        );
        descriptor
            .validate_basic()
            .map_err(TransportError::InvalidAddress)?;
        Ok(descriptor)
    }

    /// Connect to an iroh endpoint descriptor, pinning the expected Ed25519 id.
    pub async fn connect(
        &self,
        descriptor: &EndpointDescriptor,
        expected_ed25519: &[u8; 32],
        max_wait: Duration,
    ) -> Result<IrohConnection, TransportError> {
        let endpoint_addr = endpoint_addr_from_descriptor(descriptor, expected_ed25519)?;
        timeout(max_wait, async {
            let conn = self
                .endpoint
                .connect(endpoint_addr, IROH_ALPN)
                .await
                .map_err(|e| TransportError::Iroh(e.to_string()))?;
            ensure_hybrid_tls_group(&conn)?;
            if conn.remote_id().as_bytes() != expected_ed25519 {
                conn.close(0u8.into(), b"identity mismatch");
                return Err(TransportError::RemoteKeyMismatch);
            }
            if conn.alpn() != IROH_ALPN {
                conn.close(0u8.into(), b"unsupported alpn");
                return Err(TransportError::Protocol(
                    "iroh peer negotiated an unexpected ALPN".to_string(),
                ));
            }
            let (send, recv) = conn
                .open_bi()
                .await
                .map_err(|e| TransportError::Iroh(e.to_string()))?;
            IrohConnection::new(self.endpoint.clone(), conn, send, recv)
        })
        .await
        .map_err(|_| TransportError::Timeout)?
    }

    /// Accept the next established incoming iroh connection from the
    /// persistent accept queue.
    ///
    /// All clones of this endpoint share one queue: callers should have a
    /// single acceptor at a time (other tasks may still use the endpoint to
    /// dial outbound connections).
    pub async fn accept(&self) -> Result<IrohConnection, TransportError> {
        let mut rx = self.inbox.lock().await;
        rx.recv().await.ok_or(TransportError::Closed)
    }

    /// Accept one connection with an overall timeout.
    pub async fn accept_timeout(
        &self,
        max_wait: Duration,
    ) -> Result<IrohConnection, TransportError> {
        timeout(max_wait, self.accept())
            .await
            .map_err(|_| TransportError::Timeout)?
    }

    /// Close the endpoint and its sockets.
    pub async fn close(&self) {
        self.endpoint.close().await;
    }
}

/// Persistent incoming-connection loop for an iroh endpoint.
///
/// Handshakes run concurrently (bounded semaphore) and completed connections
/// are queued in a bounded channel; a completed extra connection is never
/// discarded because another one finished first.
async fn iroh_accept_loop(endpoint: Endpoint, tx: mpsc::Sender<IrohConnection>) {
    let mut pending: JoinSet<Result<IrohConnection, TransportError>> = JoinSet::new();
    let permits = Arc::new(Semaphore::new(MAX_PENDING_ACCEPTS));
    loop {
        tokio::select! {
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else {
                    break;
                };
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    // Too many pending handshakes: drop the excess incoming.
                    continue;
                };
                let endpoint = endpoint.clone();
                pending.spawn(async move {
                    let _permit = permit;
                    let accepting = incoming
                        .accept()
                        .map_err(|e| TransportError::Iroh(e.to_string()))?;
                    timeout(ACCEPT_HANDSHAKE_TIMEOUT, async {
                        let conn = accepting
                            .await
                            .map_err(|e| TransportError::Iroh(e.to_string()))?;
                        ensure_hybrid_tls_group(&conn)?;
                        if conn.alpn() != IROH_ALPN {
                            conn.close(0u8.into(), b"unsupported alpn");
                            return Err(TransportError::Protocol(
                                "iroh peer negotiated an unexpected ALPN".to_string(),
                            ));
                        }
                        // QUIC only signals `accept_bi` once the peer writes
                        // the first bytes of its stream (the peergent client
                        // sends its first frame immediately after connect).
                        let (send, recv) = conn
                            .accept_bi()
                            .await
                            .map_err(|e| TransportError::Iroh(e.to_string()))?;
                        IrohConnection::new(endpoint, conn, send, recv)
                    })
                    .await
                    .map_err(|_| TransportError::Timeout)?
                });
            }
            Some(joined) = pending.join_next() => {
                if let Ok(Ok(conn)) = joined
                    && tx.send(conn).await.is_err()
                {
                    break;
                }
            }
        }
    }
    pending.abort_all();
}

/// One bidirectional QUIC stream carrying length-prefixed peergent frames.
pub struct IrohConnection {
    endpoint: Endpoint,
    conn: Connection,
    send: SendStream,
    recv: RecvStream,
    remote_ed25519: [u8; 32],
    channel_binding: [u8; 32],
    closed: AtomicBool,
}

impl fmt::Debug for IrohConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IrohConnection")
            .field("remote_ed25519", &self.remote_ed25519)
            .field("channel_binding", &self.channel_binding)
            .finish_non_exhaustive()
    }
}

impl IrohConnection {
    fn new(
        endpoint: Endpoint,
        conn: Connection,
        send: SendStream,
        recv: RecvStream,
    ) -> Result<Self, TransportError> {
        ensure_hybrid_tls_group(&conn)?;
        let remote_ed25519 = *conn.remote_id().as_bytes();
        let channel_binding = iroh_channel_binding(&conn)?;
        Ok(Self {
            endpoint,
            conn,
            send,
            recv,
            remote_ed25519,
            channel_binding,
            closed: AtomicBool::new(false),
        })
    }

    /// The peer's Ed25519 endpoint id (TLS-authenticated by QUIC).
    pub fn remote_ed25519(&self) -> [u8; 32] {
        self.remote_ed25519
    }

    /// Peer identity authenticated by the QUIC/TLS channel.
    pub fn authenticated_peer(&self) -> AuthenticatedPeer {
        AuthenticatedPeer::IrohEd25519(self.remote_ed25519)
    }

    /// Channel binding derived from this QUIC/TLS session's exporter.
    pub fn channel_binding(&self) -> [u8; 32] {
        self.channel_binding
    }

    /// Close the QUIC connection now (skips the drop linger task).
    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.conn.close(0u8.into(), b"done");
    }

    /// Send one length-prefixed frame.
    pub async fn send_bytes(&mut self, payload: &[u8]) -> Result<(), TransportError> {
        write_frame(&mut self.send, payload).await
    }

    /// Receive one length-prefixed frame.
    pub async fn recv_bytes(&mut self) -> Result<Vec<u8>, TransportError> {
        read_frame(&mut self.recv).await
    }

    /// Serialize `value` as JSON and send it as one frame.
    pub async fn send_json<T: Serialize>(&mut self, value: &T) -> Result<(), TransportError> {
        let bytes = serde_json::to_vec(value)?;
        self.send_bytes(&bytes).await
    }

    /// Receive one frame and deserialize it as JSON.
    pub async fn recv_json<T: DeserializeOwned>(&mut self) -> Result<T, TransportError> {
        let bytes = self.recv_bytes().await?;
        Ok(serde_json::from_slice(&bytes)?)
    }
}

impl Drop for IrohConnection {
    fn drop(&mut self) {
        if self.closed.load(Ordering::SeqCst) {
            return;
        }
        // Dropping the last handle to a QUIC connection sends CONNECTION_CLOSE
        // immediately, which may make the peer discard a reply that is still in
        // flight. Keep the connection (and endpoint) alive briefly until the
        // peer, which is the last receiver and calls `close()` after reading,
        // closes; then close.
        let conn = self.conn.clone();
        let endpoint = self.endpoint.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = timeout(LINGER_TIMEOUT, conn.closed()).await;
                conn.close(0u8.into(), b"");
                drop(endpoint);
            });
        } else {
            self.conn.close(0u8.into(), b"");
        }
    }
}

/// Write one length-prefixed frame to a stream.
async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), TransportError> {
    if payload.len() > MAX_FRAME_LEN {
        return Err(TransportError::MessageTooLarge {
            len: payload.len(),
            max: MAX_FRAME_LEN,
        });
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| TransportError::Protocol("frame length overflow".to_string()))?;
    writer
        .write_all(&len.to_be_bytes())
        .await
        .map_err(TransportError::Io)?;
    writer
        .write_all(payload)
        .await
        .map_err(TransportError::Io)?;
    Ok(())
}

/// Read one length-prefixed frame from a stream, enforcing [`MAX_FRAME_LEN`].
async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>, TransportError> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(TransportError::Io)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_LEN {
        return Err(TransportError::MessageTooLarge {
            len,
            max: MAX_FRAME_LEN,
        });
    }
    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .await
        .map_err(TransportError::Io)?;
    Ok(payload)
}

fn encode_endpoint_id(bytes: &[u8; 32]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn decode_endpoint_id(value: &str) -> Result<[u8; 32], TransportError> {
    let bytes = URL_SAFE_NO_PAD.decode(value).map_err(|_| {
        TransportError::InvalidAddress("iroh endpoint_id is not valid base64url".to_string())
    })?;
    bytes.try_into().map_err(|_| {
        TransportError::InvalidAddress("iroh endpoint_id must be 32 bytes".to_string())
    })
}

fn endpoint_addr_from_descriptor(
    descriptor: &EndpointDescriptor,
    expected_ed25519: &[u8; 32],
) -> Result<EndpointAddr, TransportError> {
    let EndpointDescriptor::Iroh {
        endpoint_id,
        relay_url,
        direct_addrs,
    } = descriptor
    else {
        return Err(TransportError::InvalidAddress(
            "expected an iroh endpoint descriptor".to_string(),
        ));
    };
    let id_bytes = decode_endpoint_id(endpoint_id)?;
    if &id_bytes != expected_ed25519 {
        return Err(TransportError::RemoteKeyMismatch);
    }
    let id = EndpointId::from_bytes(&id_bytes).map_err(|_| {
        TransportError::InvalidAddress("iroh endpoint_id is not a valid Ed25519 key".to_string())
    })?;
    let mut addr = EndpointAddr::new(id);
    if let Some(url) = relay_url {
        let url: RelayUrl = url
            .parse()
            .map_err(|e| TransportError::InvalidAddress(format!("invalid iroh relay_url: {e}")))?;
        addr = addr.with_relay_url(url);
    }
    for direct in direct_addrs {
        let socket: SocketAddr = direct.parse().map_err(|e| {
            TransportError::InvalidAddress(format!("invalid iroh direct address '{direct}': {e}"))
        })?;
        if socket.port() == 0 || ip_is_wildcard(socket.ip()) {
            return Err(TransportError::InvalidAddress(
                "iroh direct address must not be wildcard or port 0".to_string(),
            ));
        }
        addr = addr.with_ip_addr(socket);
    }
    if addr.is_empty() {
        return Err(TransportError::InvalidAddress(
            "iroh descriptor has no relay URL or direct address".to_string(),
        ));
    }
    Ok(addr)
}

fn ip_is_wildcard(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_unspecified(),
        std::net::IpAddr::V6(v6) => {
            v6.is_unspecified() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_unspecified())
        }
    }
}

fn validate_hybrid_group(group: Option<noq::rustls::NamedGroup>) -> Result<(), TransportError> {
    if group == Some(noq::rustls::NamedGroup::X25519MLKEM768) {
        Ok(())
    } else {
        Err(TransportError::Protocol(
            "iroh TLS peer did not negotiate X25519MLKEM768 (protocol v3 downgrade rejected)"
                .to_string(),
        ))
    }
}

/// Enforce the TLS 1.3 hybrid group on a completed QUIC/TLS handshake.
/// Must run immediately after handshake completion and before any stream
/// creation/data; closes the connection on failure.
fn ensure_hybrid_tls_group(conn: &Connection) -> Result<(), TransportError> {
    let group = conn
        .handshake_data()
        .and_then(|data| data.downcast::<noq::crypto::rustls::HandshakeData>().ok())
        .and_then(|data| data.negotiated_key_exchange_group);
    let result = validate_hybrid_group(group);
    if result.is_err() {
        conn.close(0u8.into(), b"x25519mlkem768 required");
    }
    result
}

fn iroh_channel_binding(conn: &Connection) -> Result<[u8; 32], TransportError> {
    let mut exported = [0u8; 32];
    conn.export_keying_material(
        &mut exported,
        CHANNEL_BINDING_LABEL,
        CHANNEL_BINDING_CONTEXT,
    )
    .map_err(|e| TransportError::Iroh(format!("failed to export keying material: {e:?}")))?;
    let mut hasher = Sha256::new();
    hasher.update(CHANNEL_BINDING_DOMAIN);
    hasher.update(exported);
    let digest = hasher.finalize();
    let mut binding = [0u8; 32];
    binding.copy_from_slice(&digest);
    Ok(binding)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_group_validation_requires_x25519mlkem768() {
        assert!(validate_hybrid_group(Some(noq::rustls::NamedGroup::X25519MLKEM768)).is_ok());
        let err = validate_hybrid_group(Some(noq::rustls::NamedGroup::X25519)).unwrap_err();
        assert!(
            matches!(&err, TransportError::Protocol(msg) if msg.contains("did not negotiate X25519MLKEM768")),
            "unexpected error: {err:?}"
        );
        assert!(validate_hybrid_group(None).is_err());
    }

    #[tokio::test]
    async fn framing_rejects_oversize_send_and_receive_before_payload_read() {
        let (mut client, mut server) = tokio::io::duplex(1024);

        let err = write_frame(&mut client, &vec![0u8; MAX_FRAME_LEN + 1])
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            TransportError::MessageTooLarge { len, max }
                if len == MAX_FRAME_LEN + 1 && max == MAX_FRAME_LEN
        ));

        write_frame(&mut client, b"hello").await.unwrap();
        assert_eq!(read_frame(&mut server).await.unwrap(), b"hello");

        // A header claiming MAX_FRAME_LEN + 1 is rejected without waiting for
        // or allocating the payload.
        tokio::io::AsyncWriteExt::write_all(
            &mut client,
            &((MAX_FRAME_LEN + 1) as u32).to_be_bytes(),
        )
        .await
        .unwrap();
        let err = read_frame(&mut server).await.unwrap_err();
        assert!(matches!(
            err,
            TransportError::MessageTooLarge { len, max }
                if len == MAX_FRAME_LEN + 1 && max == MAX_FRAME_LEN
        ));
    }
}
