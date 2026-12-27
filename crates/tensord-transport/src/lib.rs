#![forbid(unsafe_code)]
//! Noise_XX encrypted TCP transport with strict framing.
//!
//! Pattern: `Noise_XX_25519_ChaChaPoly_BLAKE2s` (mutual authentication, forward
//! secrecy). Handshake frames use a 2-byte big-endian length prefix; encrypted
//! application frames use a 4-byte big-endian *plaintext* length prefix followed
//! by the Noise ciphertext (plaintext length + 16-byte tag). Because a Noise
//! message cannot exceed 65,535 bytes, application plaintext is capped at
//! [`MAX_FRAME_LEN`] = 65,519 bytes and larger payloads are rejected before send.

use std::{fmt, net::SocketAddr, time::Duration};

use serde::{Serialize, de::DeserializeOwned};
use snow::{Builder, HandshakeState, TransportState, params::NoiseParams};
use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, ToSocketAddrs},
    time::timeout,
};

/// Noise protocol parameters for every tensord connection.
pub const NOISE_PARAMS: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
/// Maximum plaintext bytes in one application frame (65,535 - 16-byte tag).
pub const MAX_FRAME_LEN: usize = 65_519;
const NOISE_TAG_LEN: usize = 16;
const HANDSHAKE_BUF_LEN: usize = 65_535;

/// Errors produced by tensord-transport.
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("noise error: {0}")]
    Snow(String),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("remote static key does not match the expected pinned key")]
    RemoteKeyMismatch,
    #[error("frame is {len} bytes (max {max})")]
    MessageTooLarge { len: usize, max: usize },
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("timed out")]
    Timeout,
}

fn noise_err(err: snow::Error) -> TransportError {
    TransportError::Snow(err.to_string())
}

fn noise_params() -> Result<NoiseParams, TransportError> {
    NOISE_PARAMS.parse::<NoiseParams>().map_err(noise_err)
}

fn builder(local_secret: &[u8; 32]) -> Result<Builder<'_>, TransportError> {
    Ok(Builder::new(noise_params()?).local_private_key(local_secret))
}

async fn write_handshake_frame(
    stream: &mut TcpStream,
    payload: &[u8],
) -> Result<(), TransportError> {
    let len = u16::try_from(payload.len())
        .map_err(|_| TransportError::Protocol("handshake frame exceeds 65535 bytes".to_string()))?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(payload).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_handshake_frame(stream: &mut TcpStream) -> Result<Vec<u8>, TransportError> {
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await?;
    let len = usize::from(u16::from_be_bytes(len_buf));
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    Ok(payload)
}

fn static_key_from_handshake(hs: &HandshakeState) -> Result<[u8; 32], TransportError> {
    let remote = hs.get_remote_static().ok_or_else(|| {
        TransportError::Protocol("noise handshake did not yield a remote static key".to_string())
    })?;
    remote
        .try_into()
        .map_err(|_| TransportError::Protocol("unexpected remote static key length".to_string()))
}

fn hash_from_handshake(hs: &HandshakeState) -> Result<[u8; 32], TransportError> {
    hs.get_handshake_hash()
        .try_into()
        .map_err(|_| TransportError::Protocol("unexpected handshake hash length".to_string()))
}

/// A Noise-encrypted, length-prefixed JSON connection.
pub struct SecureConnection {
    stream: TcpStream,
    transport: TransportState,
    remote_static: [u8; 32],
    handshake_hash: [u8; 32],
}

impl fmt::Debug for SecureConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecureConnection")
            .field("remote_static", &self.remote_static)
            .field("handshake_hash", &self.handshake_hash)
            .finish_non_exhaustive()
    }
}

impl SecureConnection {
    /// The peer's X25519 static key learned during the Noise handshake.
    pub fn remote_static(&self) -> [u8; 32] {
        self.remote_static
    }

    /// The Noise handshake hash (identical on both ends; used for SAS).
    pub fn handshake_hash(&self) -> [u8; 32] {
        self.handshake_hash
    }

    /// Encrypt and send one application frame.
    pub async fn send_bytes(&mut self, payload: &[u8]) -> Result<(), TransportError> {
        if payload.len() > MAX_FRAME_LEN {
            return Err(TransportError::MessageTooLarge {
                len: payload.len(),
                max: MAX_FRAME_LEN,
            });
        }
        let mut out = vec![0u8; payload.len() + NOISE_TAG_LEN];
        let written = self
            .transport
            .write_message(payload, &mut out)
            .map_err(noise_err)?;
        let len = u32::try_from(payload.len())
            .map_err(|_| TransportError::Protocol("frame length overflow".to_string()))?;
        self.stream.write_all(&len.to_be_bytes()).await?;
        self.stream.write_all(&out[..written]).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Receive and decrypt one application frame.
    pub async fn recv_bytes(&mut self) -> Result<Vec<u8>, TransportError> {
        let mut len_buf = [0u8; 4];
        self.stream.read_exact(&mut len_buf).await?;
        let len = u32::from_be_bytes(len_buf) as usize;
        validate_incoming_len(len)?;
        let mut ciphertext = vec![0u8; len + NOISE_TAG_LEN];
        self.stream.read_exact(&mut ciphertext).await?;
        let mut plaintext = vec![0u8; len];
        let read = self
            .transport
            .read_message(&ciphertext, &mut plaintext)
            .map_err(noise_err)?;
        if read != len {
            return Err(TransportError::Protocol(format!(
                "decrypted length {read} does not match framed length {len}"
            )));
        }
        Ok(plaintext)
    }

    /// Serialize `value` as JSON and send it as one encrypted frame.
    pub async fn send_json<T: Serialize>(&mut self, value: &T) -> Result<(), TransportError> {
        let bytes = serde_json::to_vec(value)?;
        self.send_bytes(&bytes).await
    }

    /// Receive one encrypted frame and deserialize it as JSON.
    pub async fn recv_json<T: DeserializeOwned>(&mut self) -> Result<T, TransportError> {
        let bytes = self.recv_bytes().await?;
        Ok(serde_json::from_slice(&bytes)?)
    }
}

fn validate_incoming_len(len: usize) -> Result<(), TransportError> {
    if len > MAX_FRAME_LEN {
        return Err(TransportError::MessageTooLarge {
            len,
            max: MAX_FRAME_LEN,
        });
    }
    Ok(())
}

/// Listener that performs the responder side of Noise_XX for each accepted TCP
/// connection. The listener itself holds no mutable connection state.
pub struct SecureListener {
    listener: TcpListener,
    local_secret: [u8; 32],
}

impl SecureListener {
    /// Bind a Noise listener on `addr`.
    pub async fn bind(
        addr: impl ToSocketAddrs,
        local_static_secret: &[u8; 32],
    ) -> Result<Self, TransportError> {
        let listener = TcpListener::bind(addr).await?;
        Ok(Self {
            listener,
            local_secret: *local_static_secret,
        })
    }

    /// The bound local address (useful with port 0).
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.listener.local_addr()?)
    }

    /// Accept one connection and complete the Noise_XX responder handshake.
    pub async fn accept(&self) -> Result<SecureConnection, TransportError> {
        let (mut stream, _peer) = self.listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let mut hs = builder(&self.local_secret)?
            .build_responder()
            .map_err(noise_err)?;

        let mut buf = vec![0u8; HANDSHAKE_BUF_LEN];
        let msg1 = read_handshake_frame(&mut stream).await?;
        hs.read_message(&msg1, &mut buf).map_err(noise_err)?;

        let len = hs.write_message(&[], &mut buf).map_err(noise_err)?;
        write_handshake_frame(&mut stream, &buf[..len]).await?;

        let msg3 = read_handshake_frame(&mut stream).await?;
        hs.read_message(&msg3, &mut buf).map_err(noise_err)?;

        let remote_static = static_key_from_handshake(&hs)?;
        let handshake_hash = hash_from_handshake(&hs)?;
        let transport = hs.into_transport_mode().map_err(noise_err)?;
        Ok(SecureConnection {
            stream,
            transport,
            remote_static,
            handshake_hash,
        })
    }

    /// Accept one connection with a timeout covering the TCP accept and handshake.
    pub async fn accept_timeout(
        &self,
        max_wait: Duration,
    ) -> Result<SecureConnection, TransportError> {
        timeout(max_wait, self.accept())
            .await
            .map_err(|_| TransportError::Timeout)?
    }
}

/// Dial `addr`, run the Noise_XX initiator handshake, and require the responder's
/// static key to equal `expected_remote_static`.
///
/// The pinned key is checked after reading handshake message 2 and *before*
/// sending message 3, so no application data is ever sent to an unverified peer.
pub async fn connect(
    addr: impl ToSocketAddrs,
    local_static_secret: &[u8; 32],
    expected_remote_static: &[u8; 32],
    max_wait: Duration,
) -> Result<SecureConnection, TransportError> {
    timeout(
        max_wait,
        connect_inner(addr, local_static_secret, expected_remote_static),
    )
    .await
    .map_err(|_| TransportError::Timeout)?
}

async fn connect_inner(
    addr: impl ToSocketAddrs,
    local_static_secret: &[u8; 32],
    expected_remote_static: &[u8; 32],
) -> Result<SecureConnection, TransportError> {
    let mut stream = TcpStream::connect(addr).await?;
    let _ = stream.set_nodelay(true);
    let mut hs = builder(local_static_secret)?
        .build_initiator()
        .map_err(noise_err)?;

    let mut buf = vec![0u8; HANDSHAKE_BUF_LEN];
    let len = hs.write_message(&[], &mut buf).map_err(noise_err)?;
    write_handshake_frame(&mut stream, &buf[..len]).await?;

    let msg2 = read_handshake_frame(&mut stream).await?;
    hs.read_message(&msg2, &mut buf).map_err(noise_err)?;
    let remote_static = static_key_from_handshake(&hs)?;
    if &remote_static != expected_remote_static {
        return Err(TransportError::RemoteKeyMismatch);
    }

    let len = hs.write_message(&[], &mut buf).map_err(noise_err)?;
    write_handshake_frame(&mut stream, &buf[..len]).await?;

    let handshake_hash = hash_from_handshake(&hs)?;
    let transport = hs.into_transport_mode().map_err(noise_err)?;
    Ok(SecureConnection {
        stream,
        transport,
        remote_static,
        handshake_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incoming_frame_validation_rejects_oversize() {
        assert!(validate_incoming_len(0).is_ok());
        assert!(validate_incoming_len(MAX_FRAME_LEN).is_ok());
        assert!(matches!(
            validate_incoming_len(MAX_FRAME_LEN + 1),
            Err(TransportError::MessageTooLarge { .. })
        ));
    }
}
