//! Hybrid PQNoise XX over TCP (`clatter` + RustCrypto ML-KEM-768), used for
//! local/LAN/offline connections and as the local-first fallback transport.

use std::{fmt, net::SocketAddr, time::Duration};

use clatter::bytearray::{ByteArray as _, SensitiveByteArray};
use clatter::constants::MAX_MESSAGE_LEN;
use clatter::crypto::cipher::ChaChaPoly;
use clatter::crypto::dh::X25519;
use clatter::crypto::hash::Sha256;
use clatter::error::{KemError, KemResult};
use clatter::handshakepattern::noise_hybrid_xx;
use clatter::traits::{CryptoComponent, Handshaker as _, Kem, Rng};
use clatter::{HybridHandshake, HybridHandshakeParams, KeyPair};
use ml_kem::kem::Decapsulate as _;
use ml_kem::ml_kem_768::{DecapsulationKey, EncapsulationKey};
use ml_kem::{B32 as MlKemB32, KeyExport as _, Seed as MlKemSeed, TryKeyInit as _};
use serde::{Serialize, de::DeserializeOwned};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, ToSocketAddrs},
    time::timeout,
};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::{AuthenticatedPeer, MAX_FRAME_LEN, NOISE_PROLOGUE, TransportError};

const NOISE_TAG_LEN: usize = 16;
const HANDSHAKE_BUF_LEN: usize = MAX_MESSAGE_LEN;

// Our application-frame cap + tag must fit clatter's maximum message length.
const _: () = assert!(MAX_FRAME_LEN + NOISE_TAG_LEN == MAX_MESSAGE_LEN);

/// Clatter `Kem` adapter over RustCrypto `ml-kem` 0.3.8 (ML-KEM-768), seed-based
/// 64-byte secret keys. Named `MLKEM768` to match clatter's protocol naming.
#[derive(Clone)]
pub(crate) struct MlKem768;

impl CryptoComponent for MlKem768 {
    fn name() -> &'static str {
        "MLKEM768"
    }
}

impl MlKem768 {
    fn public_from_seed(seed: &[u8; 64]) -> [u8; 1184] {
        let dk = DecapsulationKey::from_seed(MlKemSeed::from(*seed));
        let encoded = dk.encapsulation_key().to_bytes();
        let mut out = [0u8; 1184];
        out.copy_from_slice(encoded.as_slice());
        out
    }
}

impl Kem for MlKem768 {
    type SecretKey = SensitiveByteArray<[u8; 64]>;
    type PubKey = [u8; 1184];
    type Ct = [u8; 1088];
    type Ss = SensitiveByteArray<[u8; 32]>;

    fn genkey_rng<R: Rng>(rng: &mut R) -> KemResult<KeyPair<Self::PubKey, Self::SecretKey>> {
        let mut seed = Zeroizing::new([0u8; 64]);
        rng.fill_bytes(&mut seed[..]);
        let public = Self::public_from_seed(&seed);
        Ok(KeyPair::new(public, SensitiveByteArray::new(*seed)))
    }

    fn encapsulate<R: Rng>(pk: &[u8], rng: &mut R) -> KemResult<(Self::Ct, Self::Ss)> {
        let enc = EncapsulationKey::new_from_slice(pk).map_err(|_| KemError::Input)?;
        let mut m = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut m[..]);
        let (ct, ss) = enc.encapsulate_deterministic(&MlKemB32::from(*m));
        let mut ct_arr = [0u8; 1088];
        ct_arr.copy_from_slice(ct.as_slice());
        let mut ss_arr = [0u8; 32];
        ss_arr.copy_from_slice(ss.as_slice());
        Ok((ct_arr, SensitiveByteArray::new(ss_arr)))
    }

    fn decapsulate(ct: &[u8], sk: &[u8]) -> KemResult<Self::Ss> {
        let seed: [u8; 64] = sk.try_into().map_err(|_| KemError::Input)?;
        let seed = Zeroizing::new(seed);
        let ct_arr: [u8; 1088] = ct.try_into().map_err(|_| KemError::Input)?;
        let dk = DecapsulationKey::from_seed(MlKemSeed::from(*seed));
        let ss = dk
            .decapsulate_slice(&ct_arr)
            .map_err(|_| KemError::Decapsulation)?;
        let mut ss_arr = [0u8; 32];
        ss_arr.copy_from_slice(ss.as_slice());
        Ok(SensitiveByteArray::new(ss_arr))
    }
}

type Handshake = HybridHandshake<X25519, MlKem768, MlKem768, ChaChaPoly, Sha256>;

/// Local static key material for hybrid Noise TCP.
pub struct NoiseStaticKeys {
    x25519_secret: Zeroizing<[u8; 32]>,
    ml_kem_seed: Zeroizing<[u8; 64]>,
}

impl NoiseStaticKeys {
    /// Build from a 32-byte X25519 static secret and 64-byte ML-KEM-768 seed.
    pub fn new(x25519_secret: &[u8; 32], ml_kem_seed: &[u8; 64]) -> Self {
        Self {
            x25519_secret: Zeroizing::new(*x25519_secret),
            ml_kem_seed: Zeroizing::new(*ml_kem_seed),
        }
    }

    /// X25519 static public key derived from the local secret.
    pub fn x25519_public(&self) -> [u8; 32] {
        let secret = StaticSecret::from(*self.x25519_secret);
        X25519PublicKey::from(&secret).to_bytes()
    }

    /// ML-KEM-768 encapsulation key derived from the local seed.
    pub fn ml_kem_public(&self) -> [u8; 1184] {
        MlKem768::public_from_seed(&self.ml_kem_seed)
    }

    /// Expected peer keys for dialing this identity.
    pub fn expected_peer(&self) -> ExpectedTcpPeer {
        ExpectedTcpPeer::new(self.x25519_public(), self.ml_kem_public())
    }
}

impl fmt::Debug for NoiseStaticKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseStaticKeys")
            .field("x25519_public", &self.x25519_public())
            .field("ml_kem_public", &self.ml_kem_public())
            .finish_non_exhaustive()
    }
}

/// Pinned hybrid static public keys expected from a TCP peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedTcpPeer {
    pub x25519: [u8; 32],
    pub ml_kem: Box<[u8; 1184]>,
}

impl ExpectedTcpPeer {
    /// Construct from raw public keys.
    pub fn new(x25519: [u8; 32], ml_kem: [u8; 1184]) -> Self {
        Self {
            x25519,
            ml_kem: Box::new(ml_kem),
        }
    }
}

fn noise_err(err: impl fmt::Display) -> TransportError {
    TransportError::Noise(err.to_string())
}

fn guard<T>(f: impl FnOnce() -> Result<T, TransportError>) -> Result<T, TransportError> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(result) => result,
        Err(_) => Err(TransportError::Noise("noise engine failed".to_string())),
    }
}

fn build_handshake(keys: &NoiseStaticKeys, initiator: bool) -> Result<Handshake, TransportError> {
    let x_static = StaticSecret::from(*keys.x25519_secret);
    let x_pub = X25519PublicKey::from(&x_static).to_bytes();
    let s = KeyPair::new(x_pub, SensitiveByteArray::new(*keys.x25519_secret));
    let skem = SensitiveByteArray::new(*keys.ml_kem_seed);
    let pkem = MlKem768::public_from_seed(&keys.ml_kem_seed);
    let s_kem = KeyPair::new(pkem, skem);
    let params = HybridHandshakeParams::new(noise_hybrid_xx(), initiator)
        .with_prologue(NOISE_PROLOGUE)
        .with_s(s)
        .with_s_kem(s_kem);
    guard(|| Handshake::new(params).map_err(noise_err))
}

fn remote_static(hs: &Handshake) -> Result<([u8; 32], [u8; 1184]), TransportError> {
    let remote = hs.get_remote_static().ok_or_else(|| {
        TransportError::Protocol("noise handshake did not yield remote static keys".to_string())
    })?;
    Ok((*remote.dh(), *remote.kem()))
}

fn transport_handshake_hash(
    transport: &clatter::transportstate::TransportState<ChaChaPoly, Sha256>,
) -> Result<[u8; 32], TransportError> {
    transport
        .get_handshake_hash()
        .as_slice()
        .try_into()
        .map_err(|_| TransportError::Protocol("unexpected handshake hash length".to_string()))
}

async fn write_handshake_frame(
    stream: &mut TcpStream,
    payload: &[u8],
) -> Result<(), TransportError> {
    if payload.is_empty() || payload.len() > MAX_MESSAGE_LEN {
        return Err(TransportError::Protocol(
            "handshake frame length out of range".to_string(),
        ));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| TransportError::Protocol("handshake frame exceeds 65535 bytes".to_string()))?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(payload).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_handshake_frame(stream: &mut TcpStream) -> Result<Vec<u8>, TransportError> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_MESSAGE_LEN {
        return Err(TransportError::Protocol(format!(
            "invalid handshake frame length {len}"
        )));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    Ok(payload)
}

fn handshake_write(hs: &mut Handshake, buf: &mut [u8]) -> Result<usize, TransportError> {
    guard(|| hs.write_message(&[], buf).map_err(noise_err))
}

fn handshake_read<H: clatter::traits::Handshaker<ChaChaPoly, Sha256>>(
    hs: &mut H,
    message: &[u8],
) -> Result<(), TransportError> {
    guard(|| {
        // Reading into an empty payload slice rejects non-empty handshake
        // payloads with BufferTooSmall (Peergent sends/receives empty payloads).
        hs.read_message(message, &mut []).map_err(noise_err)?;
        Ok(())
    })
}

fn handshake_finalize(
    hs: Handshake,
) -> Result<clatter::transportstate::TransportState<ChaChaPoly, Sha256>, TransportError> {
    guard(|| hs.finalize().map_err(noise_err))
}

/// A hybrid-Noise-encrypted, length-prefixed JSON connection.
pub struct NoiseConnection {
    stream: TcpStream,
    transport: clatter::transportstate::TransportState<ChaChaPoly, Sha256>,
    remote_x25519: [u8; 32],
    remote_ml_kem: Box<[u8; 1184]>,
    handshake_hash: [u8; 32],
}

impl fmt::Debug for NoiseConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseConnection")
            .field("remote_x25519", &self.remote_x25519)
            .field("remote_ml_kem", &self.remote_ml_kem)
            .field("handshake_hash", &self.handshake_hash)
            .finish_non_exhaustive()
    }
}

impl NoiseConnection {
    /// The peer's X25519 static key learned during the hybrid handshake.
    pub fn remote_static_x25519(&self) -> [u8; 32] {
        self.remote_x25519
    }

    /// The peer's ML-KEM-768 static encapsulation key learned during the handshake.
    pub fn remote_static_ml_kem(&self) -> [u8; 1184] {
        *self.remote_ml_kem
    }

    /// The hybrid Noise handshake hash (identical on both ends; channel binding).
    pub fn handshake_hash(&self) -> [u8; 32] {
        self.handshake_hash
    }

    /// Peer identity authenticated by the hybrid Noise channel.
    pub fn authenticated_peer(&self) -> AuthenticatedPeer {
        AuthenticatedPeer::NoiseHybrid {
            x25519: self.remote_x25519,
            ml_kem: self.remote_ml_kem.clone(),
        }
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
        let written = guard(|| self.transport.send(payload, &mut out).map_err(noise_err))?;
        if written != payload.len() + NOISE_TAG_LEN {
            return Err(TransportError::Protocol(
                "unexpected noise ciphertext length".to_string(),
            ));
        }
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
        let read = guard(|| {
            self.transport
                .receive(&ciphertext, &mut plaintext)
                .map_err(noise_err)
        })?;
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

pub(crate) fn validate_incoming_len(len: usize) -> Result<(), TransportError> {
    if len > MAX_FRAME_LEN {
        return Err(TransportError::MessageTooLarge {
            len,
            max: MAX_FRAME_LEN,
        });
    }
    Ok(())
}

/// Listener that performs the responder side of hybrid Noise XX for each
/// accepted TCP connection.
pub struct NoiseListener {
    listener: TcpListener,
    static_keys: NoiseStaticKeys,
}

impl NoiseListener {
    /// Bind a hybrid Noise listener on `addr`.
    pub async fn bind(
        addr: impl ToSocketAddrs,
        static_keys: &NoiseStaticKeys,
    ) -> Result<Self, TransportError> {
        let listener = TcpListener::bind(addr).await?;
        Ok(Self {
            listener,
            static_keys: NoiseStaticKeys::new(&static_keys.x25519_secret, &static_keys.ml_kem_seed),
        })
    }

    /// The bound local address (useful with port 0).
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.listener.local_addr()?)
    }

    /// Accept one TCP stream without starting the Noise handshake yet.
    pub(crate) async fn accept_stream(&self) -> Result<TcpStream, TransportError> {
        let (stream, _peer) = self.listener.accept().await?;
        let _ = stream.set_nodelay(true);
        Ok(stream)
    }

    /// Complete the hybrid Noise XX responder handshake on an accepted stream.
    pub(crate) async fn handshake_responder(
        &self,
        mut stream: TcpStream,
    ) -> Result<NoiseConnection, TransportError> {
        let mut hs = build_handshake(&self.static_keys, false)?;
        let mut buf = vec![0u8; HANDSHAKE_BUF_LEN];

        let msg1 = read_handshake_frame(&mut stream).await?;
        handshake_read(&mut hs, &msg1)?;

        let len = handshake_write(&mut hs, &mut buf)?;
        write_handshake_frame(&mut stream, &buf[..len]).await?;

        let msg3 = read_handshake_frame(&mut stream).await?;
        handshake_read(&mut hs, &msg3)?;
        let (remote_x25519, remote_ml_kem) = remote_static(&hs)?;

        let len = handshake_write(&mut hs, &mut buf)?;
        write_handshake_frame(&mut stream, &buf[..len]).await?;
        if !hs.is_finished() {
            return Err(TransportError::Protocol(
                "hybrid noise handshake did not finish".to_string(),
            ));
        }
        let transport = handshake_finalize(hs)?;
        let handshake_hash = transport_handshake_hash(&transport)?;
        Ok(NoiseConnection {
            stream,
            transport,
            remote_x25519,
            remote_ml_kem: Box::new(remote_ml_kem),
            handshake_hash,
        })
    }

    /// Accept one connection and complete the hybrid Noise responder handshake.
    pub async fn accept(&self) -> Result<NoiseConnection, TransportError> {
        let stream = self.accept_stream().await?;
        self.handshake_responder(stream).await
    }

    /// Accept one connection with a timeout covering TCP accept and handshake.
    pub async fn accept_timeout(
        &self,
        max_wait: Duration,
    ) -> Result<NoiseConnection, TransportError> {
        timeout(max_wait, self.accept())
            .await
            .map_err(|_| TransportError::Timeout)?
    }
}

/// Dial `addr`, run the hybrid Noise XX initiator handshake, and require the
/// responder's X25519 and ML-KEM-768 static keys to equal `expected`.
///
/// The pinned keys are checked after reading message 2 and *before* sending
/// message 3, so no application data or initiator static material is sent to
/// an unverified peer.
pub async fn connect_tcp(
    addr: impl ToSocketAddrs,
    static_keys: &NoiseStaticKeys,
    expected: &ExpectedTcpPeer,
    max_wait: Duration,
) -> Result<NoiseConnection, TransportError> {
    timeout(max_wait, connect_tcp_inner(addr, static_keys, expected))
        .await
        .map_err(|_| TransportError::Timeout)?
}

async fn connect_tcp_inner(
    addr: impl ToSocketAddrs,
    static_keys: &NoiseStaticKeys,
    expected: &ExpectedTcpPeer,
) -> Result<NoiseConnection, TransportError> {
    let mut stream = TcpStream::connect(addr).await?;
    let _ = stream.set_nodelay(true);
    let mut hs = build_handshake(static_keys, true)?;
    let mut buf = vec![0u8; HANDSHAKE_BUF_LEN];

    let len = handshake_write(&mut hs, &mut buf)?;
    write_handshake_frame(&mut stream, &buf[..len]).await?;

    let msg2 = read_handshake_frame(&mut stream).await?;
    handshake_read(&mut hs, &msg2)?;
    let (remote_x25519, remote_ml_kem) = remote_static(&hs)?;
    if remote_x25519 != expected.x25519 || remote_ml_kem != *expected.ml_kem {
        return Err(TransportError::RemoteKeyMismatch);
    }

    let len = handshake_write(&mut hs, &mut buf)?;
    write_handshake_frame(&mut stream, &buf[..len]).await?;

    let msg4 = read_handshake_frame(&mut stream).await?;
    handshake_read(&mut hs, &msg4)?;
    if !hs.is_finished() {
        return Err(TransportError::Protocol(
            "hybrid noise handshake did not finish".to_string(),
        ));
    }
    let transport = handshake_finalize(hs)?;
    let handshake_hash = transport_handshake_hash(&transport)?;
    Ok(NoiseConnection {
        stream,
        transport,
        remote_x25519,
        remote_ml_kem: Box::new(remote_ml_kem),
        handshake_hash,
    })
}

/// Fuzz/test-only helper: feed raw bytes to a fresh responder handshake with
/// throwaway static keys, applying the same frame cap and empty-payload rules
/// as production. Never panics; clatter panics are caught by `guard`.
#[doc(hidden)]
pub fn fuzz_read_responder_handshake(message: &[u8]) -> Result<(), TransportError> {
    if message.is_empty() || message.len() > MAX_MESSAGE_LEN {
        return Err(TransportError::Protocol(
            "handshake frame length out of range".to_string(),
        ));
    }
    let keys = NoiseStaticKeys::new(&[0x11; 32], &[0x22; 64]);
    let mut hs = build_handshake(&keys, false)?;
    handshake_read(&mut hs, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clatter::HybridHandshakeCore;
    use clatter::rand_core::{CryptoRng, Error as RandError, RngCore};

    /// Deterministic test-only RNG for the pinned hybridXX transcript vector.
    /// Never compiled into production code.
    #[derive(Clone)]
    struct DetRng {
        seed: u64,
        counter: u64,
    }

    impl Default for DetRng {
        fn default() -> Self {
            Self {
                seed: 0x5045_4552_4745_4e54,
                counter: 0,
            }
        }
    }

    impl DetRng {
        fn next_block(&mut self) -> [u8; 32] {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(self.seed.to_le_bytes());
            h.update(self.counter.to_le_bytes());
            self.counter += 1;
            h.finalize().into()
        }
    }

    impl RngCore for DetRng {
        fn next_u32(&mut self) -> u32 {
            let b = self.next_block();
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        }

        fn next_u64(&mut self) -> u64 {
            let b = self.next_block();
            u64::from_le_bytes(b[..8].try_into().expect("8 bytes"))
        }

        fn fill_bytes(&mut self, dest: &mut [u8]) {
            let mut offset = 0;
            while offset < dest.len() {
                let block = self.next_block();
                let n = (dest.len() - offset).min(block.len());
                dest[offset..offset + n].copy_from_slice(&block[..n]);
                offset += n;
            }
        }

        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandError> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    impl CryptoRng for DetRng {}

    type DetHandshake = HybridHandshakeCore<X25519, MlKem768, MlKem768, ChaChaPoly, Sha256, DetRng>;

    fn det_handshake(keys: &NoiseStaticKeys, initiator: bool) -> DetHandshake {
        let x_static = StaticSecret::from(*keys.x25519_secret);
        let x_pub = X25519PublicKey::from(&x_static).to_bytes();
        let s = KeyPair::new(x_pub, SensitiveByteArray::new(*keys.x25519_secret));
        let skem = SensitiveByteArray::new(*keys.ml_kem_seed);
        let pkem = MlKem768::public_from_seed(&keys.ml_kem_seed);
        let s_kem = KeyPair::new(pkem, skem);
        let params = HybridHandshakeParams::new(noise_hybrid_xx(), initiator)
            .with_prologue(NOISE_PROLOGUE)
            .with_s(s)
            .with_s_kem(s_kem);
        DetHandshake::new(params).expect("deterministic handshake init")
    }

    #[test]
    fn frame_bounds_and_panic_boundary() {
        assert!(validate_incoming_len(0).is_ok());
        assert!(validate_incoming_len(MAX_FRAME_LEN).is_ok());
        assert!(matches!(
            validate_incoming_len(MAX_FRAME_LEN + 1),
            Err(TransportError::MessageTooLarge { .. })
        ));
        let err = guard::<()>(|| panic!("simulated clatter panic")).unwrap_err();
        assert!(matches!(err, TransportError::Noise(_)));
    }

    #[test]
    fn pinned_deterministic_hybridxx_vector() {
        use sha2::{Digest, Sha256};
        let init_keys = NoiseStaticKeys::new(&[0x21; 32], &[0x22; 64]);
        let resp_keys = NoiseStaticKeys::new(&[0x31; 32], &[0x32; 64]);
        let mut init = det_handshake(&init_keys, true);
        let mut resp = det_handshake(&resp_keys, false);
        let mut buf = vec![0u8; HANDSHAKE_BUF_LEN];

        let mut messages = Vec::new();
        // msg1
        let n = init.write_message(&[], &mut buf).unwrap();
        messages.push(buf[..n].to_vec());
        resp.read_message(&buf[..n], &mut []).unwrap();
        // msg2
        let n = resp.write_message(&[], &mut buf).unwrap();
        messages.push(buf[..n].to_vec());
        init.read_message(&buf[..n], &mut []).unwrap();
        let remote = init.get_remote_static().unwrap();
        assert_eq!(remote.dh(), &resp_keys.x25519_public());
        assert_eq!(remote.kem(), &resp_keys.ml_kem_public());
        // msg3
        let n = init.write_message(&[], &mut buf).unwrap();
        messages.push(buf[..n].to_vec());
        resp.read_message(&buf[..n], &mut []).unwrap();
        let remote = resp.get_remote_static().unwrap();
        assert_eq!(remote.dh(), &init_keys.x25519_public());
        assert_eq!(remote.kem(), &init_keys.ml_kem_public());
        // msg4
        let n = resp.write_message(&[], &mut buf).unwrap();
        messages.push(buf[..n].to_vec());
        init.read_message(&buf[..n], &mut []).unwrap();
        assert!(init.is_finished() && resp.is_finished());
        let t1 = init.finalize().unwrap();
        let t2 = resp.finalize().unwrap();
        assert_eq!(
            t1.get_handshake_hash().as_slice(),
            t2.get_handshake_hash().as_slice()
        );
        // Pinned transcript: protocol name, prologue, adapter name, static/
        // ephemeral key layout, and message framing. Inputs: X25519/KEM seeds
        // [0x21;32]/[0x22;64] (initiator), [0x31;32]/[0x32;64] (responder),
        // DetRng default stream.
        let lens: Vec<usize> = messages.iter().map(Vec::len).collect();
        assert_eq!(lens, vec![1216, 3568, 2368, 1120]);
        let digest_hex = |i: usize| hex::encode(Sha256::digest(&messages[i]));
        assert_eq!(
            digest_hex(0),
            "c1debff1e87f1e1dbd9a026e97aba87fe578e54405b52945911feb691c815687"
        );
        assert_eq!(
            digest_hex(1),
            "ce45dc30f07570ef440dce8ac9ecb18aa6c9202772cbf07f8b806d2c68b1782f"
        );
        assert_eq!(
            digest_hex(2),
            "263073afd3f7e7a3c5e48ba67cdb89ac62b80b44f3834b1458a2e8d37cb4dd6c"
        );
        assert_eq!(
            digest_hex(3),
            "267e7ebae0bdf060595ade2df54306fbbbd3c60acbb2d5218c9f6d3349d871fe"
        );
        assert_eq!(
            hex::encode(t1.get_handshake_hash().as_slice()),
            "f5f78863da7ff3ad7684771023f89ea7e85b11891132a6997b0d1f3709d6a46c"
        );
    }

    #[test]
    fn non_empty_handshake_payload_is_rejected() {
        let init_keys = NoiseStaticKeys::new(&[0x21; 32], &[0x22; 64]);
        let resp_keys = NoiseStaticKeys::new(&[0x31; 32], &[0x32; 64]);
        let mut init = det_handshake(&init_keys, true);
        let mut resp = det_handshake(&resp_keys, false);
        let mut buf = vec![0u8; HANDSHAKE_BUF_LEN];
        let n = init.write_message(&[], &mut buf).unwrap();
        resp.read_message(&buf[..n], &mut []).unwrap();
        // Responder sends a non-empty handshake payload; an empty destination
        // slice rejects it via BufferTooSmall mapped to a typed Noise error.
        let n = resp.write_message(b"x", &mut buf).unwrap();
        let err = handshake_read(&mut init, &buf[..n]).unwrap_err();
        assert!(
            matches!(err, TransportError::Noise(_)),
            "unexpected: {err:?}"
        );
    }
}
