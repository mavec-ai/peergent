use std::fmt;

use data_encoding::BASE32_NOPAD;
use ed25519_dalek::{
    Signature as Ed25519Signature, Signer as _, SigningKey as Ed25519SigningKey,
    VerifyingKey as Ed25519VerifyingKey,
};
use ml_dsa::{
    EncodedVerifyingKey as MlDsaEncodedVerifyingKey, KeyExport as _, Keypair as _, MlDsa65,
    Signature as MlDsaSignature, Signer as _, SigningKey as MlDsaSigningKey, Verifier as _,
    VerifyingKey as MlDsaVerifyingKey,
};
use ml_kem::{
    Seed as MlKemSeed, TryKeyInit as _, ml_kem_768::DecapsulationKey as MlKemDecapsulationKey,
};
use peergent_core::{EndpointDescriptor, HybridSignature};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::{encoding::b64url_encode, error::CryptoError};

pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
pub const ML_KEM_768_PUBLIC_KEY_LEN: usize = 1184;
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;
pub const ED25519_SIGNATURE_LEN: usize = 64;

const ML_DSA_65_SEED_KDF_DOMAIN: &[u8] = b"peergent/pq/v3/mldsa-seed\0";
const ML_KEM_768_SEED_KDF_DOMAIN: &[u8] = b"peergent/pq/v3/mlkem-seed\0";

/// Signature artifact purpose, mixed into the signed domain prefix so a
/// signature made for one artifact type can never verify for another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureDomain {
    Invite,
    PairOpen,
    PairConfirm,
    Envelope,
    ChannelAuth,
}

impl SignatureDomain {
    /// All signature purposes (used by vectors/tests).
    pub const ALL: [Self; 5] = [
        Self::Invite,
        Self::PairOpen,
        Self::PairConfirm,
        Self::Envelope,
        Self::ChannelAuth,
    ];

    /// Stable purpose token in signing domain prefixes.
    pub const fn purpose(self) -> &'static str {
        match self {
            Self::Invite => "invite",
            Self::PairOpen => "pair-open",
            Self::PairConfirm => "pair-confirm",
            Self::Envelope => "envelope",
            Self::ChannelAuth => "channel-auth",
        }
    }

    fn ed25519_prefix(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(b"peergent/sig/v3/");
        out.extend_from_slice(self.purpose().as_bytes());
        out.extend_from_slice(b"/ed25519\0");
        out
    }

    fn ml_dsa_prefix(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(b"peergent/sig/v3/");
        out.extend_from_slice(self.purpose().as_bytes());
        out.extend_from_slice(b"/ml-dsa-65\0");
        out
    }
}

/// Compute the public agent id from Ed25519 and X25519 public keys.
///
/// `prg_` + lowercase base32(SHA-256(ed25519_pub || x25519_pub))[..26].
pub fn agent_id_for(ed25519_pub: &[u8; 32], x25519_pub: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(ed25519_pub);
    hasher.update(x25519_pub);
    let digest = hasher.finalize();
    let encoded = BASE32_NOPAD.encode(&digest).to_ascii_lowercase();
    format!("prg_{}", &encoded[..26])
}

/// A long-term v3 identity: Ed25519 + X25519 + ML-DSA-65 + ML-KEM-768.
pub struct Identity {
    signing: Ed25519SigningKey,
    x25519: StaticSecret,
    ml_dsa_signing: MlDsaSigningKey<MlDsa65>,
    ml_dsa_seed: Zeroizing<[u8; 32]>,
    ml_dsa_pub: Box<[u8; ML_DSA_65_PUBLIC_KEY_LEN]>,
    ml_kem_seed: Zeroizing<[u8; 64]>,
    ml_kem_pub: Box<[u8; ML_KEM_768_PUBLIC_KEY_LEN]>,
    agent_id: String,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("agent_id", &self.agent_id)
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// Generate a fresh identity from the operating system RNG. All four key
    /// seeds are drawn independently.
    pub fn generate() -> Self {
        let mut ed_seed = Zeroizing::new([0u8; 32]);
        let mut x_secret = [0u8; 32];
        let mut ml_dsa_seed = Zeroizing::new([0u8; 32]);
        let mut ml_kem_seed = Zeroizing::new([0u8; 64]);
        OsRng.fill_bytes(&mut *ed_seed);
        OsRng.fill_bytes(&mut x_secret);
        OsRng.fill_bytes(&mut *ml_dsa_seed);
        OsRng.fill_bytes(&mut *ml_kem_seed);
        let identity = Self::from_secret_material(&ed_seed, &x_secret, &ml_dsa_seed, &ml_kem_seed)
            .expect("fresh OS-random seeds always construct a valid identity");
        ml_dsa_seed.zeroize();
        ml_kem_seed.zeroize();
        identity
    }

    /// Construct an identity from explicit four-seed material.
    pub fn from_secret_material(
        ed25519_seed: &[u8; 32],
        x25519_secret: &[u8; 32],
        ml_dsa_seed: &[u8; 32],
        ml_kem_seed: &[u8; 64],
    ) -> Result<Self, CryptoError> {
        let signing = Ed25519SigningKey::from_bytes(ed25519_seed);
        let x25519 = StaticSecret::from(*x25519_secret);
        let dsa_seed: ml_dsa::B32 = (*ml_dsa_seed).into();
        let ml_dsa_signing = MlDsaSigningKey::<MlDsa65>::from_seed(&dsa_seed);
        let mut ml_dsa_pub = Box::new([0u8; ML_DSA_65_PUBLIC_KEY_LEN]);
        let verifying = ml_dsa_signing.verifying_key().to_bytes();
        ml_dsa_pub.copy_from_slice(verifying.as_slice());

        let ml_kem_pub = ml_kem_public_from_seed(ml_kem_seed);
        let agent_id = agent_id_for(
            &signing.verifying_key().to_bytes(),
            &X25519PublicKey::from(&x25519).to_bytes(),
        );
        Ok(Self {
            signing,
            x25519,
            ml_dsa_signing,
            ml_dsa_seed: Zeroizing::new(*ml_dsa_seed),
            ml_dsa_pub,
            ml_kem_seed: Zeroizing::new(*ml_kem_seed),
            ml_kem_pub: Box::new(ml_kem_pub),
            agent_id,
        })
    }

    /// Legacy v1 migration constructor: deterministically derives ML-DSA and
    /// ML-KEM seeds from the Ed25519 seed. **Only** for keystore v1 decryption
    /// and legacy vectors; fresh identities must use [`Identity::generate`] or
    /// four-seed [`Identity::from_secret_material`]. Migrated PQ keys are not
    /// independent of the legacy Ed25519 seed.
    pub fn from_legacy_secret_bytes(
        ed25519_secret: &[u8; 32],
        x25519_secret: &[u8; 32],
    ) -> Result<Self, CryptoError> {
        let mut dsa_hasher = Sha256::new();
        dsa_hasher.update(ML_DSA_65_SEED_KDF_DOMAIN);
        dsa_hasher.update(ed25519_secret);
        let ml_dsa_seed: [u8; 32] = dsa_hasher.finalize().into();

        let mut kem_hasher = Sha512::new();
        kem_hasher.update(ML_KEM_768_SEED_KDF_DOMAIN);
        kem_hasher.update(ed25519_secret);
        let kem_digest = kem_hasher.finalize();
        let mut ml_kem_seed = [0u8; 64];
        ml_kem_seed.copy_from_slice(&kem_digest);

        Self::from_secret_material(ed25519_secret, x25519_secret, &ml_dsa_seed, &ml_kem_seed)
    }

    /// The public agent id (`prg_...`).
    pub fn agent_id(&self) -> &str {
        &self.agent_id
    }

    /// Raw Ed25519 public key.
    pub fn ed25519_public(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    /// Raw X25519 public key (the Noise static public key).
    pub fn x25519_public(&self) -> [u8; 32] {
        X25519PublicKey::from(&self.x25519).to_bytes()
    }

    /// Raw ML-DSA-65 public key.
    pub fn ml_dsa_public(&self) -> [u8; ML_DSA_65_PUBLIC_KEY_LEN] {
        *self.ml_dsa_pub
    }

    /// Raw ML-KEM-768 encapsulation key.
    pub fn ml_kem_public(&self) -> [u8; ML_KEM_768_PUBLIC_KEY_LEN] {
        *self.ml_kem_pub
    }

    /// Ed25519 secret seed, zeroized on drop.
    pub fn ed25519_secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing.to_bytes())
    }

    /// X25519 static secret, zeroized on drop.
    pub fn x25519_secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.x25519.to_bytes())
    }

    /// ML-DSA-65 signing seed, zeroized on drop.
    pub fn ml_dsa_seed_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*self.ml_dsa_seed)
    }

    /// ML-KEM-768 decapsulation seed, zeroized on drop.
    pub fn ml_kem_seed_bytes(&self) -> Zeroizing<[u8; 64]> {
        Zeroizing::new(*self.ml_kem_seed)
    }

    /// Sign `message` for `domain` with both Ed25519 and ML-DSA-65.
    pub fn sign(&self, domain: SignatureDomain, message: &[u8]) -> HybridSignature {
        let ed_msg = domain_message(domain.ed25519_prefix(), message);
        let ed_sig: Ed25519Signature = self.signing.sign(&ed_msg);
        let ml_msg = domain_message(domain.ml_dsa_prefix(), message);
        let ml_sig: MlDsaSignature<MlDsa65> = self.ml_dsa_signing.sign(&ml_msg);
        HybridSignature::new(
            b64url_encode(ed_sig.to_bytes()),
            b64url_encode(ml_sig.encode()),
        )
    }

    /// Build the public identity document for this identity.
    pub fn public_identity(
        &self,
        display_name: impl Into<String>,
        endpoints: Vec<EndpointDescriptor>,
    ) -> PublicIdentity {
        PublicIdentity {
            agent_id: self.agent_id.clone(),
            display_name: display_name.into(),
            ed25519_pub: b64url_encode(self.ed25519_public()),
            x25519_pub: b64url_encode(self.x25519_public()),
            ml_dsa_pub: b64url_encode(self.ml_dsa_public()),
            ml_kem_pub: b64url_encode(self.ml_kem_public()),
            endpoints,
        }
    }
}

fn domain_message(prefix: Vec<u8>, message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(prefix.len() + message.len());
    out.extend_from_slice(&prefix);
    out.extend_from_slice(message);
    out
}

fn ml_kem_public_from_seed(seed: &[u8; 64]) -> [u8; ML_KEM_768_PUBLIC_KEY_LEN] {
    let dk = MlKemDecapsulationKey::from_seed(MlKemSeed::from(*seed));
    let encoded = dk.encapsulation_key().to_bytes();
    let mut out = [0u8; ML_KEM_768_PUBLIC_KEY_LEN];
    out.copy_from_slice(encoded.as_slice());
    out
}

fn decode_canonical_b64(input: &str, expected_len: usize) -> Result<Vec<u8>, CryptoError> {
    let bytes = crate::encoding::b64url_decode(input)
        .map_err(|_| CryptoError::InvalidKey("value is not valid base64url".to_string()))?;
    if bytes.len() != expected_len {
        return Err(CryptoError::InvalidKey(format!(
            "expected {expected_len} bytes, got {}",
            bytes.len()
        )));
    }
    if b64url_encode(&bytes) != input {
        return Err(CryptoError::InvalidKey(
            "value is not canonical base64url".to_string(),
        ));
    }
    Ok(bytes)
}

fn decode_ed25519_pub(input: &str) -> Result<[u8; 32], CryptoError> {
    let bytes: [u8; 32] = decode_canonical_b64(input, 32)?
        .try_into()
        .map_err(|_| CryptoError::InvalidKey("ed25519_pub must be 32 bytes".to_string()))?;
    Ed25519VerifyingKey::from_bytes(&bytes)
        .map_err(|e| CryptoError::InvalidKey(format!("invalid ed25519_pub: {e}")))?;
    Ok(bytes)
}

fn decode_x25519_pub(input: &str) -> Result<[u8; 32], CryptoError> {
    let bytes: [u8; 32] = decode_canonical_b64(input, 32)?
        .try_into()
        .map_err(|_| CryptoError::InvalidKey("x25519_pub must be 32 bytes".to_string()))?;
    // Reject all-zero and low-order X25519 public keys: with any clamped
    // scalar they produce the all-zero shared secret.
    let probe_secret = StaticSecret::from([0x5au8; 32]);
    let shared = probe_secret.diffie_hellman(&X25519PublicKey::from(bytes));
    if !shared.was_contributory() {
        return Err(CryptoError::InvalidKey(
            "x25519_pub is a low-order/non-contributory key".to_string(),
        ));
    }
    Ok(bytes)
}

fn decode_ml_dsa_pub(input: &str) -> Result<[u8; ML_DSA_65_PUBLIC_KEY_LEN], CryptoError> {
    let bytes = decode_canonical_b64(input, ML_DSA_65_PUBLIC_KEY_LEN)?;
    let enc = MlDsaEncodedVerifyingKey::<MlDsa65>::try_from(bytes.as_slice())
        .map_err(|_| CryptoError::InvalidKey("invalid ml_dsa_pub length".to_string()))?;
    // FIPS 204 pkDecode is total over 1952-byte inputs; decode validates shape
    // and keeps verification consistent with the claimed array.
    let _ = MlDsaVerifyingKey::<MlDsa65>::decode(&enc);
    bytes
        .try_into()
        .map_err(|_| CryptoError::InvalidKey("invalid ml_dsa_pub length".to_string()))
}

fn decode_ml_kem_pub(input: &str) -> Result<[u8; ML_KEM_768_PUBLIC_KEY_LEN], CryptoError> {
    let bytes = decode_canonical_b64(input, ML_KEM_768_PUBLIC_KEY_LEN)?;
    ml_kem::ml_kem_768::EncapsulationKey::new_from_slice(&bytes)
        .map_err(|_| CryptoError::InvalidKey("invalid ml_kem_pub encapsulation key".to_string()))?;
    bytes
        .try_into()
        .map_err(|_| CryptoError::InvalidKey("invalid ml_kem_pub length".to_string()))
}

/// Verify a hybrid Ed25519 + ML-DSA-65 signature. Both algorithms must verify.
pub fn verify_hybrid_signature(
    ed25519_pub: &[u8; 32],
    ml_dsa_pub: &[u8; ML_DSA_65_PUBLIC_KEY_LEN],
    domain: SignatureDomain,
    message: &[u8],
    sig: &HybridSignature,
) -> Result<(), CryptoError> {
    let ed_bytes = decode_signature_b64(&sig.ed25519, ED25519_SIGNATURE_LEN)?;
    let ml_bytes = decode_signature_b64(&sig.ml_dsa, ML_DSA_65_SIGNATURE_LEN)?;

    let ed_key =
        Ed25519VerifyingKey::from_bytes(ed25519_pub).map_err(|_| CryptoError::InvalidSignature)?;
    let ed_arr: [u8; ED25519_SIGNATURE_LEN] = ed_bytes
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidSignature)?;
    let ed_sig = Ed25519Signature::from_bytes(&ed_arr);
    let ed_msg = domain_message(domain.ed25519_prefix(), message);
    ed_key
        .verify_strict(&ed_msg, &ed_sig)
        .map_err(|_| CryptoError::InvalidSignature)?;

    let ml_key_enc = MlDsaEncodedVerifyingKey::<MlDsa65>::try_from(ml_dsa_pub.as_slice())
        .map_err(|_| CryptoError::InvalidSignature)?;
    let ml_key = MlDsaVerifyingKey::<MlDsa65>::decode(&ml_key_enc);
    let ml_sig = MlDsaSignature::<MlDsa65>::try_from(ml_bytes.as_slice())
        .map_err(|_| CryptoError::InvalidSignature)?;
    let ml_msg = domain_message(domain.ml_dsa_prefix(), message);
    ml_key
        .verify(&ml_msg, &ml_sig)
        .map_err(|_| CryptoError::InvalidSignature)
}

fn decode_signature_b64(input: &str, expected_len: usize) -> Result<Vec<u8>, CryptoError> {
    let bytes = crate::encoding::b64url_decode(input).map_err(|_| CryptoError::InvalidSignature)?;
    if bytes.len() != expected_len || b64url_encode(&bytes) != input {
        return Err(CryptoError::InvalidSignature);
    }
    Ok(bytes)
}

/// Classification of peer pinned keys stored on a relationship.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerKeyState {
    /// All four v3 pinned keys decode and pass key-sanity checks.
    Complete(PeerPublicKeys),
    /// Both PQ columns are empty and classical keys are valid (legacy v2 row).
    LegacyV2,
    /// Partial, malformed, or invalid pinned keys; never treated as legacy/valid.
    Corrupt(String),
}

/// Decoded, validated v3 peer public keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerPublicKeys {
    pub ed25519: [u8; 32],
    pub x25519: [u8; 32],
    pub ml_dsa: Box<[u8; ML_DSA_65_PUBLIC_KEY_LEN]>,
    pub ml_kem: Box<[u8; ML_KEM_768_PUBLIC_KEY_LEN]>,
}

/// Classify stored peer pins into complete / legacy v2 / corrupt.
pub fn classify_peer_pins(
    ed25519_b64: &str,
    x25519_b64: &str,
    ml_dsa_b64: &str,
    ml_kem_b64: &str,
) -> PeerKeyState {
    let ed25519 = match decode_ed25519_pub(ed25519_b64) {
        Ok(key) => key,
        Err(err) => return PeerKeyState::Corrupt(format!("peer ed25519 key: {err}")),
    };
    let x25519 = match decode_x25519_pub(x25519_b64) {
        Ok(key) => key,
        Err(err) => return PeerKeyState::Corrupt(format!("peer x25519 key: {err}")),
    };
    match (ml_dsa_b64.is_empty(), ml_kem_b64.is_empty()) {
        (true, true) => PeerKeyState::LegacyV2,
        (true, false) | (false, true) => PeerKeyState::Corrupt(
            "partial peer PQ keys: ml_dsa_pub and ml_kem_pub must both be present".to_string(),
        ),
        (false, false) => {
            let ml_dsa = match decode_ml_dsa_pub(ml_dsa_b64) {
                Ok(key) => key,
                Err(err) => return PeerKeyState::Corrupt(format!("peer ml_dsa key: {err}")),
            };
            let ml_kem = match decode_ml_kem_pub(ml_kem_b64) {
                Ok(key) => key,
                Err(err) => return PeerKeyState::Corrupt(format!("peer ml_kem key: {err}")),
            };
            PeerKeyState::Complete(PeerPublicKeys {
                ed25519,
                x25519,
                ml_dsa: Box::new(ml_dsa),
                ml_kem: Box::new(ml_kem),
            })
        }
    }
}

/// Public, shareable identity document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicIdentity {
    pub agent_id: String,
    pub display_name: String,
    pub ed25519_pub: String,
    pub x25519_pub: String,
    pub ml_dsa_pub: String,
    pub ml_kem_pub: String,
    #[serde(default)]
    pub endpoints: Vec<EndpointDescriptor>,
}

impl PublicIdentity {
    /// Build a public identity from a secret identity.
    pub fn from_identity(
        identity: &Identity,
        display_name: impl Into<String>,
        endpoints: Vec<EndpointDescriptor>,
    ) -> Self {
        identity.public_identity(display_name, endpoints)
    }

    /// Decode and validate the embedded public keys and derived agent id.
    pub fn validate(&self) -> Result<(), CryptoError> {
        if self.display_name.trim().is_empty() {
            return Err(CryptoError::InvalidKey("display_name is empty".to_string()));
        }
        let ed = self.ed25519_pub_bytes()?;
        let x = self.x25519_pub_bytes()?;
        let _ = self.ml_dsa_pub_bytes()?;
        let _ = self.ml_kem_pub_bytes()?;
        let expected = agent_id_for(&ed, &x);
        if expected != self.agent_id {
            return Err(CryptoError::InvalidKey(
                "agent_id does not match public keys".to_string(),
            ));
        }
        Ok(())
    }

    /// Decode and validate the Ed25519 public key.
    pub fn ed25519_pub_bytes(&self) -> Result<[u8; 32], CryptoError> {
        decode_ed25519_pub(&self.ed25519_pub)
    }

    /// Decode and validate the X25519 public key.
    pub fn x25519_pub_bytes(&self) -> Result<[u8; 32], CryptoError> {
        decode_x25519_pub(&self.x25519_pub)
    }

    /// Decode and validate the ML-DSA-65 public key.
    pub fn ml_dsa_pub_bytes(&self) -> Result<[u8; ML_DSA_65_PUBLIC_KEY_LEN], CryptoError> {
        decode_ml_dsa_pub(&self.ml_dsa_pub)
    }

    /// Decode and validate the ML-KEM-768 encapsulation key.
    pub fn ml_kem_pub_bytes(&self) -> Result<[u8; ML_KEM_768_PUBLIC_KEY_LEN], CryptoError> {
        decode_ml_kem_pub(&self.ml_kem_pub)
    }
}
