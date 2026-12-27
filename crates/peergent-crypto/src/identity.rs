use std::fmt;

use data_encoding::BASE32_NOPAD;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use peergent_core::EndpointDescriptor;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::{encoding::b64url_encode, error::CryptoError};

/// Domain separator prefixed to every Ed25519 signature payload.
const SIG_DOMAIN: &[u8] = b"peergent/sig/v1\0";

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

/// A long-term identity: Ed25519 signing key + X25519 Noise static key.
pub struct Identity {
    signing: SigningKey,
    x25519: StaticSecret,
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
    /// Generate a fresh identity from the operating system RNG.
    pub fn generate() -> Self {
        let signing = SigningKey::generate(&mut OsRng);
        let x25519 = StaticSecret::random_from_rng(OsRng);
        let agent_id = agent_id_for(
            &signing.verifying_key().to_bytes(),
            &X25519PublicKey::from(&x25519).to_bytes(),
        );
        Self {
            signing,
            x25519,
            agent_id,
        }
    }

    /// Rebuild an identity from raw secret bytes.
    pub fn from_secret_bytes(
        ed25519_secret: &[u8; 32],
        x25519_secret: &[u8; 32],
    ) -> Result<Self, CryptoError> {
        let signing = SigningKey::from_bytes(ed25519_secret);
        let x25519 = StaticSecret::from(*x25519_secret);
        let agent_id = agent_id_for(
            &signing.verifying_key().to_bytes(),
            &X25519PublicKey::from(&x25519).to_bytes(),
        );
        Ok(Self {
            signing,
            x25519,
            agent_id,
        })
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

    /// Ed25519 secret seed, zeroized on drop.
    pub fn ed25519_secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing.to_bytes())
    }

    /// X25519 static secret, zeroized on drop.
    pub fn x25519_secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.x25519.to_bytes())
    }

    /// Sign `message` with domain separation; returns base64url (no pad).
    pub fn sign(&self, message: &[u8]) -> String {
        let sig = self.signing.sign(&domain_message(message));
        b64url_encode(sig.to_bytes())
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
            endpoints,
        }
    }
}

fn domain_message(message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SIG_DOMAIN.len() + message.len());
    out.extend_from_slice(SIG_DOMAIN);
    out.extend_from_slice(message);
    out
}

/// Verify a base64url Ed25519 signature produced by [`Identity::sign`].
pub fn verify_signature(
    ed25519_pub: &[u8; 32],
    message: &[u8],
    signature_b64: &str,
) -> Result<(), CryptoError> {
    let verifying_key = VerifyingKey::from_bytes(ed25519_pub)
        .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
    let sig_bytes =
        crate::encoding::b64url_decode(signature_b64).map_err(|_| CryptoError::InvalidSignature)?;
    let sig_bytes: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| CryptoError::InvalidSignature)?;
    let signature = Signature::from_bytes(&sig_bytes);
    verifying_key
        .verify_strict(&domain_message(message), &signature)
        .map_err(|_| CryptoError::InvalidSignature)
}

/// Public, shareable identity document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicIdentity {
    pub agent_id: String,
    pub display_name: String,
    pub ed25519_pub: String,
    pub x25519_pub: String,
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
        let expected = agent_id_for(&ed, &x);
        if expected != self.agent_id {
            return Err(CryptoError::InvalidKey(
                "agent_id does not match public keys".to_string(),
            ));
        }
        Ok(())
    }

    /// Decode the Ed25519 public key.
    pub fn ed25519_pub_bytes(&self) -> Result<[u8; 32], CryptoError> {
        let bytes = crate::encoding::b64url_decode(&self.ed25519_pub).map_err(|_| {
            CryptoError::InvalidKey("ed25519_pub is not valid base64url".to_string())
        })?;
        bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidKey("ed25519_pub must be 32 bytes".to_string()))
    }

    /// Decode the X25519 public key.
    pub fn x25519_pub_bytes(&self) -> Result<[u8; 32], CryptoError> {
        let bytes = crate::encoding::b64url_decode(&self.x25519_pub).map_err(|_| {
            CryptoError::InvalidKey("x25519_pub is not valid base64url".to_string())
        })?;
        bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidKey("x25519_pub must be 32 bytes".to_string()))
    }
}
