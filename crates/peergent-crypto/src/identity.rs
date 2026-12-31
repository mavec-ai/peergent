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

use crate::{
    encoding::{b64url_decode, b64url_encode},
    error::CryptoError,
    transcripts::identity_rotation_signing_bytes,
};

pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
pub const ML_KEM_768_PUBLIC_KEY_LEN: usize = 1184;
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;
pub const ED25519_SIGNATURE_LEN: usize = 64;

const ML_DSA_65_SEED_KDF_DOMAIN: &[u8] = b"peergent/pq/v3/mldsa-seed\0";
const ML_KEM_768_SEED_KDF_DOMAIN: &[u8] = b"peergent/pq/v3/mlkem-seed\0";

/// Origin/provenance of post-quantum seeds in an identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PqKeyOrigin {
    /// Fresh independently random seeds.
    #[default]
    Fresh,
    /// Deterministically derived from a legacy v1 Ed25519 seed (migration only).
    LegacyV1Derived,
}

impl PqKeyOrigin {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::LegacyV1Derived => "legacy_v1_derived",
        }
    }
}

impl fmt::Display for PqKeyOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Decoded root-anchor public keys (immutable across operational rotations).
#[derive(Clone, PartialEq, Eq)]
pub struct RootPublicKeys {
    pub ed25519: [u8; 32],
    pub x25519: [u8; 32],
    pub ml_dsa: Box<[u8; ML_DSA_65_PUBLIC_KEY_LEN]>,
}

impl fmt::Debug for RootPublicKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RootPublicKeys")
            .field("ed25519", &b64url_encode(self.ed25519))
            .field("x25519", &b64url_encode(self.x25519))
            .field("ml_dsa_len", &self.ml_dsa.len())
            .finish()
    }
}

/// Signature artifact purpose, mixed into the signed domain prefix so a
/// signature made for one artifact type can never verify for another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureDomain {
    Invite,
    PairOpen,
    PairConfirm,
    Envelope,
    ChannelAuth,
    IdentityRotate,
    DeviceEnroll,
}

impl SignatureDomain {
    /// All signature purposes (used by vectors/tests).
    pub const ALL: [Self; 7] = [
        Self::Invite,
        Self::PairOpen,
        Self::PairConfirm,
        Self::Envelope,
        Self::ChannelAuth,
        Self::IdentityRotate,
        Self::DeviceEnroll,
    ];

    /// Stable purpose token in signing domain prefixes.
    pub const fn purpose(self) -> &'static str {
        match self {
            Self::Invite => "invite",
            Self::PairOpen => "pair-open",
            Self::PairConfirm => "pair-confirm",
            Self::Envelope => "envelope",
            Self::ChannelAuth => "channel-auth",
            Self::IdentityRotate => "identity-rotate",
            Self::DeviceEnroll => "device-enroll",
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

/// Validate an agent id in canonical `prg_` form: `prg_` followed by exactly
/// 26 lowercase RFC 4648 base32 characters (a-z, 2-7). This checks syntax only;
/// identity binding is verified cryptographically elsewhere.
pub fn is_valid_agent_id(value: &str) -> bool {
    let Some(suffix) = value.strip_prefix("prg_") else {
        return false;
    };
    suffix.len() == 26
        && suffix
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(&byte))
}

/// Human-facing ML-DSA fingerprint: `sha256:` + first 8 bytes (16 hex chars)
/// of plain SHA-256 of the decoded public key. Empty pins render `none`;
/// undecodable non-empty pins hash the raw string bytes (display only).
pub fn ml_dsa_fingerprint(encoded_b64: &str) -> String {
    if encoded_b64.is_empty() {
        return "none".to_string();
    }
    let bytes = b64url_decode(encoded_b64).unwrap_or_else(|_| encoded_b64.as_bytes().to_vec());
    let digest = Sha256::digest(&bytes);
    format!("sha256:{}", hex::encode(&digest[..8]))
}

/// A long-term v3 identity: Ed25519 + X25519 + ML-DSA-65 + ML-KEM-768,
/// with a persistent root anchor for generation > 0.
pub struct Identity {
    signing: Ed25519SigningKey,
    x25519: StaticSecret,
    ml_dsa_signing: MlDsaSigningKey<MlDsa65>,
    ml_dsa_seed: Zeroizing<[u8; 32]>,
    ml_dsa_pub: Box<[u8; ML_DSA_65_PUBLIC_KEY_LEN]>,
    ml_kem_seed: Zeroizing<[u8; 64]>,
    ml_kem_pub: Box<[u8; ML_KEM_768_PUBLIC_KEY_LEN]>,
    agent_id: String,
    generation: u32,
    pq_key_origin: PqKeyOrigin,
    root_pq_origin: PqKeyOrigin,
    root_ed25519_seed: Zeroizing<[u8; 32]>,
    root_ed25519_signing: Ed25519SigningKey,
    root_ml_dsa_seed: Zeroizing<[u8; 32]>,
    root_ml_dsa_signing: MlDsaSigningKey<MlDsa65>,
    root_ml_dsa_pub: Box<[u8; ML_DSA_65_PUBLIC_KEY_LEN]>,
    root_x25519_pub: [u8; 32],
    rotation_cert: Option<HybridSignature>,
    previous_cert: Option<HybridSignature>,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("agent_id", &self.agent_id)
            .field("generation", &self.generation)
            .field("pq_key_origin", &self.pq_key_origin)
            .field("root_pq_origin", &self.root_pq_origin)
            .finish_non_exhaustive()
    }
}

fn sign_hybrid_with_keys(
    ed25519: &Ed25519SigningKey,
    ml_dsa: &MlDsaSigningKey<MlDsa65>,
    domain: SignatureDomain,
    message: &[u8],
) -> HybridSignature {
    let ed_msg = domain_message(domain.ed25519_prefix(), message);
    let ed_sig: Ed25519Signature = ed25519.sign(&ed_msg);
    let ml_msg = domain_message(domain.ml_dsa_prefix(), message);
    let ml_sig: MlDsaSignature<MlDsa65> = ml_dsa.sign(&ml_msg);
    HybridSignature::new(
        b64url_encode(ed_sig.to_bytes()),
        b64url_encode(ml_sig.encode()),
    )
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

    /// Construct a fresh generation-0 identity from explicit four-seed material.
    pub fn from_secret_material(
        ed25519_seed: &[u8; 32],
        x25519_secret: &[u8; 32],
        ml_dsa_seed: &[u8; 32],
        ml_kem_seed: &[u8; 64],
    ) -> Result<Self, CryptoError> {
        Self::from_secret_material_with_origins(
            ed25519_seed,
            x25519_secret,
            ml_dsa_seed,
            ml_kem_seed,
            PqKeyOrigin::Fresh,
            PqKeyOrigin::Fresh,
        )
    }

    pub(crate) fn from_secret_material_with_origins(
        ed25519_seed: &[u8; 32],
        x25519_secret: &[u8; 32],
        ml_dsa_seed: &[u8; 32],
        ml_kem_seed: &[u8; 64],
        pq_key_origin: PqKeyOrigin,
        root_pq_origin: PqKeyOrigin,
    ) -> Result<Self, CryptoError> {
        let signing = Ed25519SigningKey::from_bytes(ed25519_seed);
        let x25519 = StaticSecret::from(*x25519_secret);
        let dsa_seed: ml_dsa::B32 = (*ml_dsa_seed).into();
        let ml_dsa_signing = MlDsaSigningKey::<MlDsa65>::from_seed(&dsa_seed);
        let mut ml_dsa_pub = Box::new([0u8; ML_DSA_65_PUBLIC_KEY_LEN]);
        let verifying = ml_dsa_signing.verifying_key().to_bytes();
        ml_dsa_pub.copy_from_slice(verifying.as_slice());

        let ml_kem_pub = ml_kem_public_from_seed(ml_kem_seed);
        let ed_pub = signing.verifying_key().to_bytes();
        let x_pub = X25519PublicKey::from(&x25519).to_bytes();
        let agent_id = agent_id_for(&ed_pub, &x_pub);
        Ok(Self {
            signing,
            x25519,
            ml_dsa_signing,
            ml_dsa_seed: Zeroizing::new(*ml_dsa_seed),
            ml_dsa_pub: ml_dsa_pub.clone(),
            ml_kem_seed: Zeroizing::new(*ml_kem_seed),
            ml_kem_pub: Box::new(ml_kem_pub),
            agent_id,
            generation: 0,
            pq_key_origin,
            root_pq_origin,
            root_ed25519_seed: Zeroizing::new(*ed25519_seed),
            root_ed25519_signing: Ed25519SigningKey::from_bytes(ed25519_seed),
            root_ml_dsa_seed: Zeroizing::new(*ml_dsa_seed),
            root_ml_dsa_signing: MlDsaSigningKey::<MlDsa65>::from_seed(&dsa_seed),
            root_ml_dsa_pub: ml_dsa_pub.clone(),
            root_x25519_pub: x_pub,
            rotation_cert: None,
            previous_cert: None,
        })
    }

    /// Construct a rotated identity from explicit secret material. Used by
    /// keystore/bundle parsing and deterministic test vectors; production
    /// callers should use [`Identity::rotate`].
    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn from_rotated_material(
        ed25519_seed: &[u8; 32],
        x25519_secret: &[u8; 32],
        ml_dsa_seed: &[u8; 32],
        ml_kem_seed: &[u8; 64],
        generation: u32,
        root_ed25519_seed: &[u8; 32],
        root_ml_dsa_seed: &[u8; 32],
        root_x25519_pub: &[u8; 32],
        previous_cert: HybridSignature,
        root_pq_origin: PqKeyOrigin,
    ) -> Result<Self, CryptoError> {
        if generation == 0 {
            return Err(CryptoError::InvalidKey(
                "rotated identity requires generation > 0".to_string(),
            ));
        }
        decode_x25519_pub(&b64url_encode(*root_x25519_pub))?;

        let signing = Ed25519SigningKey::from_bytes(ed25519_seed);
        let x25519 = StaticSecret::from(*x25519_secret);
        let dsa_seed: ml_dsa::B32 = (*ml_dsa_seed).into();
        let ml_dsa_signing = MlDsaSigningKey::<MlDsa65>::from_seed(&dsa_seed);
        let mut ml_dsa_pub = Box::new([0u8; ML_DSA_65_PUBLIC_KEY_LEN]);
        let verifying = ml_dsa_signing.verifying_key().to_bytes();
        ml_dsa_pub.copy_from_slice(verifying.as_slice());
        let ml_kem_pub = ml_kem_public_from_seed(ml_kem_seed);

        let root_ed_signing = Ed25519SigningKey::from_bytes(root_ed25519_seed);
        let root_ed_pub = root_ed_signing.verifying_key().to_bytes();
        let root_dsa_seed: ml_dsa::B32 = (*root_ml_dsa_seed).into();
        let root_dsa_signing = MlDsaSigningKey::<MlDsa65>::from_seed(&root_dsa_seed);
        let mut root_dsa_pub = Box::new([0u8; ML_DSA_65_PUBLIC_KEY_LEN]);
        root_dsa_pub.copy_from_slice(root_dsa_signing.verifying_key().to_bytes().as_slice());

        let ed_pub = signing.verifying_key().to_bytes();
        let x_pub = X25519PublicKey::from(&x25519).to_bytes();
        if ed_pub == root_ed_pub || x_pub == *root_x25519_pub || *ml_dsa_pub == *root_dsa_pub {
            return Err(CryptoError::InvalidKey(
                "operational identity keys must differ from root keys".to_string(),
            ));
        }
        let agent_id = agent_id_for(&root_ed_pub, root_x25519_pub);
        let bytes = identity_rotation_signing_bytes(
            &agent_id,
            generation,
            &root_ed_pub,
            root_x25519_pub,
            &root_dsa_pub,
            &ed_pub,
            &x_pub,
            &ml_dsa_pub,
            &ml_kem_pub,
        );
        let rotation_cert = sign_hybrid_with_keys(
            &root_ed_signing,
            &root_dsa_signing,
            SignatureDomain::IdentityRotate,
            &bytes,
        );
        validate_hybrid_signature_encoding(&previous_cert)?;
        if generation == 1 && previous_cert != rotation_cert {
            return Err(CryptoError::InvalidSignature);
        }

        Ok(Self {
            signing,
            x25519,
            ml_dsa_signing,
            ml_dsa_seed: Zeroizing::new(*ml_dsa_seed),
            ml_dsa_pub,
            ml_kem_seed: Zeroizing::new(*ml_kem_seed),
            ml_kem_pub: Box::new(ml_kem_pub),
            agent_id,
            generation,
            pq_key_origin: PqKeyOrigin::Fresh,
            root_pq_origin,
            root_ed25519_seed: Zeroizing::new(*root_ed25519_seed),
            root_ed25519_signing: root_ed_signing,
            root_ml_dsa_seed: Zeroizing::new(*root_ml_dsa_seed),
            root_ml_dsa_signing: root_dsa_signing,
            root_ml_dsa_pub: root_dsa_pub,
            root_x25519_pub: *root_x25519_pub,
            rotation_cert: Some(rotation_cert),
            previous_cert: Some(previous_cert),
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

        Self::from_secret_material_with_origins(
            ed25519_secret,
            x25519_secret,
            &ml_dsa_seed,
            &ml_kem_seed,
            PqKeyOrigin::LegacyV1Derived,
            PqKeyOrigin::LegacyV1Derived,
        )
    }

    /// The public agent id (`prg_...`).
    pub fn agent_id(&self) -> &str {
        &self.agent_id
    }

    /// Current operational key generation (0 initially, increments on rotate).
    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// Origin of the current operational PQ seeds.
    pub fn pq_key_origin(&self) -> PqKeyOrigin {
        self.pq_key_origin
    }

    /// Origin of the root-anchor ML-DSA seed (immutable across rotations).
    pub fn root_pq_origin(&self) -> PqKeyOrigin {
        self.root_pq_origin
    }

    /// Root-anchor public keys (for generation 0 these equal the current keys).
    pub fn root_public_keys(&self) -> RootPublicKeys {
        if self.generation == 0 {
            RootPublicKeys {
                ed25519: self.ed25519_public(),
                x25519: self.x25519_public(),
                ml_dsa: Box::new(self.ml_dsa_public()),
            }
        } else {
            RootPublicKeys {
                ed25519: self.root_ed25519_signing.verifying_key().to_bytes(),
                x25519: self.root_x25519_pub,
                ml_dsa: self.root_ml_dsa_pub.clone(),
            }
        }
    }

    /// Root-signed rotation certificate for generation > 0.
    pub fn rotation_cert(&self) -> Option<&HybridSignature> {
        self.rotation_cert.as_ref()
    }

    /// Previous-generation operational co-signature for generation > 0.
    pub fn previous_cert(&self) -> Option<&HybridSignature> {
        self.previous_cert.as_ref()
    }

    /// Rotate operational keys to generation+1, preserving the root anchor.
    pub fn rotate(&self) -> Result<Self, CryptoError> {
        let next_generation = self.generation.checked_add(1).ok_or_else(|| {
            CryptoError::InvalidKey("identity key generation overflow".to_string())
        })?;
        let mut ed_seed = Zeroizing::new([0u8; 32]);
        let mut x_secret = [0u8; 32];
        let mut ml_dsa_seed = Zeroizing::new([0u8; 32]);
        let mut ml_kem_seed = Zeroizing::new([0u8; 64]);
        OsRng.fill_bytes(&mut *ed_seed);
        OsRng.fill_bytes(&mut x_secret);
        OsRng.fill_bytes(&mut *ml_dsa_seed);
        OsRng.fill_bytes(&mut *ml_kem_seed);

        let candidate =
            Self::from_secret_material(&ed_seed, &x_secret, &ml_dsa_seed, &ml_kem_seed)?;
        let root = self.root_public_keys();
        let bytes = identity_rotation_signing_bytes(
            &self.agent_id,
            next_generation,
            &root.ed25519,
            &root.x25519,
            &root.ml_dsa,
            &candidate.ed25519_public(),
            &candidate.x25519_public(),
            &candidate.ml_dsa_public(),
            &candidate.ml_kem_public(),
        );
        let rotation_cert = sign_hybrid_with_keys(
            &self.root_ed25519_signing,
            &self.root_ml_dsa_signing,
            SignatureDomain::IdentityRotate,
            &bytes,
        );
        let previous_cert = self.sign(SignatureDomain::IdentityRotate, &bytes);

        let identity = Self::from_rotated_material(
            &ed_seed,
            &x_secret,
            &ml_dsa_seed,
            &ml_kem_seed,
            next_generation,
            &self.root_ed25519_seed,
            &self.root_ml_dsa_seed,
            &self.root_x25519_pub,
            previous_cert,
            self.root_pq_origin,
        )?;
        if identity.rotation_cert() != Some(&rotation_cert) {
            return Err(CryptoError::InvalidSignature);
        }
        Ok(identity)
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

    pub(crate) fn root_ed25519_seed_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*self.root_ed25519_seed)
    }

    pub(crate) fn root_ml_dsa_seed_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*self.root_ml_dsa_seed)
    }

    pub(crate) fn root_x25519_public(&self) -> [u8; 32] {
        self.root_x25519_pub
    }

    /// Sign `message` for `domain` with both Ed25519 and ML-DSA-65.
    pub fn sign(&self, domain: SignatureDomain, message: &[u8]) -> HybridSignature {
        sign_hybrid_with_keys(&self.signing, &self.ml_dsa_signing, domain, message)
    }

    /// Build the public identity document for this identity.
    pub fn public_identity(
        &self,
        display_name: impl Into<String>,
        endpoints: Vec<EndpointDescriptor>,
    ) -> PublicIdentity {
        if self.generation == 0 {
            PublicIdentity {
                agent_id: self.agent_id.clone(),
                display_name: display_name.into(),
                ed25519_pub: b64url_encode(self.ed25519_public()),
                x25519_pub: b64url_encode(self.x25519_public()),
                ml_dsa_pub: b64url_encode(self.ml_dsa_public()),
                ml_kem_pub: b64url_encode(self.ml_kem_public()),
                key_generation: 0,
                root_ed25519_pub: None,
                root_x25519_pub: None,
                root_ml_dsa_pub: None,
                rotation_cert: None,
                previous_cert: None,
                endpoints,
            }
        } else {
            let root = self.root_public_keys();
            PublicIdentity {
                agent_id: self.agent_id.clone(),
                display_name: display_name.into(),
                ed25519_pub: b64url_encode(self.ed25519_public()),
                x25519_pub: b64url_encode(self.x25519_public()),
                ml_dsa_pub: b64url_encode(self.ml_dsa_public()),
                ml_kem_pub: b64url_encode(self.ml_kem_public()),
                key_generation: self.generation,
                root_ed25519_pub: Some(b64url_encode(root.ed25519)),
                root_x25519_pub: Some(b64url_encode(root.x25519)),
                root_ml_dsa_pub: Some(b64url_encode(root.ml_dsa.as_ref())),
                rotation_cert: self.rotation_cert.clone(),
                previous_cert: self.previous_cert.clone(),
                endpoints,
            }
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

fn validate_hybrid_signature_encoding(sig: &HybridSignature) -> Result<(), CryptoError> {
    let _ = decode_signature_b64(&sig.ed25519, ED25519_SIGNATURE_LEN)?;
    let _ = decode_signature_b64(&sig.ml_dsa, ML_DSA_65_SIGNATURE_LEN)?;
    Ok(())
}

/// Decode and validate three canonical root public-key strings.
pub fn decode_root_public_keys(
    ed25519_b64: &str,
    x25519_b64: &str,
    ml_dsa_b64: &str,
) -> Result<RootPublicKeys, CryptoError> {
    let ed25519 = decode_ed25519_pub(ed25519_b64)?;
    let x25519 = decode_x25519_pub(x25519_b64)?;
    let ml_dsa = decode_ml_dsa_pub(ml_dsa_b64)?;
    Ok(RootPublicKeys {
        ed25519,
        x25519,
        ml_dsa: Box::new(ml_dsa),
    })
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

fn is_zero_u32(value: &u32) -> bool {
    *value == 0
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
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub key_generation: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_ed25519_pub: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_x25519_pub: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_ml_dsa_pub: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation_cert: Option<HybridSignature>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_cert: Option<HybridSignature>,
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

    /// Decode and validate the embedded public keys, generation fields, and
    /// derived agent id.
    pub fn validate(&self) -> Result<(), CryptoError> {
        if self.display_name.trim().is_empty() {
            return Err(CryptoError::InvalidKey("display_name is empty".to_string()));
        }
        let ed = self.ed25519_pub_bytes()?;
        let x = self.x25519_pub_bytes()?;
        let dsa = self.ml_dsa_pub_bytes()?;
        let kem = self.ml_kem_pub_bytes()?;
        let all_root = [
            self.root_ed25519_pub.is_some(),
            self.root_x25519_pub.is_some(),
            self.root_ml_dsa_pub.is_some(),
            self.rotation_cert.is_some(),
            self.previous_cert.is_some(),
        ];
        if self.key_generation == 0 {
            if all_root.iter().any(|present| *present) {
                return Err(CryptoError::InvalidKey(
                    "generation 0 identity must not carry root or rotation fields".to_string(),
                ));
            }
            let expected = agent_id_for(&ed, &x);
            if expected != self.agent_id {
                return Err(CryptoError::InvalidKey(
                    "agent_id does not match public keys".to_string(),
                ));
            }
            return Ok(());
        }
        if !all_root.iter().all(|present| *present) {
            return Err(CryptoError::InvalidKey(
                "rotated identity requires root keys and both certificates".to_string(),
            ));
        }
        let root = self.root_public_keys()?;
        if agent_id_for(&root.ed25519, &root.x25519) != self.agent_id {
            return Err(CryptoError::InvalidKey(
                "agent_id does not match root public keys".to_string(),
            ));
        }
        if ed == root.ed25519 || x == root.x25519 || dsa == *root.ml_dsa {
            return Err(CryptoError::InvalidKey(
                "operational identity keys must differ from root keys".to_string(),
            ));
        }
        let rotation_cert = self
            .rotation_cert
            .as_ref()
            .ok_or(CryptoError::InvalidSignature)?;
        let previous_cert = self
            .previous_cert
            .as_ref()
            .ok_or(CryptoError::InvalidSignature)?;
        validate_hybrid_signature_encoding(previous_cert)?;
        let bytes = self.rotation_signing_bytes()?;
        verify_hybrid_signature(
            &root.ed25519,
            &root.ml_dsa,
            SignatureDomain::IdentityRotate,
            &bytes,
            rotation_cert,
        )?;
        if self.key_generation == 1 && previous_cert != rotation_cert {
            return Err(CryptoError::InvalidSignature);
        }
        let _ = (ed, x, dsa, kem);
        Ok(())
    }

    /// Root-anchor public keys: current keys for generation 0, declared root
    /// fields for generation > 0.
    pub fn root_public_keys(&self) -> Result<RootPublicKeys, CryptoError> {
        if self.key_generation == 0 {
            return Ok(RootPublicKeys {
                ed25519: self.ed25519_pub_bytes()?,
                x25519: self.x25519_pub_bytes()?,
                ml_dsa: Box::new(self.ml_dsa_pub_bytes()?),
            });
        }
        let ed = self
            .root_ed25519_pub
            .as_deref()
            .ok_or_else(|| CryptoError::InvalidKey("missing root_ed25519_pub".to_string()))?;
        let x = self
            .root_x25519_pub
            .as_deref()
            .ok_or_else(|| CryptoError::InvalidKey("missing root_x25519_pub".to_string()))?;
        let dsa = self
            .root_ml_dsa_pub
            .as_deref()
            .ok_or_else(|| CryptoError::InvalidKey("missing root_ml_dsa_pub".to_string()))?;
        decode_root_public_keys(ed, x, dsa)
    }

    /// Exact rotation signing bytes for this identity (roots + current keys +
    /// generation + agent id).
    pub fn rotation_signing_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        let root = self.root_public_keys()?;
        Ok(identity_rotation_signing_bytes(
            &self.agent_id,
            self.key_generation,
            &root.ed25519,
            &root.x25519,
            &root.ml_dsa,
            &self.ed25519_pub_bytes()?,
            &self.x25519_pub_bytes()?,
            &self.ml_dsa_pub_bytes()?,
            &self.ml_kem_pub_bytes()?,
        ))
    }

    /// Verify the `previous_cert` co-signature against supplied previous
    /// operational Ed25519 + ML-DSA keys.
    pub fn verify_previous_rotation(
        &self,
        previous_ed25519: &[u8; 32],
        previous_ml_dsa: &[u8; ML_DSA_65_PUBLIC_KEY_LEN],
    ) -> Result<(), CryptoError> {
        if self.key_generation == 0 {
            return Err(CryptoError::InvalidSignature);
        }
        let previous_cert = self
            .previous_cert
            .as_ref()
            .ok_or(CryptoError::InvalidSignature)?;
        let bytes = self.rotation_signing_bytes()?;
        verify_hybrid_signature(
            previous_ed25519,
            previous_ml_dsa,
            SignatureDomain::IdentityRotate,
            &bytes,
            previous_cert,
        )
    }

    /// Verify this rotated identity against pinned root keys and pinned
    /// previous-generation operational Ed25519 + ML-DSA keys: pinned root keys
    /// must equal the declared root keys; `rotation_cert` must verify with the
    /// pinned root; `previous_cert` must verify with the pinned previous keys.
    pub fn verify_pinned_rotation(
        &self,
        pinned_root: &RootPublicKeys,
        previous_ed25519: &[u8; 32],
        previous_ml_dsa: &[u8; ML_DSA_65_PUBLIC_KEY_LEN],
    ) -> Result<(), CryptoError> {
        if self.key_generation == 0 {
            return Err(CryptoError::InvalidSignature);
        }
        let declared_root = self.root_public_keys()?;
        if &declared_root != pinned_root {
            return Err(CryptoError::InvalidKey(
                "root public keys do not match pinned root".to_string(),
            ));
        }
        let bytes = self.rotation_signing_bytes()?;
        let rotation_cert = self
            .rotation_cert
            .as_ref()
            .ok_or(CryptoError::InvalidSignature)?;
        verify_hybrid_signature(
            &pinned_root.ed25519,
            &pinned_root.ml_dsa,
            SignatureDomain::IdentityRotate,
            &bytes,
            rotation_cert,
        )?;
        let previous_cert = self
            .previous_cert
            .as_ref()
            .ok_or(CryptoError::InvalidSignature)?;
        verify_hybrid_signature(
            previous_ed25519,
            previous_ml_dsa,
            SignatureDomain::IdentityRotate,
            &bytes,
            previous_cert,
        )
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
