use peergent_core::HybridSignature;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    error::CryptoError,
    identity::{Identity, PqKeyOrigin},
};

/// Maximum serialized secret bundle size.
pub const MAX_SECRET_BUNDLE_BYTES: usize = 16 * 1024;

/// Strict keystore-v3 secret payload and secret-bundle identity payload.
#[derive(Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IdentitySecretsV3 {
    #[zeroize(skip)]
    pub key_generation: u32,
    #[zeroize(skip)]
    #[serde(default)]
    pub pq_key_origin: PqKeyOrigin,
    #[zeroize(skip)]
    #[serde(default)]
    pub root_pq_origin: PqKeyOrigin,
    pub ed25519_secret_hex: String,
    pub x25519_secret_hex: String,
    pub ml_dsa_seed_hex: String,
    pub ml_kem_seed_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_ed25519_seed_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_ml_dsa_seed_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_x25519_pub_hex: Option<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_cert: Option<HybridSignature>,
}

impl IdentitySecretsV3 {
    pub(crate) fn from_identity(identity: &Identity) -> Self {
        let generation = identity.generation();
        let has_roots = generation > 0;
        Self {
            key_generation: generation,
            pq_key_origin: identity.pq_key_origin(),
            root_pq_origin: identity.root_pq_origin(),
            ed25519_secret_hex: hex::encode(identity.ed25519_secret_bytes().as_slice()),
            x25519_secret_hex: hex::encode(identity.x25519_secret_bytes().as_slice()),
            ml_dsa_seed_hex: hex::encode(identity.ml_dsa_seed_bytes().as_slice()),
            ml_kem_seed_hex: hex::encode(identity.ml_kem_seed_bytes().as_slice()),
            root_ed25519_seed_hex: has_roots
                .then(|| hex::encode(identity.root_ed25519_seed_bytes().as_slice())),
            root_ml_dsa_seed_hex: has_roots
                .then(|| hex::encode(identity.root_ml_dsa_seed_bytes().as_slice())),
            root_x25519_pub_hex: has_roots.then(|| hex::encode(identity.root_x25519_public())),
            previous_cert: identity.previous_cert().cloned(),
        }
    }

    pub(crate) fn to_identity(&self) -> Result<Identity, CryptoError> {
        if self.key_generation > 0 && self.pq_key_origin != PqKeyOrigin::Fresh {
            return Err(CryptoError::InvalidSecretBundle(
                "legacy operational PQ origin is only valid at generation 0".to_string(),
            ));
        }
        let root_fields = [
            self.root_ed25519_seed_hex.is_some(),
            self.root_ml_dsa_seed_hex.is_some(),
            self.root_x25519_pub_hex.is_some(),
            self.previous_cert.is_some(),
        ];
        let identity = if self.key_generation == 0 {
            if root_fields.iter().any(|present| *present) {
                return Err(CryptoError::InvalidSecretBundle(
                    "generation 0 payload must not contain root or previous fields".to_string(),
                ));
            }
            let ed = Zeroizing::new(decode_secret_hex::<32>(
                &self.ed25519_secret_hex,
                "ed25519_secret_hex",
            )?);
            let x = Zeroizing::new(decode_secret_hex::<32>(
                &self.x25519_secret_hex,
                "x25519_secret_hex",
            )?);
            let dsa = Zeroizing::new(decode_secret_hex::<32>(
                &self.ml_dsa_seed_hex,
                "ml_dsa_seed_hex",
            )?);
            let kem = Zeroizing::new(decode_secret_hex::<64>(
                &self.ml_kem_seed_hex,
                "ml_kem_seed_hex",
            )?);
            Identity::from_secret_material_with_origins(
                &ed,
                &x,
                &dsa,
                &kem,
                self.pq_key_origin,
                self.root_pq_origin,
            )?
        } else {
            if !root_fields.iter().all(|present| *present) {
                return Err(CryptoError::InvalidSecretBundle(
                    "rotated payload requires root seeds, root X25519 public key, and previous_cert"
                        .to_string(),
                ));
            }
            let ed = Zeroizing::new(decode_secret_hex::<32>(
                &self.ed25519_secret_hex,
                "ed25519_secret_hex",
            )?);
            let x = Zeroizing::new(decode_secret_hex::<32>(
                &self.x25519_secret_hex,
                "x25519_secret_hex",
            )?);
            let dsa = Zeroizing::new(decode_secret_hex::<32>(
                &self.ml_dsa_seed_hex,
                "ml_dsa_seed_hex",
            )?);
            let kem = Zeroizing::new(decode_secret_hex::<64>(
                &self.ml_kem_seed_hex,
                "ml_kem_seed_hex",
            )?);
            let root_ed = Zeroizing::new(decode_secret_hex::<32>(
                self.root_ed25519_seed_hex.as_deref().unwrap_or_default(),
                "root_ed25519_seed_hex",
            )?);
            let root_dsa = Zeroizing::new(decode_secret_hex::<32>(
                self.root_ml_dsa_seed_hex.as_deref().unwrap_or_default(),
                "root_ml_dsa_seed_hex",
            )?);
            let root_x = Zeroizing::new(decode_secret_hex::<32>(
                self.root_x25519_pub_hex.as_deref().unwrap_or_default(),
                "root_x25519_pub_hex",
            )?);
            let previous_cert = self.previous_cert.clone().ok_or_else(|| {
                CryptoError::InvalidSecretBundle("missing previous_cert".to_string())
            })?;
            Identity::from_rotated_material(
                &ed,
                &x,
                &dsa,
                &kem,
                self.key_generation,
                &root_ed,
                &root_dsa,
                &root_x,
                previous_cert,
                self.root_pq_origin,
            )?
        };
        identity
            .public_identity("secrets-validation", Vec::new())
            .validate()?;
        Ok(identity)
    }
}

fn decode_secret_hex<const N: usize>(value: &str, field: &str) -> Result<[u8; N], CryptoError> {
    let bytes = Zeroizing::new(
        hex::decode(value)
            .map_err(|_| CryptoError::InvalidSecretBundle(format!("{field} is not valid hex")))?,
    );
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidSecretBundle(format!("{field} must be {N} bytes")))
}

/// Strict top-level secret bundle shared by backup and device enrollment.
#[derive(Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
struct SecretBundleV1 {
    #[zeroize(skip)]
    v: u8,
    agent_id: String,
    display_name: String,
    identity: IdentitySecretsV3,
}

impl Identity {
    /// Export the full identity secret bundle (strict JSON, zeroized).
    pub fn export_secret_bundle(
        &self,
        display_name: &str,
    ) -> Result<Zeroizing<String>, CryptoError> {
        if display_name.trim().is_empty() {
            return Err(CryptoError::InvalidSecretBundle(
                "display_name is empty".to_string(),
            ));
        }
        self.public_identity(display_name, Vec::new())
            .validate()
            .map_err(|e| CryptoError::InvalidSecretBundle(e.to_string()))?;
        let bundle = Zeroizing::new(SecretBundleV1 {
            v: 1,
            agent_id: self.agent_id().to_string(),
            display_name: display_name.to_string(),
            identity: IdentitySecretsV3::from_identity(self),
        });
        let json = Zeroizing::new(
            serde_json::to_string(&*bundle)
                .map_err(|e| CryptoError::InvalidSecretBundle(e.to_string()))?,
        );
        if json.len() > MAX_SECRET_BUNDLE_BYTES {
            return Err(CryptoError::InvalidSecretBundle(format!(
                "secret bundle exceeds {MAX_SECRET_BUNDLE_BYTES} bytes"
            )));
        }
        Ok(json)
    }

    /// Import and validate a secret bundle, returning the identity and display name.
    pub fn import_secret_bundle(json: &str) -> Result<(Identity, String), CryptoError> {
        if json.len() > MAX_SECRET_BUNDLE_BYTES {
            return Err(CryptoError::InvalidSecretBundle(format!(
                "secret bundle exceeds {MAX_SECRET_BUNDLE_BYTES} bytes"
            )));
        }
        let bundle: Zeroizing<SecretBundleV1> =
            Zeroizing::new(serde_json::from_str(json).map_err(|e| {
                CryptoError::InvalidSecretBundle(format!("invalid bundle JSON: {e}"))
            })?);
        if bundle.v != 1 {
            return Err(CryptoError::InvalidSecretBundle(format!(
                "unsupported secret bundle version {}",
                bundle.v
            )));
        }
        let identity = bundle
            .identity
            .to_identity()
            .map_err(|e| CryptoError::InvalidSecretBundle(e.to_string()))?;
        if identity.agent_id() != bundle.agent_id {
            return Err(CryptoError::InvalidSecretBundle(
                "bundle agent_id does not match identity keys".to_string(),
            ));
        }
        identity
            .public_identity(bundle.display_name.clone(), Vec::new())
            .validate()
            .map_err(|e| CryptoError::InvalidSecretBundle(e.to_string()))?;
        Ok((identity, bundle.display_name.clone()))
    }
}
