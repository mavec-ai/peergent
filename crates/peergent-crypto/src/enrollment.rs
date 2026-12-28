use std::{fmt, time::Duration};

use peergent_core::{
    EndpointDescriptor, HybridSignature, validate_device_id, validate_device_name,
    validate_endpoint_set,
};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::{
    encoding::{b64url_decode, b64url_encode},
    error::CryptoError,
    identity::{Identity, PublicIdentity, SignatureDomain, verify_hybrid_signature},
};

pub const DEVICE_ENROLL_SCHEME_PREFIX: &str = "peergent://device#";
pub const DEVICE_ENROLL_PREFIX: &str = "dev1";
pub const DEVICE_ENROLL_VERSION: u8 = 1;
pub const MAX_DEVICE_ENROLL_CODE_BYTES: usize = 32 * 1024;
pub const DEVICE_ENROLL_TTL_MS: u64 = 600_000;
/// Default dial budget for an existing device connecting to a joining device.
pub const DEVICE_ENROLL_DIAL_TIMEOUT: Duration = Duration::from_secs(60);

/// Strict signed device-enrollment payload. Field order is part of the signed
/// JSON bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceEnrollmentPayload {
    pub v: u8,
    pub device_id: String,
    pub device_name: String,
    pub device: PublicIdentity,
    pub endpoints: Vec<EndpointDescriptor>,
    pub expires_at_ms: u64,
    pub nonce: String,
    #[serde(default)]
    pub sig: HybridSignature,
}

impl DeviceEnrollmentPayload {
    /// Signing bytes: strict JSON with `sig` set to the default empty hybrid
    /// signature object (field retained).
    pub fn signing_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        let mut unsigned = self.clone();
        unsigned.sig = HybridSignature::default();
        serde_json::to_vec(&unsigned).map_err(|e| CryptoError::Serialization(e.to_string()))
    }

    /// Verify version, canonical fields, endpoints, temporary device identity,
    /// and the hybrid self-signature.
    pub fn verify(&self) -> Result<(), CryptoError> {
        if self.v != DEVICE_ENROLL_VERSION {
            return Err(CryptoError::InvalidEnrollment(format!(
                "unsupported enrollment version {}; expected v=1",
                self.v
            )));
        }
        validate_device_id(&self.device_id)
            .map_err(|e| CryptoError::InvalidEnrollment(format!("invalid device_id: {e}")))?;
        let normalized_name = validate_device_name(&self.device_name)
            .map_err(|e| CryptoError::InvalidEnrollment(format!("invalid device_name: {e}")))?;
        if normalized_name != self.device_name {
            return Err(CryptoError::InvalidEnrollment(
                "device_name must be trimmed".to_string(),
            ));
        }
        validate_enrollment_endpoints(&self.endpoints).map_err(CryptoError::InvalidEnrollment)?;
        if self.nonce.len() != 32
            || !self
                .nonce
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(CryptoError::InvalidEnrollment(
                "nonce must be 32 lowercase hex characters".to_string(),
            ));
        }
        self.device
            .validate()
            .map_err(|e| CryptoError::InvalidEnrollment(format!("invalid device identity: {e}")))?;
        if self.device.key_generation != 0 {
            return Err(CryptoError::InvalidEnrollment(
                "temporary device identity must be generation 0".to_string(),
            ));
        }
        if self.device.display_name != self.device_name {
            return Err(CryptoError::InvalidEnrollment(
                "device identity display_name does not match device_name".to_string(),
            ));
        }
        if self.device.endpoints != self.endpoints {
            return Err(CryptoError::InvalidEnrollment(
                "device identity endpoints do not match enrollment endpoints".to_string(),
            ));
        }
        let ed = self
            .device
            .ed25519_pub_bytes()
            .map_err(|e| CryptoError::InvalidEnrollment(e.to_string()))?;
        let ml_dsa = self
            .device
            .ml_dsa_pub_bytes()
            .map_err(|e| CryptoError::InvalidEnrollment(e.to_string()))?;
        let bytes = self.signing_bytes()?;
        verify_hybrid_signature(
            &ed,
            &ml_dsa,
            SignatureDomain::DeviceEnroll,
            &bytes,
            &self.sig,
        )
        .map_err(|_| CryptoError::InvalidEnrollment("invalid enrollment signature".to_string()))
    }
}

/// Decoded enrollment code: verified signed payload plus 32-byte bearer secret.
#[derive(Clone, PartialEq, Eq)]
pub struct DecodedDeviceEnrollment {
    pub payload: DeviceEnrollmentPayload,
    pub secret: [u8; 32],
}

impl fmt::Debug for DecodedDeviceEnrollment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecodedDeviceEnrollment")
            .field("payload", &self.payload)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl Drop for DecodedDeviceEnrollment {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

fn validate_enrollment_endpoints(endpoints: &[EndpointDescriptor]) -> Result<(), String> {
    validate_endpoint_set(endpoints)?;
    match endpoints {
        [EndpointDescriptor::Tcp { .. }] => Ok(()),
        [_] => Err("enrollment endpoint must be a single TCP descriptor".to_string()),
        _ => Err("enrollment requires exactly one TCP endpoint".to_string()),
    }
}

/// Create a signed device-enrollment code and its 32-byte bearer secret.
///
/// Returns the bare `dev1.<payload>.<secret>` code (the optional
/// `peergent://device#` scheme prefix is added by callers).
#[allow(clippy::too_many_arguments)]
pub fn create_device_enrollment_code(
    temp_identity: &Identity,
    device_id: &str,
    device_name: &str,
    endpoints: &[EndpointDescriptor],
    ttl_ms: u64,
    now_ms: u64,
) -> Result<(String, [u8; 32]), CryptoError> {
    validate_device_id(device_id)
        .map_err(|e| CryptoError::InvalidEnrollment(format!("invalid device_id: {e}")))?;
    let device_name = validate_device_name(device_name)
        .map_err(|e| CryptoError::InvalidEnrollment(format!("invalid device_name: {e}")))?;
    validate_enrollment_endpoints(endpoints).map_err(CryptoError::InvalidEnrollment)?;
    if temp_identity.generation() != 0 {
        return Err(CryptoError::InvalidEnrollment(
            "temporary enrollment identity must be generation 0".to_string(),
        ));
    }
    if ttl_ms == 0 {
        return Err(CryptoError::InvalidEnrollment(
            "enrollment ttl_ms must be > 0".to_string(),
        ));
    }
    let expires_at_ms = now_ms
        .checked_add(ttl_ms)
        .ok_or_else(|| CryptoError::InvalidEnrollment("enrollment expiry overflow".to_string()))?;
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    let device = temp_identity.public_identity(&device_name, endpoints.to_vec());
    let mut payload = DeviceEnrollmentPayload {
        v: DEVICE_ENROLL_VERSION,
        device_id: device_id.to_string(),
        device_name,
        device,
        endpoints: endpoints.to_vec(),
        expires_at_ms,
        nonce: hex::encode(nonce),
        sig: HybridSignature::default(),
    };
    let bytes = payload.signing_bytes()?;
    payload.sig = temp_identity.sign(SignatureDomain::DeviceEnroll, &bytes);
    let payload_json =
        serde_json::to_vec(&payload).map_err(|e| CryptoError::InvalidEnrollment(e.to_string()))?;
    let mut secret = [0u8; 32];
    OsRng.fill_bytes(&mut secret);
    let code = format!(
        "{DEVICE_ENROLL_PREFIX}.{}.{}",
        b64url_encode(payload_json),
        b64url_encode(secret)
    );
    if code.len() > MAX_DEVICE_ENROLL_CODE_BYTES {
        return Err(CryptoError::InvalidEnrollment(format!(
            "enrollment code exceeds {MAX_DEVICE_ENROLL_CODE_BYTES} bytes"
        )));
    }
    Ok((code, secret))
}

/// Decode and verify an enrollment code or `peergent://device#...` link.
pub fn decode_device_enrollment_code(input: &str) -> Result<DecodedDeviceEnrollment, CryptoError> {
    let trimmed = input.trim();
    let code = trimmed
        .strip_prefix(DEVICE_ENROLL_SCHEME_PREFIX)
        .unwrap_or(trimmed);
    if code.len() > MAX_DEVICE_ENROLL_CODE_BYTES {
        return Err(CryptoError::InvalidEnrollment(format!(
            "enrollment code exceeds {MAX_DEVICE_ENROLL_CODE_BYTES} bytes"
        )));
    }
    let mut parts = code.split('.');
    let prefix = parts
        .next()
        .ok_or_else(|| CryptoError::InvalidEnrollment("empty enrollment code".to_string()))?;
    if prefix != DEVICE_ENROLL_PREFIX {
        return Err(CryptoError::InvalidEnrollment(format!(
            "unsupported enrollment prefix '{prefix}'"
        )));
    }
    let payload_part = parts
        .next()
        .filter(|part| !part.is_empty())
        .ok_or_else(|| CryptoError::InvalidEnrollment("missing enrollment payload".to_string()))?;
    let secret_part = parts
        .next()
        .filter(|part| !part.is_empty())
        .ok_or_else(|| CryptoError::InvalidEnrollment("missing enrollment secret".to_string()))?;
    if parts.next().is_some() {
        return Err(CryptoError::InvalidEnrollment(
            "too many enrollment code segments".to_string(),
        ));
    }
    let payload_bytes = b64url_decode(payload_part)
        .map_err(|e| CryptoError::InvalidEnrollment(format!("invalid payload encoding: {e}")))?;
    let value: serde_json::Value = serde_json::from_slice(&payload_bytes)
        .map_err(|e| CryptoError::InvalidEnrollment(format!("invalid payload JSON: {e}")))?;
    match value.get("v").and_then(serde_json::Value::as_u64) {
        Some(version) if version == u64::from(DEVICE_ENROLL_VERSION) => {}
        Some(version) => {
            return Err(CryptoError::InvalidEnrollment(format!(
                "unsupported enrollment version {version}; expected v=1"
            )));
        }
        None => {
            return Err(CryptoError::InvalidEnrollment(
                "missing or invalid enrollment payload version; expected v=1".to_string(),
            ));
        }
    }
    let payload: DeviceEnrollmentPayload = serde_json::from_value(value)
        .map_err(|e| CryptoError::InvalidEnrollment(format!("invalid payload JSON: {e}")))?;
    payload.verify()?;
    let secret_bytes = b64url_decode(secret_part)
        .map_err(|e| CryptoError::InvalidEnrollment(format!("invalid secret encoding: {e}")))?;
    let secret: [u8; 32] = secret_bytes.try_into().map_err(|_| {
        CryptoError::InvalidEnrollment("enrollment secret must be 32 bytes".to_string())
    })?;
    Ok(DecodedDeviceEnrollment { payload, secret })
}
