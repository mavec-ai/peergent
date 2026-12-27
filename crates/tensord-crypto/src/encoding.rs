use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

use crate::error::CryptoError;

/// Base64url encoding without padding.
pub fn b64url_encode(data: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Base64url decoding without padding.
pub fn b64url_decode(input: &str) -> Result<Vec<u8>, CryptoError> {
    URL_SAFE_NO_PAD
        .decode(input)
        .map_err(|e| CryptoError::Encoding(e.to_string()))
}
