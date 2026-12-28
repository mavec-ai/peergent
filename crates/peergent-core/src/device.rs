//! Shared validation for local device identifiers and display names.

use uuid::Uuid;

/// Maximum device display name length in Unicode scalar values.
pub const MAX_DEVICE_NAME_CHARS: usize = 64;

/// Validate and normalize a device display name: trimmed, non-empty, at most
/// [`MAX_DEVICE_NAME_CHARS`] Unicode scalar values, and free of control
/// characters (ASCII and Unicode). Returns the trimmed name.
pub fn validate_device_name(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err("device name must not be empty".to_string());
    }
    if trimmed.chars().count() > MAX_DEVICE_NAME_CHARS {
        return Err(format!(
            "device name must be at most {MAX_DEVICE_NAME_CHARS} characters"
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err("device name must not contain control characters".to_string());
    }
    Ok(trimmed.to_string())
}

/// Validate a canonical device id: exactly 32 lowercase ASCII hex characters.
pub fn validate_device_id(device_id: &str) -> Result<(), String> {
    if device_id.len() != 32 {
        return Err("device_id must be exactly 32 lowercase hex characters".to_string());
    }
    if !device_id
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("device_id must be exactly 32 lowercase hex characters".to_string());
    }
    Ok(())
}

/// Generate a random canonical device id (`UUIDv4::simple()`, 32 lowercase hex).
pub fn new_device_id() -> String {
    Uuid::new_v4().simple().to_string()
}
