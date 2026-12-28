use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// Maximum number of parts in a single message envelope.
pub const MAX_PARTS: usize = 32;
/// Maximum total characters of text across all parts.
pub const MAX_TOTAL_TEXT_CHARS: usize = 32_000;
/// Maximum number of files in one envelope.
pub const MAX_FILE_PARTS: usize = 10;
/// Maximum filename length.
pub const MAX_FILE_NAME_CHARS: usize = 255;
/// Maximum file MIME metadata length.
pub const MAX_FILE_MIME_CHARS: usize = 255;

/// One content part of a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Part {
    Text {
        text: String,
    },
    File {
        name: String,
        sha256: String,
        mime: String,
        size: u64,
    },
}

impl Part {
    /// True for plain text parts.
    pub fn is_text(&self) -> bool {
        matches!(self, Part::Text { .. })
    }

    /// Borrow the text of a text part.
    pub fn text(&self) -> Option<&str> {
        match self {
            Part::Text { text } => Some(text),
            Part::File { .. } => None,
        }
    }
}

/// Envelope kind. Control frames use the same signed envelope shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageKind {
    Message,
    Ack,
    Receipt,
    Control,
}

/// Hybrid Ed25519 + ML-DSA-65 signature fields, serialized as base64url.
///
/// This is a shared wire type only (`peergent-core` has no crypto dependency);
/// verification and signing live in `peergent-crypto`. Both fields are required
/// for v3 verification; defaults keep unsigned envelopes constructible.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridSignature {
    #[serde(default)]
    pub ed25519: String,
    #[serde(default)]
    pub ml_dsa: String,
}

impl HybridSignature {
    /// Build a signature from its two encoded fields.
    pub fn new(ed25519: impl Into<String>, ml_dsa: impl Into<String>) -> Self {
        Self {
            ed25519: ed25519.into(),
            ml_dsa: ml_dsa.into(),
        }
    }

    /// True when both signature fields are empty.
    pub fn is_empty(&self) -> bool {
        self.ed25519.is_empty() && self.ml_dsa.is_empty()
    }
}

/// A signed, versioned v3 message between two paired agents.
///
/// `signing_bytes()` returns the deterministic serialization of every field
/// except both signature fields; signatures are computed over those bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageEnvelope {
    pub v: u8,
    pub id: String,
    pub rel: String,
    pub generation: u64,
    pub conv: String,
    pub from: String,
    pub to: String,
    pub ts_ms: u64,
    pub kind: MessageKind,
    pub parts: Vec<Part>,
    #[serde(default)]
    pub in_reply_to: Option<String>,
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
    #[serde(default)]
    pub sig: HybridSignature,
}

impl MessageEnvelope {
    /// Build an unsigned v3 message envelope with a fresh UUID message id.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        rel: impl Into<String>,
        generation: u64,
        conv: impl Into<String>,
        from: impl Into<String>,
        to: impl Into<String>,
        ts_ms: u64,
        kind: MessageKind,
        parts: Vec<Part>,
    ) -> Self {
        Self {
            v: 3,
            id: uuid::Uuid::new_v4().to_string(),
            rel: rel.into(),
            generation,
            conv: conv.into(),
            from: from.into(),
            to: to.into(),
            ts_ms,
            kind,
            parts,
            in_reply_to: None,
            expires_at_ms: None,
            sig: HybridSignature::default(),
        }
    }

    /// Attach a hybrid signature (builder style).
    pub fn with_signature(mut self, sig: HybridSignature) -> Self {
        self.sig = sig;
        self
    }

    /// Deterministic bytes covered by the envelope signature (all fields except `sig`).
    pub fn signing_bytes(&self) -> Result<Vec<u8>, CoreError> {
        let mut unsigned = self.clone();
        unsigned.sig = HybridSignature::default();
        serde_json::to_vec(&unsigned).map_err(|e| CoreError::Serialization(e.to_string()))
    }

    /// Basic structural validation, independent of signatures or relationship state.
    pub fn validate_basic(&self, now_ms: u64) -> Result<(), CoreError> {
        if self.v != 3 {
            return Err(CoreError::InvalidEnvelope(format!(
                "unsupported envelope version {}; protocol v3 requires v=3",
                self.v
            )));
        }
        for (name, value) in [
            ("id", &self.id),
            ("rel", &self.rel),
            ("conv", &self.conv),
            ("from", &self.from),
            ("to", &self.to),
        ] {
            if value.trim().is_empty() {
                return Err(CoreError::InvalidEnvelope(format!("{name} is empty")));
            }
        }
        if self.from == self.to {
            return Err(CoreError::InvalidEnvelope(
                "from and to must differ".to_string(),
            ));
        }
        if self.parts.is_empty() {
            return Err(CoreError::InvalidEnvelope("parts is empty".to_string()));
        }
        if self.parts.len() > MAX_PARTS {
            return Err(CoreError::InvalidEnvelope(format!(
                "too many parts (max {MAX_PARTS})"
            )));
        }
        let mut total_text = 0usize;
        let mut file_count = 0usize;
        for part in &self.parts {
            match part {
                Part::Text { text } => {
                    total_text = total_text.saturating_add(text.chars().count());
                }
                Part::File {
                    name,
                    sha256,
                    mime,
                    size,
                } => {
                    file_count += 1;
                    if name.trim().is_empty() || name.chars().count() > MAX_FILE_NAME_CHARS {
                        return Err(CoreError::InvalidEnvelope("invalid file name".to_string()));
                    }
                    if !is_sha256_hex(sha256) {
                        return Err(CoreError::InvalidEnvelope(
                            "file sha256 must be 64 hex characters".to_string(),
                        ));
                    }
                    if mime.trim().is_empty() {
                        return Err(CoreError::InvalidEnvelope(
                            "file mime must not be empty".to_string(),
                        ));
                    }
                    if mime.chars().count() > MAX_FILE_MIME_CHARS
                        || !mime.chars().all(|ch| ch == ' ' || ch.is_ascii_graphic())
                    {
                        return Err(CoreError::InvalidEnvelope("invalid file mime".to_string()));
                    }
                    if *size > 10 * 1024 * 1024 {
                        return Err(CoreError::InvalidEnvelope(
                            "file part exceeds 10 MiB".to_string(),
                        ));
                    }
                }
            }
        }
        if file_count > MAX_FILE_PARTS {
            return Err(CoreError::InvalidEnvelope(format!(
                "too many file parts (max {MAX_FILE_PARTS})"
            )));
        }
        if total_text > MAX_TOTAL_TEXT_CHARS {
            return Err(CoreError::InvalidEnvelope(format!(
                "text exceeds {MAX_TOTAL_TEXT_CHARS} characters"
            )));
        }
        if let Some(expires_at_ms) = self.expires_at_ms
            && expires_at_ms <= now_ms
        {
            return Err(CoreError::InvalidEnvelope(
                "envelope has expired".to_string(),
            ));
        }
        Ok(())
    }
}

/// Read-only display DTO for pre-v3 (protocol v2) v1 envelopes with a single
/// Ed25519 `sig` string. Legacy rows in storage remain readable history; this
/// type must never be verified, re-signed, delivered, or converted into an
/// active [`MessageEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyMessageEnvelope {
    pub v: u8,
    pub id: String,
    pub rel: String,
    pub generation: u64,
    pub conv: String,
    pub from: String,
    pub to: String,
    pub ts_ms: u64,
    pub kind: MessageKind,
    pub parts: Vec<Part>,
    #[serde(default)]
    pub in_reply_to: Option<String>,
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
    #[serde(default)]
    pub sig: String,
}

/// True when `value` is exactly 64 hexadecimal characters.
pub(crate) fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}
