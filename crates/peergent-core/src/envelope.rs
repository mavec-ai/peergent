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

/// A signed, versioned message between two paired agents.
///
/// `signing_bytes()` returns the deterministic serialization of every field
/// except `sig`; signatures are computed over those bytes.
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
    pub sig: String,
}

impl MessageEnvelope {
    /// Build an unsigned v1 message envelope with a fresh UUID message id.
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
            v: 1,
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
            sig: String::new(),
        }
    }

    /// Attach a signature (builder style).
    pub fn with_signature(mut self, sig: impl Into<String>) -> Self {
        self.sig = sig.into();
        self
    }

    /// Deterministic bytes covered by the envelope signature (all fields except `sig`).
    pub fn signing_bytes(&self) -> Result<Vec<u8>, CoreError> {
        let mut unsigned = self.clone();
        unsigned.sig.clear();
        serde_json::to_vec(&unsigned).map_err(|e| CoreError::Serialization(e.to_string()))
    }

    /// Basic structural validation, independent of signatures or relationship state.
    pub fn validate_basic(&self, now_ms: u64) -> Result<(), CoreError> {
        if self.v != 1 {
            return Err(CoreError::InvalidEnvelope(format!(
                "unsupported envelope version {}",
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

/// True when `value` is exactly 64 hexadecimal characters.
pub(crate) fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}
