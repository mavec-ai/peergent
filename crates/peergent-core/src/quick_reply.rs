//! Human-authored typed quick-reply templates.
//!
//! A quick reply is an immutable, exact-text, per-relationship capability created
//! by a local human gesture and selectable only by opaque `choice_id`. The domain
//! layer owns validation, canonical hashing, preview/creation binding, and the
//! closed status vocabulary; the daemon and store enforce policy and atomic
//! reservation.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    approval::{Draft, draft_hash},
    capability::Capability,
    envelope::Part,
    error::CoreError,
    filter::{PrecheckConfig, precheck_parts},
    submission::derive_data_classes,
};

/// Human-readable quick-reply label bounds.
pub const MAX_QUICK_REPLY_LABEL_CHARS: usize = 64;
/// Exact-text quick-reply payload bounds (same cap as draft precheck).
pub const MAX_QUICK_REPLY_TEXT_CHARS: usize = 8_000;
/// Hard caps for template lifecycle.
pub const MAX_QUICK_REPLIES_PER_RELATIONSHIP: usize = 10;
pub const MAX_QUICK_REPLIES_GLOBAL: usize = 50;
pub const MAX_STORED_QUICK_REPLIES_PER_RELATIONSHIP: usize = 200;
/// Terminal templates/uses older than this are eligible for pruning on create.
pub const QUICK_REPLY_TERMINAL_RETENTION_MS: u64 = 30 * 24 * 3_600_000;
/// TTL bounds and safe default.
pub const DEFAULT_QUICK_REPLY_TTL_HOURS: u64 = 24;
pub const MIN_QUICK_REPLY_TTL_HOURS: u64 = 1;
pub const MAX_QUICK_REPLY_TTL_HOURS: u64 = 168;
pub const MIN_QUICK_REPLY_REMAINING_TTL_MS: u64 = 60_000;
pub const MAX_QUICK_REPLY_TTL_MS: u64 = MAX_QUICK_REPLY_TTL_HOURS * 3_600_000;
/// Use bounds and safe default.
pub const DEFAULT_QUICK_REPLY_MAX_USES: u32 = 1;
pub const MIN_QUICK_REPLY_MAX_USES: u32 = 1;
pub const MAX_QUICK_REPLY_MAX_USES: u32 = 10;
/// Separate durable quick-reply invocation budget (not shared with free-text).
pub const QUICK_REPLY_WINDOW_MS: u64 = 600_000;
pub const QUICK_REPLY_MAX_PER_WINDOW: usize = 5;
/// In-memory fallback lease for stale reservations; file-backed stores use an OS
/// advisory lock as the primary live-owner fence.
pub const QUICK_REPLY_USE_LEASE_MS: u64 = 120_000;

/// Closed validation error codes for quick-reply creation/preview.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum QuickReplyValidationError {
    #[error("invalid quick-reply choice id")]
    InvalidChoiceId,
    #[error("invalid quick-reply label")]
    InvalidLabel,
    #[error("invalid quick-reply text")]
    InvalidText,
    #[error("invalid quick-reply expiry")]
    InvalidTtl,
    #[error("invalid quick-reply use limit")]
    InvalidMaxUses,
    #[error("quick-reply precheck failed")]
    PrecheckFailed,
}

impl QuickReplyValidationError {
    /// Stable snake_case code (safe for web/CLI/audit).
    pub const fn code(self) -> &'static str {
        match self {
            QuickReplyValidationError::InvalidChoiceId => "invalid_choice_id",
            QuickReplyValidationError::InvalidLabel => "invalid_label",
            QuickReplyValidationError::InvalidText => "invalid_text",
            QuickReplyValidationError::InvalidTtl => "invalid_ttl",
            QuickReplyValidationError::InvalidMaxUses => "invalid_max_uses",
            QuickReplyValidationError::PrecheckFailed => "precheck_failed",
        }
    }
}

/// Closed revocation reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuickReplyRevokeReason {
    HumanRevoked,
}

impl QuickReplyRevokeReason {
    /// Stable snake_case code.
    pub const fn as_str(self) -> &'static str {
        match self {
            QuickReplyRevokeReason::HumanRevoked => "human_revoked",
        }
    }
}

/// Availability of a template for one invocation attempt (pure policy input).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TemplateAvailability {
    Available,
    NotFound,
    Revoked,
    Expired,
    Exhausted,
}

/// A stored immutable quick-reply template plus mutable use/revocation counters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickReplyTemplate {
    pub choice_id: String,
    pub relationship_id: String,
    pub peer_agent_id: String,
    pub label: String,
    pub text: String,
    pub template_hash: String,
    pub draft_hash: String,
    pub max_uses: u32,
    pub uses_count: u32,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    #[serde(default)]
    pub revoked_at_ms: Option<u64>,
    #[serde(default)]
    pub revoke_reason: Option<QuickReplyRevokeReason>,
}

/// Validated, not-yet-persisted preview shared by CLI/web/daemon create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickReplyPreview {
    pub relationship_id: String,
    pub peer_agent_id: String,
    pub label: String,
    pub text: String,
    pub template_hash: String,
    pub draft_hash: String,
    pub data_classes: Vec<String>,
    pub max_uses: u32,
    pub expires_at_ms: u64,
    pub label_chars: usize,
    pub text_chars: usize,
}

#[derive(Serialize)]
struct TemplateHashPayload<'a> {
    v: u8,
    relationship_id: &'a str,
    peer_agent_id: &'a str,
    label: &'a str,
    text: &'a str,
    max_uses: u32,
    expires_at_ms: u64,
}

/// True for a syntactically valid opaque choice id: `tpl_` + 32 lowercase hex.
pub fn is_valid_choice_id(value: &str) -> bool {
    let Some(hex) = value.strip_prefix("tpl_") else {
        return false;
    };
    hex.len() == 32
        && hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Generate a fresh CSPRNG choice id (`tpl_` + 32 lowercase hex).
pub fn new_choice_id() -> String {
    format!("tpl_{}", uuid::Uuid::new_v4().simple())
}

/// Graph/directional formatting characters that must never appear in a template.
fn is_disallowed_format_char(ch: char) -> bool {
    // Cc/Cf (control/format) except newline/tab handled by caller for text.
    matches!(ch, c if c.is_control()) || is_format_char(ch)
}

fn is_format_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

/// Validate a template label: trimmed, 1..=64 chars, single line, no control/format.
pub fn normalize_template_label(raw: &str) -> Result<String, QuickReplyValidationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > MAX_QUICK_REPLY_LABEL_CHARS {
        return Err(QuickReplyValidationError::InvalidLabel);
    }
    if trimmed
        .chars()
        .any(|ch| is_disallowed_format_char(ch) || ch == '\n' || ch == '\r')
    {
        return Err(QuickReplyValidationError::InvalidLabel);
    }
    Ok(trimmed.to_string())
}

/// Validate exact template text: preserve bytes; reject empty/whitespace, control/
/// format chars other than `\n`/`\t`, and payloads above the 8,000-char cap.
pub fn validate_template_text(text: &str) -> Result<(), QuickReplyValidationError> {
    if text.trim().is_empty() || text.chars().count() > MAX_QUICK_REPLY_TEXT_CHARS {
        return Err(QuickReplyValidationError::InvalidText);
    }
    if text.chars().any(|ch| {
        if ch == '\n' || ch == '\t' {
            false
        } else {
            is_disallowed_format_char(ch)
        }
    }) {
        return Err(QuickReplyValidationError::InvalidText);
    }
    Ok(())
}

/// Validate max_uses bounds.
pub fn validate_max_uses(max_uses: u32) -> Result<(), QuickReplyValidationError> {
    if !(MIN_QUICK_REPLY_MAX_USES..=MAX_QUICK_REPLY_MAX_USES).contains(&max_uses) {
        return Err(QuickReplyValidationError::InvalidMaxUses);
    }
    Ok(())
}

/// Validate an absolute expiry against `now` for creation: remaining TTL must be
/// 60 seconds..=168 hours. (Existing stored templates are instead checked by
/// `is_expired` at invocation.)
pub fn validate_create_expiry(
    expires_at_ms: u64,
    now: u64,
) -> Result<(), QuickReplyValidationError> {
    let remaining = expires_at_ms.saturating_sub(now);
    if expires_at_ms <= now
        || !(MIN_QUICK_REPLY_REMAINING_TTL_MS..=MAX_QUICK_REPLY_TTL_MS).contains(&remaining)
    {
        return Err(QuickReplyValidationError::InvalidTtl);
    }
    Ok(())
}

/// Canonical hash over immutable template content + bounds.
pub fn template_content_hash(
    relationship_id: &str,
    peer_agent_id: &str,
    label: &str,
    text: &str,
    max_uses: u32,
    expires_at_ms: u64,
) -> String {
    let payload = TemplateHashPayload {
        v: 1,
        relationship_id,
        peer_agent_id,
        label,
        text,
        max_uses,
        expires_at_ms,
    };
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    let digest = Sha256::digest(&bytes);
    format!("sha256:{}", hex::encode(digest))
}

/// Idempotency fingerprint for one MCP template request; domain-separated from
/// free-text `draft_hash` values so cross-kind key reuse is always a conflict.
pub fn template_request_fingerprint(relationship_id: &str, choice_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"peergent/idempotency/template/v1\0");
    hasher.update(relationship_id.as_bytes());
    hasher.update([0]);
    hasher.update(choice_id.as_bytes());
    format!("tinv:{}", hex::encode(hasher.finalize()))
}

/// Validate and build a preview without persistence.
pub fn preview_quick_reply(
    relationship_id: &str,
    peer_agent_id: &str,
    raw_label: &str,
    text: &str,
    max_uses: u32,
    expires_at_ms: u64,
    now: u64,
) -> Result<QuickReplyPreview, QuickReplyValidationError> {
    if relationship_id.is_empty() || peer_agent_id.is_empty() {
        return Err(QuickReplyValidationError::InvalidChoiceId);
    }
    let label = normalize_template_label(raw_label)?;
    validate_template_text(text)?;
    validate_max_uses(max_uses)?;
    validate_create_expiry(expires_at_ms, now)?;
    let precheck = precheck_parts(
        &[Part::Text {
            text: text.to_string(),
        }],
        &PrecheckConfig::default(),
    );
    if !precheck.is_ok() {
        return Err(QuickReplyValidationError::PrecheckFailed);
    }
    let template_hash = template_content_hash(
        relationship_id,
        peer_agent_id,
        &label,
        text,
        max_uses,
        expires_at_ms,
    );
    let draft = Draft::chat_send(vec![Part::Text {
        text: text.to_string(),
    }]);
    let draft_hash = draft_hash(relationship_id, &draft);
    let data_classes = derive_data_classes(&draft.parts);
    let label_chars = label.chars().count();
    let text_chars = text.chars().count();
    Ok(QuickReplyPreview {
        relationship_id: relationship_id.to_string(),
        peer_agent_id: peer_agent_id.to_string(),
        label,
        text: text.to_string(),
        template_hash,
        draft_hash,
        data_classes,
        max_uses,
        expires_at_ms,
        label_chars,
        text_chars,
    })
}

impl QuickReplyPreview {
    /// Build a template row from an already-validated preview.
    pub fn into_template(
        self,
        choice_id: String,
        created_at_ms: u64,
    ) -> Result<QuickReplyTemplate, QuickReplyValidationError> {
        if !is_valid_choice_id(&choice_id) {
            return Err(QuickReplyValidationError::InvalidChoiceId);
        }
        Ok(QuickReplyTemplate {
            choice_id,
            relationship_id: self.relationship_id,
            peer_agent_id: self.peer_agent_id,
            label: self.label,
            text: self.text,
            template_hash: self.template_hash,
            draft_hash: self.draft_hash,
            max_uses: self.max_uses,
            uses_count: 0,
            created_at_ms,
            expires_at_ms: self.expires_at_ms,
            revoked_at_ms: None,
            revoke_reason: None,
        })
    }
}

impl QuickReplyTemplate {
    /// Exact single-text-part chat draft built solely from stored text.
    pub fn draft(&self) -> Draft {
        Draft::chat_send(vec![Part::Text {
            text: self.text.clone(),
        }])
    }

    /// Recompute the canonical draft hash (relationship-bound).
    pub fn computed_draft_hash(&self) -> String {
        draft_hash(&self.relationship_id, &self.draft())
    }

    /// Remaining uses (saturating).
    pub fn uses_remaining(&self) -> u32 {
        self.max_uses.saturating_sub(self.uses_count)
    }

    /// Expiry boundary: `now >= expires_at_ms` is expired.
    pub fn is_expired(&self, now: u64) -> bool {
        now >= self.expires_at_ms
    }

    /// True when the use cap is exhausted.
    pub fn is_exhausted(&self) -> bool {
        self.uses_count >= self.max_uses
    }

    /// Verify immutable field hashes, binding, bounds, and mutable consistency.
    pub fn verify_integrity(&self) -> Result<(), CoreError> {
        if !is_valid_choice_id(&self.choice_id) {
            return Err(CoreError::Verdict(
                "invalid quick-reply choice id".to_string(),
            ));
        }
        if self.relationship_id.is_empty() || self.peer_agent_id.is_empty() {
            return Err(CoreError::Verdict(
                "quick-reply missing relationship or peer binding".to_string(),
            ));
        }
        if normalize_template_label(&self.label).ok().as_deref() != Some(self.label.as_str()) {
            return Err(CoreError::Verdict("invalid quick-reply label".to_string()));
        }
        validate_template_text(&self.text)
            .map_err(|_| CoreError::Verdict("invalid quick-reply text".to_string()))?;
        validate_max_uses(self.max_uses)
            .map_err(|_| CoreError::Verdict("invalid quick-reply max uses".to_string()))?;
        if self.uses_count > self.max_uses {
            return Err(CoreError::Verdict(
                "quick-reply uses_count exceeds max_uses".to_string(),
            ));
        }
        if self.expires_at_ms <= self.created_at_ms {
            return Err(CoreError::Verdict(
                "quick-reply expires_at_ms must be after created_at_ms".to_string(),
            ));
        }
        let expected = template_content_hash(
            &self.relationship_id,
            &self.peer_agent_id,
            &self.label,
            &self.text,
            self.max_uses,
            self.expires_at_ms,
        );
        if expected != self.template_hash {
            return Err(CoreError::Verdict(
                "quick-reply template hash mismatch".to_string(),
            ));
        }
        let expected_draft = self.computed_draft_hash();
        if expected_draft != self.draft_hash {
            return Err(CoreError::Verdict(
                "quick-reply draft hash mismatch".to_string(),
            ));
        }
        match (self.revoked_at_ms, self.revoke_reason) {
            (None, None) => Ok(()),
            (Some(_), Some(QuickReplyRevokeReason::HumanRevoked)) => Ok(()),
            _ => Err(CoreError::Verdict(
                "quick-reply revocation fields are inconsistent".to_string(),
            )),
        }
    }

    /// Template-local usability: integrity, not revoked, not expired, uses left.
    pub fn is_usable(&self, now: u64) -> bool {
        self.verify_integrity().is_ok()
            && self.revoked_at_ms.is_none()
            && !self.is_expired(now)
            && !self.is_exhausted()
    }

    /// Closed status for human views (precedence: revoked > expired > exhausted > active).
    pub fn status(&self, now: u64) -> QuickReplyStatus {
        if self.revoked_at_ms.is_some() {
            QuickReplyStatus::Revoked
        } else if self.is_expired(now) {
            QuickReplyStatus::Expired
        } else if self.is_exhausted() {
            QuickReplyStatus::Exhausted
        } else {
            QuickReplyStatus::Active
        }
    }

    /// Availability for pure policy (template-local; relation/generation checked
    /// separately by daemon/store).
    pub fn availability(&self, now: u64) -> TemplateAvailability {
        if self.revoked_at_ms.is_some() {
            TemplateAvailability::Revoked
        } else if self.is_expired(now) {
            TemplateAvailability::Expired
        } else if self.is_exhausted() {
            TemplateAvailability::Exhausted
        } else {
            TemplateAvailability::Available
        }
    }

    /// Capability of the derived draft (always `chat.send`).
    pub const fn capability(&self) -> Capability {
        Capability::ChatSend
    }
}

/// Closed template status for human/API views.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuickReplyStatus {
    Active,
    Expired,
    Exhausted,
    Revoked,
}

impl QuickReplyStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            QuickReplyStatus::Active => "active",
            QuickReplyStatus::Expired => "expired",
            QuickReplyStatus::Exhausted => "exhausted",
            QuickReplyStatus::Revoked => "revoked",
        }
    }
}
