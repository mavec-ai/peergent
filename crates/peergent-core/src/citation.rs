use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use unicode_normalization::UnicodeNormalization;

/// Maximum length (Unicode scalar values) of a locally recorded human message.
pub const MAX_USER_MESSAGE_CHARS: usize = 2000;
/// Maximum number of citations accepted for one approval decision.
pub const MAX_APPROVAL_CITATIONS: usize = 3;
/// Maximum age of an approval citation (14 days).
pub const MAX_CITATION_AGE_MS: u64 = 14 * 24 * 3_600_000;
/// Maximum age of a rule-confirmation message (5 minutes).
pub const RULE_CONFIRMATION_MAX_AGE_MS: u64 = 5 * 60 * 1000;

/// Human decision on a held draft.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    Approve,
    Deny,
    Drop,
}

impl ApprovalDecision {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Deny => "deny",
            Self::Drop => "drop",
        }
    }
}

/// Local human-message journal kinds. Not every kind is valid as approval consent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserMessageKind {
    ChatMessage,
    ApprovalReply,
    RuleRequest,
    RuleEditRequest,
    RuleConfirmation,
    SetupRequest,
    PromotionRequest,
}

impl UserMessageKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ChatMessage => "chat_message",
            Self::ApprovalReply => "approval_reply",
            Self::RuleRequest => "rule_request",
            Self::RuleEditRequest => "rule_edit_request",
            Self::RuleConfirmation => "rule_confirmation",
            Self::SetupRequest => "setup_request",
            Self::PromotionRequest => "promotion_request",
        }
    }

    pub fn parse(value: &str) -> Result<Self, CitationError> {
        match value {
            "chat_message" => Ok(Self::ChatMessage),
            "approval_reply" => Ok(Self::ApprovalReply),
            "rule_request" => Ok(Self::RuleRequest),
            "rule_edit_request" => Ok(Self::RuleEditRequest),
            "rule_confirmation" => Ok(Self::RuleConfirmation),
            "setup_request" => Ok(Self::SetupRequest),
            "promotion_request" => Ok(Self::PromotionRequest),
            _ => Err(CitationError::WrongKind),
        }
    }
}

impl std::fmt::Display for UserMessageKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A human-authored message recorded locally by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserMessage {
    pub id: String,
    pub relationship_id: String,
    pub peer_agent_id: String,
    pub kind: UserMessageKind,
    pub text: String,
    pub created_at_ms: u64,
    #[serde(default)]
    pub reply_to_approval_id: Option<String>,
    #[serde(default)]
    pub reply_to_proposal_id: Option<String>,
}

impl UserMessage {
    pub fn quote_hash(&self) -> String {
        user_quote_hash(&self.relationship_id, &self.text)
    }
}

/// A citation that passed deterministic provenance and consent checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedCitation {
    pub message_id: String,
    pub relationship_id: String,
    pub peer_agent_id: String,
    pub kind: UserMessageKind,
    pub text: String,
    pub created_at_ms: u64,
    pub quote_hash: String,
    pub reply_to_approval_id: Option<String>,
    pub reply_to_proposal_id: Option<String>,
}

/// Deterministic citation/consent failures with stable codes.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CitationError {
    #[error("user message is empty")]
    EmptyMessage,
    #[error("user message exceeds {MAX_USER_MESSAGE_CHARS} characters")]
    MessageTooLong,
    #[error("user message contains disallowed control characters")]
    ControlCharacter,
    #[error("at least one citation is required")]
    MissingCitations,
    #[error("too many citations (max {MAX_APPROVAL_CITATIONS})")]
    TooManyCitations,
    #[error("duplicate citation")]
    DuplicateCitation,
    #[error("citation does not reference a locally recorded user message")]
    UnknownCitation,
    #[error("citation belongs to a different relationship")]
    WrongRelationship,
    #[error("user message kind is not valid for this confirmation context")]
    WrongKind,
    #[error("user message timestamp is in the future")]
    FutureTimestamp,
    #[error("citation is older than the allowed window")]
    StaleCitation,
    #[error("citation reply binding does not match this action")]
    ReplyMismatch,
    #[error("approval reply citation is missing its approval binding")]
    MissingApprovalBinding,
    #[error("citation contains negative intent")]
    NegativeIntent,
    #[error("citation lacks an affirmative approval cue")]
    MissingAffirmativeCue,
    #[error("rule confirmation predates the proposal")]
    ConfirmationBeforeProposal,
    #[error("rule confirmation is no longer fresh")]
    StaleConfirmation,
    #[error("citation lacks an explicit confirmation cue")]
    MissingConfirmationCue,
    #[error("this decision does not accept citations")]
    UnexpectedCitations,
}

impl CitationError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::EmptyMessage => "empty_message",
            Self::MessageTooLong => "message_too_long",
            Self::ControlCharacter => "control_character",
            Self::MissingCitations => "missing_citations",
            Self::TooManyCitations => "too_many_citations",
            Self::DuplicateCitation => "duplicate_citation",
            Self::UnknownCitation => "unknown_citation",
            Self::WrongRelationship => "wrong_relationship",
            Self::WrongKind => "wrong_kind",
            Self::FutureTimestamp => "future_timestamp",
            Self::StaleCitation => "stale_citation",
            Self::ReplyMismatch => "reply_mismatch",
            Self::MissingApprovalBinding => "missing_approval_binding",
            Self::NegativeIntent => "negative_intent",
            Self::MissingAffirmativeCue => "missing_affirmative_cue",
            Self::ConfirmationBeforeProposal => "confirmation_before_proposal",
            Self::StaleConfirmation => "stale_confirmation",
            Self::MissingConfirmationCue => "missing_confirmation_cue",
            Self::UnexpectedCitations => "unexpected_citations",
        }
    }
}

/// Domain-separated quote hash binding a human message's exact text to its relationship.
pub fn user_quote_hash(relationship_id: &str, text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"peergent/user-quote/v1\0");
    hasher.update(
        u32::try_from(relationship_id.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    hasher.update(relationship_id.as_bytes());
    hasher.update(u32::try_from(text.len()).unwrap_or(u32::MAX).to_be_bytes());
    hasher.update(text.as_bytes());
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

/// Validate and trim a human message body.
pub fn validate_user_message_text(text: &str) -> Result<String, CitationError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(CitationError::EmptyMessage);
    }
    if trimmed.chars().count() > MAX_USER_MESSAGE_CHARS {
        return Err(CitationError::MessageTooLong);
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err(CitationError::ControlCharacter);
    }
    Ok(trimmed.to_string())
}

fn normalized_tokens(text: &str) -> Vec<String> {
    let normalized: String = text.nfkc().collect::<String>().to_lowercase();
    let mut tokens = Vec::new();
    let mut current = String::new();
    for ch in normalized.chars() {
        if ch.is_alphanumeric() {
            current.push(ch);
        } else if !current.is_empty() {
            tokens.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn contains_phrase(tokens: &[String], phrase: &str) -> bool {
    let needle: Vec<&str> = phrase.split_whitespace().collect();
    if needle.is_empty() || tokens.len() < needle.len() {
        return false;
    }
    tokens
        .windows(needle.len())
        .any(|window| window.iter().zip(&needle).all(|(a, b)| a == b))
}

fn contains_any(tokens: &[String], cues: &[&str]) -> bool {
    cues.iter().any(|cue| contains_phrase(tokens, cue))
}

const NEGATIVE_CUES: &[&str] = &[
    "no", "not", "never", "dont", "don t", "do not", "deny", "denied", "reject", "drop", "cancel",
    "stop", "hold", "wait", "not yet", "nope", "tidak", "jangan", "tolak", "batal", "hentikan",
    "tunggu", "belum", "gak", "nggak", "enggak",
];

const APPROVAL_AFFIRMATIVE_CUES: &[&str] = &[
    "approve",
    "approved",
    "allow",
    "send it",
    "send this",
    "send that",
    "send the draft",
    "go ahead",
    "yes",
    "ok",
    "okay",
    "confirm",
    "confirmed",
    "proceed",
    "do it",
    "looks good",
    "lgtm",
    "setuju",
    "izinkan",
    "kirim",
    "kirim saja",
    "lanjut",
    "lanjutkan",
    "ya",
    "oke",
    "konfirmasi",
    "boleh",
    "gas",
    "silakan",
];

const CONFIRMATION_AFFIRMATIVE_CUES: &[&str] = &[
    "confirm",
    "confirmed",
    "i confirm",
    "approve",
    "apply",
    "save rule",
    "save this rule",
    "activate rule",
    "yes",
    "ok",
    "okay",
    "konfirmasi",
    "setuju",
    "ya",
    "oke",
    "simpan aturan",
    "aktifkan aturan",
    "izinkan",
];

/// True when any negating cue appears (fail-closed for approvals/confirmations).
pub fn has_negative_cue(text: &str) -> bool {
    let tokens = normalized_tokens(text);
    contains_any(&tokens, NEGATIVE_CUES)
}

/// True when text contains an affirmative approval cue and no negative cue.
pub fn has_affirmative_approval_cue(text: &str) -> bool {
    let tokens = normalized_tokens(text);
    !contains_any(&tokens, NEGATIVE_CUES) && contains_any(&tokens, APPROVAL_AFFIRMATIVE_CUES)
}

/// True when text contains an explicit rule-confirmation cue and no negative cue.
pub fn has_confirmation_cue(text: &str) -> bool {
    let tokens = normalized_tokens(text);
    !contains_any(&tokens, NEGATIVE_CUES) && contains_any(&tokens, CONFIRMATION_AFFIRMATIVE_CUES)
}

fn verified_citation(message: &UserMessage) -> VerifiedCitation {
    VerifiedCitation {
        message_id: message.id.clone(),
        relationship_id: message.relationship_id.clone(),
        peer_agent_id: message.peer_agent_id.clone(),
        kind: message.kind,
        text: message.text.clone(),
        created_at_ms: message.created_at_ms,
        quote_hash: message.quote_hash(),
        reply_to_approval_id: message.reply_to_approval_id.clone(),
        reply_to_proposal_id: message.reply_to_proposal_id.clone(),
    }
}

/// Verify human citations for approving a specific held draft.
pub fn verify_approval_citations(
    messages: &[UserMessage],
    relationship_id: &str,
    approval_id: &str,
    now_ms: u64,
) -> Result<Vec<VerifiedCitation>, CitationError> {
    if messages.is_empty() {
        return Err(CitationError::MissingCitations);
    }
    if messages.len() > MAX_APPROVAL_CITATIONS {
        return Err(CitationError::TooManyCitations);
    }
    let mut seen_ids: Vec<&str> = Vec::with_capacity(messages.len());
    for message in messages {
        if seen_ids.contains(&message.id.as_str()) {
            return Err(CitationError::DuplicateCitation);
        }
        seen_ids.push(message.id.as_str());
    }

    let mut verified = Vec::with_capacity(messages.len());
    for message in messages {
        // Closed consent-context table (spec §5.4).
        match message.kind {
            UserMessageKind::ApprovalReply => {
                if message.reply_to_proposal_id.is_some() {
                    return Err(CitationError::WrongKind);
                }
                match message.reply_to_approval_id.as_deref() {
                    None => return Err(CitationError::MissingApprovalBinding),
                    Some(bound) if bound != approval_id => {
                        return Err(CitationError::ReplyMismatch);
                    }
                    Some(_) => {}
                }
            }
            UserMessageKind::ChatMessage => {
                if message.reply_to_proposal_id.is_some() {
                    return Err(CitationError::WrongKind);
                }
                if message.reply_to_approval_id.is_some() {
                    return Err(CitationError::ReplyMismatch);
                }
            }
            _ => return Err(CitationError::WrongKind),
        }
        if message.relationship_id != relationship_id {
            return Err(CitationError::WrongRelationship);
        }
        if message.created_at_ms > now_ms {
            return Err(CitationError::FutureTimestamp);
        }
        if now_ms - message.created_at_ms > MAX_CITATION_AGE_MS {
            return Err(CitationError::StaleCitation);
        }
        validate_user_message_text(&message.text)?;
        if has_negative_cue(&message.text) {
            return Err(CitationError::NegativeIntent);
        }
        if !has_affirmative_approval_cue(&message.text) {
            return Err(CitationError::MissingAffirmativeCue);
        }
        verified.push(verified_citation(message));
    }
    Ok(verified)
}

/// Verify the reply-bound human confirmation for one rule proposal.
pub fn verify_rule_confirmation(
    message: &UserMessage,
    relationship_id: &str,
    proposal_id: &str,
    proposal_created_at_ms: u64,
    now_ms: u64,
) -> Result<VerifiedCitation, CitationError> {
    if message.kind != UserMessageKind::RuleConfirmation || message.reply_to_approval_id.is_some() {
        return Err(CitationError::WrongKind);
    }
    if message.relationship_id != relationship_id {
        return Err(CitationError::WrongRelationship);
    }
    if message.reply_to_proposal_id.as_deref() != Some(proposal_id) {
        return Err(CitationError::ReplyMismatch);
    }
    if message.created_at_ms < proposal_created_at_ms {
        return Err(CitationError::ConfirmationBeforeProposal);
    }
    if message.created_at_ms > now_ms {
        return Err(CitationError::FutureTimestamp);
    }
    if now_ms - message.created_at_ms > RULE_CONFIRMATION_MAX_AGE_MS {
        return Err(CitationError::StaleConfirmation);
    }
    validate_user_message_text(&message.text)?;
    if has_negative_cue(&message.text) {
        return Err(CitationError::NegativeIntent);
    }
    if !has_confirmation_cue(&message.text) {
        return Err(CitationError::MissingConfirmationCue);
    }
    Ok(verified_citation(message))
}
