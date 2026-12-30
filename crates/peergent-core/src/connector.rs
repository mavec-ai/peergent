//! Phase 3 connector action and consent-grant domain (I/O-free).
//!
//! Only `calendar.freebusy.read` (READ) is executable in Phase 3. Write action ids
//! are closed and modeled for policy/schema evolution but are always rejected by
//! policy/worker until M5 handlers + human-each approval exist.

use serde::{Deserialize, Deserializer, Serialize, Serializer, de, ser::SerializeStruct};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::submission::ProposalSource;

pub const CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ: &str = "calendar.freebusy.read";
pub const CONNECTOR_ACTION_CALENDAR_EVENT_CREATE: &str = "calendar.event.create";
pub const CONNECTOR_ACTION_CALENDAR_EVENT_DELETE: &str = "calendar.event.delete";
pub const MAX_CONNECTOR_ACTION_SPAN_MS: u64 = 31 * 24 * 60 * 60 * 1000;
pub const MAX_FREEBUSY_SLOTS: usize = 256;
pub const MAX_CONNECTOR_GRANT_WINDOW_MS: u64 = 744 * 60 * 60 * 1000;
pub const MIN_CONNECTOR_GRANT_TTL_HOURS: u64 = 1;
pub const MAX_CONNECTOR_GRANT_TTL_HOURS: u64 = 168;
pub const DEFAULT_CONNECTOR_GRANT_TTL_HOURS: u64 = 24;
pub const MAX_CONNECTOR_GRANT_TTL_MS: u64 = MAX_CONNECTOR_GRANT_TTL_HOURS * 3_600_000;
pub const MIN_CONNECTOR_GRANT_REMAINING_TTL_MS: u64 = 60_000;
pub const MIN_CONNECTOR_GRANT_USES: u32 = 1;
pub const MAX_CONNECTOR_GRANT_USES: u32 = 100;
pub const DEFAULT_CONNECTOR_GRANT_USES: u32 = 5;
pub const MAX_CONNECTOR_GRANTS_PER_RELATIONSHIP: usize = 8;
pub const MAX_CONNECTOR_GRANTS_GLOBAL: usize = 200;
pub const CONNECTOR_GRANT_RETENTION_MS: u64 = 30 * 24 * 60 * 60 * 1000;
pub const MAX_CONNECTOR_ACCOUNTS: usize = 16;
pub const MAX_CONNECTOR_SECRET_BYTES: usize = 4096;
pub const MAX_CONNECTOR_ENDPOINT_LEN: usize = 768;
pub const MAX_CONNECTOR_LABEL_CHARS: usize = 64;
pub const CONNECTOR_GRANT_ID_LEN: usize = 36;
pub const CONNECTOR_ACCOUNT_HANDLE_LEN: usize = 37;

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum ConnectorValidationError {
    #[error("invalid connector action")]
    InvalidAction,
    #[error("invalid connector action window")]
    InvalidWindow,
    #[error("connector action window is too large")]
    WindowTooLarge,
    #[error("invalid connector account handle")]
    InvalidAccountHandle,
    #[error("invalid connector grant id")]
    InvalidGrantId,
    #[error("invalid connector label")]
    InvalidLabel,
    #[error("invalid connector endpoint")]
    InvalidEndpoint,
    #[error("invalid connector secret")]
    InvalidSecret,
    #[error("invalid connector grant expiry")]
    InvalidTtl,
    #[error("invalid connector grant use limit")]
    InvalidMaxUses,
    #[error("invalid connector grant window limit")]
    InvalidWindowLimit,
    #[error("connector grant integrity check failed")]
    GrantIntegrityFailed,
}

impl ConnectorValidationError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidAction => "invalid_action",
            Self::InvalidWindow => "invalid_window",
            Self::WindowTooLarge => "window_too_large",
            Self::InvalidAccountHandle => "invalid_account_handle",
            Self::InvalidGrantId => "invalid_grant_id",
            Self::InvalidLabel => "invalid_label",
            Self::InvalidEndpoint => "invalid_endpoint",
            Self::InvalidSecret => "invalid_secret",
            Self::InvalidTtl => "invalid_ttl",
            Self::InvalidMaxUses => "invalid_max_uses",
            Self::InvalidWindowLimit => "invalid_window_limit",
            Self::GrantIntegrityFailed => "grant_integrity_failed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectorActionClass {
    Read,
    Write,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectorGrantRevokeReason {
    HumanRevoked,
    Superseded,
    AccountRevoked,
}

impl ConnectorGrantRevokeReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HumanRevoked => "human_revoked",
            Self::Superseded => "superseded",
            Self::AccountRevoked => "account_revoked",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "human_revoked" => Some(Self::HumanRevoked),
            "superseded" => Some(Self::Superseded),
            "account_revoked" => Some(Self::AccountRevoked),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectorGrantStatus {
    Active,
    Expired,
    Exhausted,
    Revoked,
}

impl ConnectorGrantStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Expired => "expired",
            Self::Exhausted => "exhausted",
            Self::Revoked => "revoked",
        }
    }
}

/// Closed typed connector action. Serialized wire shape is strict
/// `{"id":"...","start_ms":..,"end_ms":..}` for the read action; write actions carry
/// only `id` (no params in Phase 3) and are always denied by policy/worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectorAction {
    CalendarFreebusyRead { start_ms: u64, end_ms: u64 },
    CalendarEventCreate,
    CalendarEventDelete,
}

impl ConnectorAction {
    pub fn read(start_ms: u64, end_ms: u64) -> Self {
        Self::CalendarFreebusyRead { start_ms, end_ms }
    }

    pub const fn id(&self) -> &'static str {
        match self {
            Self::CalendarFreebusyRead { .. } => CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ,
            Self::CalendarEventCreate => CONNECTOR_ACTION_CALENDAR_EVENT_CREATE,
            Self::CalendarEventDelete => CONNECTOR_ACTION_CALENDAR_EVENT_DELETE,
        }
    }

    pub const fn class(&self) -> ConnectorActionClass {
        match self {
            Self::CalendarFreebusyRead { .. } => ConnectorActionClass::Read,
            Self::CalendarEventCreate | Self::CalendarEventDelete => ConnectorActionClass::Write,
        }
    }

    pub fn window_ms(&self) -> Option<u64> {
        match self {
            Self::CalendarFreebusyRead { start_ms, end_ms } => {
                end_ms.checked_sub(*start_ms).filter(|span| *span > 0)
            }
            Self::CalendarEventCreate | Self::CalendarEventDelete => None,
        }
    }

    /// Validate known id + read window bounds (write ids are syntactically known but
    /// policy/worker reject them as `action_not_allowed`).
    pub fn validate(&self) -> Result<(), ConnectorValidationError> {
        match self {
            Self::CalendarFreebusyRead { start_ms, end_ms } => {
                if end_ms <= start_ms {
                    return Err(ConnectorValidationError::InvalidWindow);
                }
                let span = end_ms
                    .checked_sub(*start_ms)
                    .ok_or(ConnectorValidationError::InvalidWindow)?;
                if span > MAX_CONNECTOR_ACTION_SPAN_MS {
                    return Err(ConnectorValidationError::WindowTooLarge);
                }
                Ok(())
            }
            Self::CalendarEventCreate | Self::CalendarEventDelete => Ok(()),
        }
    }

    /// Canonical action hash (byte-exact, domain-separated, big-endian u64).
    pub fn canonical_hash(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"peergent/connector-action/v1\0");
        let id = self.id().as_bytes();
        hasher.update((id.len() as u64).to_be_bytes());
        hasher.update(id);
        if let Self::CalendarFreebusyRead { start_ms, end_ms } = self {
            hasher.update(start_ms.to_be_bytes());
            hasher.update(end_ms.to_be_bytes());
        }
        format!("sha256:{}", hex::encode(hasher.finalize()))
    }
}

impl Serialize for ConnectorAction {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::CalendarFreebusyRead { start_ms, end_ms } => {
                let mut s = serializer.serialize_struct("ConnectorAction", 3)?;
                s.serialize_field("id", self.id())?;
                s.serialize_field("start_ms", start_ms)?;
                s.serialize_field("end_ms", end_ms)?;
                s.end()
            }
            Self::CalendarEventCreate | Self::CalendarEventDelete => {
                let mut s = serializer.serialize_struct("ConnectorAction", 1)?;
                s.serialize_field("id", self.id())?;
                s.end()
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConnectorAction {
    id: String,
    #[serde(default)]
    start_ms: Option<u64>,
    #[serde(default)]
    end_ms: Option<u64>,
}

impl<'de> Deserialize<'de> for ConnectorAction {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawConnectorAction::deserialize(deserializer)?;
        match raw.id.as_str() {
            CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ => match (raw.start_ms, raw.end_ms) {
                (Some(start_ms), Some(end_ms)) => {
                    Ok(Self::CalendarFreebusyRead { start_ms, end_ms })
                }
                _ => Err(de::Error::custom(
                    "calendar.freebusy.read requires start_ms and end_ms",
                )),
            },
            CONNECTOR_ACTION_CALENDAR_EVENT_CREATE => {
                if raw.start_ms.is_some() || raw.end_ms.is_some() {
                    return Err(de::Error::custom(
                        "calendar.event.create takes no window fields",
                    ));
                }
                Ok(Self::CalendarEventCreate)
            }
            CONNECTOR_ACTION_CALENDAR_EVENT_DELETE => {
                if raw.start_ms.is_some() || raw.end_ms.is_some() {
                    return Err(de::Error::custom(
                        "calendar.event.delete takes no window fields",
                    ));
                }
                Ok(Self::CalendarEventDelete)
            }
            _ => Err(de::Error::custom("unknown connector action id")),
        }
    }
}

pub fn is_valid_account_handle(value: &str) -> bool {
    let Some(hex) = value.strip_prefix("acct_") else {
        return false;
    };
    hex.len() == 32
        && hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub fn is_valid_grant_id(value: &str) -> bool {
    let Some(hex) = value.strip_prefix("cgr_") else {
        return false;
    };
    hex.len() == 32
        && hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub fn new_account_handle() -> String {
    format!("acct_{}", uuid::Uuid::new_v4().simple())
}

pub fn new_connector_grant_id() -> String {
    format!("cgr_{}", uuid::Uuid::new_v4().simple())
}

pub fn validate_connector_label(raw: &str) -> Result<(), ConnectorValidationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > MAX_CONNECTOR_LABEL_CHARS {
        return Err(ConnectorValidationError::InvalidLabel);
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_control() || is_format_char(ch))
    {
        return Err(ConnectorValidationError::InvalidLabel);
    }
    Ok(())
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

pub fn validate_connector_secret(secret: &str) -> Result<(), ConnectorValidationError> {
    let len = secret.len();
    if len == 0 || len > MAX_CONNECTOR_SECRET_BYTES {
        return Err(ConnectorValidationError::InvalidSecret);
    }
    if !secret.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(ConnectorValidationError::InvalidSecret);
    }
    Ok(())
}

pub fn validate_connector_grant_action_id(action_id: &str) -> Result<(), ConnectorValidationError> {
    match action_id {
        CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ => Ok(()),
        CONNECTOR_ACTION_CALENDAR_EVENT_CREATE | CONNECTOR_ACTION_CALENDAR_EVENT_DELETE => Ok(()),
        _ => Err(ConnectorValidationError::InvalidAction),
    }
}

pub fn validate_connector_grant_max_uses(max_uses: u32) -> Result<(), ConnectorValidationError> {
    if !(MIN_CONNECTOR_GRANT_USES..=MAX_CONNECTOR_GRANT_USES).contains(&max_uses) {
        return Err(ConnectorValidationError::InvalidMaxUses);
    }
    Ok(())
}

pub fn validate_connector_grant_window_ms(
    max_window_ms: u64,
) -> Result<(), ConnectorValidationError> {
    if max_window_ms == 0 || max_window_ms > MAX_CONNECTOR_GRANT_WINDOW_MS {
        return Err(ConnectorValidationError::InvalidWindowLimit);
    }
    Ok(())
}

pub fn validate_connector_grant_expiry(
    expires_at_ms: u64,
    created_at_ms: u64,
    now: u64,
) -> Result<(), ConnectorValidationError> {
    let remaining = expires_at_ms.saturating_sub(now);
    let ttl = expires_at_ms.saturating_sub(created_at_ms);
    if expires_at_ms <= created_at_ms
        || ttl > MAX_CONNECTOR_GRANT_TTL_MS
        || !(MIN_CONNECTOR_GRANT_REMAINING_TTL_MS..=MAX_CONNECTOR_GRANT_TTL_MS).contains(&remaining)
    {
        return Err(ConnectorValidationError::InvalidTtl);
    }
    Ok(())
}

#[derive(Serialize)]
struct GrantHashPayload<'a> {
    v: u8,
    grant_id: &'a str,
    relationship_id: &'a str,
    peer_agent_id: &'a str,
    account_handle: &'a str,
    action_id: &'a str,
    max_window_ms: u64,
    max_uses: u32,
    created_at_ms: u64,
    expires_at_ms: u64,
}

#[allow(clippy::too_many_arguments)]
pub fn connector_grant_hash(
    grant_id: &str,
    relationship_id: &str,
    peer_agent_id: &str,
    account_handle: &str,
    action_id: &str,
    max_window_ms: u64,
    max_uses: u32,
    created_at_ms: u64,
    expires_at_ms: u64,
) -> String {
    let payload = GrantHashPayload {
        v: 1,
        grant_id,
        relationship_id,
        peer_agent_id,
        account_handle,
        action_id,
        max_window_ms,
        max_uses,
        created_at_ms,
        expires_at_ms,
    };
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(b"peergent/connector-grant/v1\0");
    hasher.update(bytes);
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorActionGrant {
    pub grant_id: String,
    pub relationship_id: String,
    pub peer_agent_id: String,
    pub account_handle: String,
    pub action_id: String,
    pub max_window_ms: u64,
    pub max_uses: u32,
    pub uses_count: u32,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub revoked_at_ms: Option<u64>,
    pub revoke_reason: Option<ConnectorGrantRevokeReason>,
    pub grant_hash: String,
}

impl ConnectorActionGrant {
    pub fn uses_remaining(&self) -> u32 {
        self.max_uses.saturating_sub(self.uses_count)
    }

    pub fn is_expired(&self, now: u64) -> bool {
        now >= self.expires_at_ms
    }

    pub fn is_exhausted(&self) -> bool {
        self.uses_count >= self.max_uses
    }

    pub fn status(&self, now: u64) -> ConnectorGrantStatus {
        if self.revoked_at_ms.is_some() {
            ConnectorGrantStatus::Revoked
        } else if self.is_expired(now) {
            ConnectorGrantStatus::Expired
        } else if self.is_exhausted() {
            ConnectorGrantStatus::Exhausted
        } else {
            ConnectorGrantStatus::Active
        }
    }

    pub fn is_usable(&self, now: u64) -> bool {
        self.verify_integrity().is_ok() && self.status(now) == ConnectorGrantStatus::Active
    }

    pub fn verify_integrity(&self) -> Result<(), ConnectorValidationError> {
        if !is_valid_grant_id(&self.grant_id) {
            return Err(ConnectorValidationError::InvalidGrantId);
        }
        if self.relationship_id.is_empty() || self.peer_agent_id.is_empty() {
            return Err(ConnectorValidationError::GrantIntegrityFailed);
        }
        if !is_valid_account_handle(&self.account_handle) {
            return Err(ConnectorValidationError::InvalidAccountHandle);
        }
        validate_connector_grant_action_id(&self.action_id)?;
        validate_connector_grant_window_ms(self.max_window_ms)?;
        validate_connector_grant_max_uses(self.max_uses)?;
        if self.uses_count > self.max_uses {
            return Err(ConnectorValidationError::GrantIntegrityFailed);
        }
        if self.expires_at_ms <= self.created_at_ms
            || self.expires_at_ms.saturating_sub(self.created_at_ms) > MAX_CONNECTOR_GRANT_TTL_MS
        {
            return Err(ConnectorValidationError::InvalidTtl);
        }
        match (self.revoked_at_ms, self.revoke_reason) {
            (None, None) => {}
            (Some(_), Some(_)) => {}
            _ => return Err(ConnectorValidationError::GrantIntegrityFailed),
        }
        let expected = connector_grant_hash(
            &self.grant_id,
            &self.relationship_id,
            &self.peer_agent_id,
            &self.account_handle,
            &self.action_id,
            self.max_window_ms,
            self.max_uses,
            self.created_at_ms,
            self.expires_at_ms,
        );
        if expected != self.grant_hash {
            return Err(ConnectorValidationError::GrantIntegrityFailed);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorGrantPreview {
    pub grant_id: String,
    pub relationship_id: String,
    pub peer_agent_id: String,
    pub account_handle: String,
    pub action_id: String,
    pub max_window_ms: u64,
    pub max_uses: u32,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub grant_hash: String,
}

impl ConnectorGrantPreview {
    pub fn into_grant(self) -> ConnectorActionGrant {
        ConnectorActionGrant {
            grant_id: self.grant_id,
            relationship_id: self.relationship_id,
            peer_agent_id: self.peer_agent_id,
            account_handle: self.account_handle,
            action_id: self.action_id,
            max_window_ms: self.max_window_ms,
            max_uses: self.max_uses,
            uses_count: 0,
            created_at_ms: self.created_at_ms,
            expires_at_ms: self.expires_at_ms,
            revoked_at_ms: None,
            revoke_reason: None,
            grant_hash: self.grant_hash,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn preview_connector_grant(
    relationship_id: &str,
    peer_agent_id: &str,
    account_handle: &str,
    action_id: &str,
    max_window_ms: u64,
    max_uses: u32,
    expires_at_ms: u64,
    now: u64,
) -> Result<ConnectorGrantPreview, ConnectorValidationError> {
    if relationship_id.is_empty() || peer_agent_id.is_empty() {
        return Err(ConnectorValidationError::InvalidAction);
    }
    if !is_valid_account_handle(account_handle) {
        return Err(ConnectorValidationError::InvalidAccountHandle);
    }
    validate_connector_grant_action_id(action_id)?;
    if action_id != CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ {
        return Err(ConnectorValidationError::InvalidAction);
    }
    validate_connector_grant_window_ms(max_window_ms)?;
    validate_connector_grant_max_uses(max_uses)?;
    validate_connector_grant_expiry(expires_at_ms, now, now)?;
    let grant_id = new_connector_grant_id();
    let grant_hash = connector_grant_hash(
        &grant_id,
        relationship_id,
        peer_agent_id,
        account_handle,
        action_id,
        max_window_ms,
        max_uses,
        now,
        expires_at_ms,
    );
    Ok(ConnectorGrantPreview {
        grant_id,
        relationship_id: relationship_id.to_string(),
        peer_agent_id: peer_agent_id.to_string(),
        account_handle: account_handle.to_string(),
        action_id: action_id.to_string(),
        max_window_ms,
        max_uses,
        created_at_ms: now,
        expires_at_ms,
        grant_hash,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectorDenyKind {
    SourceNotAllowed,
    RelationshipInactive,
    CapabilityNotGranted,
    FlaggedInbound,
    TaintedContext,
    GrantRequired,
    GrantIntegrityFailed,
    GrantRevoked,
    GrantExpired,
    GrantExhausted,
    ActionNotAllowed,
    InvalidWindow,
    WindowExceedsGrant,
    WindowExceedsMax,
    TurnChanged,
}

impl ConnectorDenyKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SourceNotAllowed => "source_not_allowed",
            Self::RelationshipInactive => "relationship_inactive",
            Self::CapabilityNotGranted => "capability_not_granted",
            Self::FlaggedInbound => "flagged_inbound",
            Self::TaintedContext => "tainted_context",
            Self::GrantRequired => "grant_required",
            Self::GrantIntegrityFailed => "grant_integrity_failed",
            Self::GrantRevoked => "grant_revoked",
            Self::GrantExpired => "grant_expired",
            Self::GrantExhausted => "grant_exhausted",
            Self::ActionNotAllowed => "action_not_allowed",
            Self::InvalidWindow => "invalid_window",
            Self::WindowExceedsGrant => "window_exceeds_grant",
            Self::WindowExceedsMax => "window_exceeds_max",
            Self::TurnChanged => "turn_changed",
        }
    }
}

pub struct ConnectorActionPolicyInput<'a> {
    pub source: ProposalSource,
    pub relationship_id: &'a str,
    pub peer_agent_id: &'a str,
    pub relationship_active: bool,
    pub capability_granted: bool,
    pub flagged_inbound: bool,
    pub conversation_tainted: bool,
    pub grant: Option<&'a ConnectorActionGrant>,
    pub action: &'a ConnectorAction,
    pub now_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectorActionDecision {
    Allow { grant_id: String },
    Deny(ConnectorDenyKind),
}

pub fn evaluate_connector_action(
    input: &ConnectorActionPolicyInput<'_>,
) -> ConnectorActionDecision {
    use ConnectorDenyKind as D;
    if input.source != ProposalSource::Broker {
        return ConnectorActionDecision::Deny(D::SourceNotAllowed);
    }
    if !input.relationship_active {
        return ConnectorActionDecision::Deny(D::RelationshipInactive);
    }
    if !input.capability_granted {
        return ConnectorActionDecision::Deny(D::CapabilityNotGranted);
    }
    if input.flagged_inbound {
        return ConnectorActionDecision::Deny(D::FlaggedInbound);
    }
    if input.conversation_tainted {
        return ConnectorActionDecision::Deny(D::TaintedContext);
    }
    let Some(grant) = input.grant else {
        return ConnectorActionDecision::Deny(D::GrantRequired);
    };
    if grant.verify_integrity().is_err() {
        return ConnectorActionDecision::Deny(D::GrantIntegrityFailed);
    }
    if grant.relationship_id != input.relationship_id
        || grant.peer_agent_id != input.peer_agent_id
        || grant.action_id != input.action.id()
    {
        return ConnectorActionDecision::Deny(D::GrantRequired);
    }
    if grant.revoked_at_ms.is_some() {
        return ConnectorActionDecision::Deny(D::GrantRevoked);
    }
    if grant.is_expired(input.now_ms) {
        return ConnectorActionDecision::Deny(D::GrantExpired);
    }
    if grant.is_exhausted() {
        return ConnectorActionDecision::Deny(D::GrantExhausted);
    }
    if input.action.class() != ConnectorActionClass::Read
        || input.action.id() != CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ
    {
        return ConnectorActionDecision::Deny(D::ActionNotAllowed);
    }
    match input.action.validate() {
        Ok(()) => {}
        Err(ConnectorValidationError::InvalidWindow) => {
            return ConnectorActionDecision::Deny(D::InvalidWindow);
        }
        Err(ConnectorValidationError::WindowTooLarge) => {
            return ConnectorActionDecision::Deny(D::WindowExceedsMax);
        }
        Err(_) => return ConnectorActionDecision::Deny(D::ActionNotAllowed),
    }
    let Some(span) = input.action.window_ms() else {
        return ConnectorActionDecision::Deny(D::InvalidWindow);
    };
    if span > MAX_CONNECTOR_ACTION_SPAN_MS {
        return ConnectorActionDecision::Deny(D::WindowExceedsMax);
    }
    if span > grant.max_window_ms {
        return ConnectorActionDecision::Deny(D::WindowExceedsGrant);
    }
    ConnectorActionDecision::Allow {
        grant_id: grant.grant_id.clone(),
    }
}
