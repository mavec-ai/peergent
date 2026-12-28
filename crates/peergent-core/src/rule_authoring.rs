use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use unicode_normalization::UnicodeNormalization;

use crate::{Capability, RuleConstraints, RuleEffect};

/// Capabilities that may appear in a sharing rule.
pub const RULE_CAPABILITIES: [Capability; 1] = [Capability::ChatSend];

/// Data classes that may appear in a sharing rule, in canonical order.
pub const RULE_DATA_CLASSES: [&str; 3] = ["message", "link", "file"];

/// Maximum length (Unicode scalar values) of a natural-language rule request.
pub const MAX_RULE_REQUEST_CHARS: usize = 500;
/// Maximum length (Unicode scalar values) of a rule's display text.
pub const MAX_RULE_TEXT_CHARS: usize = 500;

/// Minimum lifetime of a temporary rule.
pub const MIN_RULE_TTL_MS: u64 = 60_000;
/// Maximum lifetime of any temporary rule (365 days).
pub const MAX_RULE_TTL_MS: u64 = 365 * 24 * 3_600_000;
/// Default lifetime when a natural-language request gives no expiry (24 hours).
pub const DEFAULT_RULE_TTL_MS: u64 = 24 * 3_600_000;

/// How a rule proposal's expiry was chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExpiryBasis {
    #[serde(rename = "explicit")]
    Explicit,
    #[serde(rename = "default_24h")]
    Default24h,
    #[serde(rename = "permanent")]
    Permanent,
}

impl ExpiryBasis {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Explicit => "explicit",
            Self::Default24h => "default_24h",
            Self::Permanent => "permanent",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "explicit" => Some(Self::Explicit),
            "default_24h" => Some(Self::Default24h),
            "permanent" => Some(Self::Permanent),
            _ => None,
        }
    }
}

impl std::fmt::Display for ExpiryBasis {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Result of deterministic natural-language rule parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRuleRequest {
    pub effect: RuleEffect,
    pub capabilities: Vec<Capability>,
    pub data_classes: Vec<String>,
    pub constraints: RuleConstraints,
    pub expires_at_ms: Option<u64>,
    pub expiry_basis: ExpiryBasis,
    pub rule_text: String,
}

/// Deterministic parser failures with stable codes.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RuleAuthoringError {
    #[error("rule request is empty")]
    EmptyRequest,
    #[error("rule request exceeds {MAX_RULE_REQUEST_CHARS} characters")]
    RequestTooLong,
    #[error("rule request contains control characters")]
    ControlCharacter,
    #[error("rule request has no effect cue (allow, deny, or ask)")]
    MissingEffect,
    #[error("rule request mixes conflicting effect cues")]
    AmbiguousEffect,
    #[error("rule request names no supported data classes")]
    MissingDataClasses,
    #[error("rule request asks for an unsupported scope or capability")]
    UnsupportedScope,
    #[error("rule request asks for an ongoing workflow; use `peergent jobs create` instead")]
    UnsupportedWorkflow,
    #[error("rule request asks for a time window/schedule, which is not supported")]
    UnsupportedSchedule,
    #[error("rule request has an unsupported expiry phrase")]
    UnsupportedExpiry,
    #[error("rule request has conflicting expiry phrases")]
    ConflictingExpiry,
    #[error("rule request has an invalid calendar date or time")]
    InvalidExpiry,
    #[error("rule expiry is not in the future")]
    AlreadyExpired,
    #[error("rule expiry is shorter than {MIN_RULE_TTL_MS} ms")]
    ExpiryTooShort,
    #[error("rule expiry is longer than 365 days; use an explicit permanent phrase instead")]
    ExpiryTooLong,
}

impl RuleAuthoringError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::EmptyRequest => "empty_request",
            Self::RequestTooLong => "request_too_long",
            Self::ControlCharacter => "control_character",
            Self::MissingEffect => "missing_effect",
            Self::AmbiguousEffect => "ambiguous_effect",
            Self::MissingDataClasses => "missing_data_classes",
            Self::UnsupportedScope => "unsupported_scope",
            Self::UnsupportedWorkflow => "unsupported_workflow",
            Self::UnsupportedSchedule => "unsupported_schedule",
            Self::UnsupportedExpiry => "unsupported_expiry",
            Self::ConflictingExpiry => "conflicting_expiry",
            Self::InvalidExpiry => "invalid_expiry",
            Self::AlreadyExpired => "already_expired",
            Self::ExpiryTooShort => "expiry_too_short",
            Self::ExpiryTooLong => "expiry_too_long",
        }
    }
}

/// Deterministic rule scope/validation failures with stable codes.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RuleValidationError {
    #[error("rule has no capabilities")]
    EmptyCapabilities,
    #[error("rule capability is unsupported: {0}")]
    UnsupportedCapability(String),
    #[error("rule has a duplicate capability: {0}")]
    DuplicateCapability(String),
    #[error("rule has no data classes")]
    EmptyDataClasses,
    #[error("rule data class is unsupported: {0}")]
    UnsupportedDataClass(String),
    #[error("rule has a duplicate data class: {0}")]
    DuplicateDataClass(String),
    #[error("rule data classes must include message")]
    MissingMessageClass,
    #[error("rule data classes must be in canonical order: message, link, file")]
    NonCanonicalDataClasses,
    #[error("rule text is empty")]
    EmptyText,
    #[error("rule text exceeds {MAX_RULE_TEXT_CHARS} characters")]
    TextTooLong,
    #[error("rule text contains control characters")]
    ControlCharacter,
    #[error("rule time window is invalid")]
    InvalidTimeWindow,
    #[error("rule or its time window has already expired")]
    Expired,
    #[error("temporary rule expiry exceeds 365 days")]
    ExpiryTooLong,
    #[error("rule has no expiry")]
    MissingExpiry,
    #[error("permanent scope is not allowed by this proposal limit")]
    PermanentNotAllowed,
    #[error("rule expiry basis is inconsistent with its expiry")]
    InvalidExpiryBasis,
    #[error("rule text does not match its canonical scope")]
    InvalidRuleText,
    #[error("rule proposal origin is invalid")]
    InvalidOrigin,
    #[error("rule proposal setup group is invalid")]
    InvalidSetupGroup,
    #[error("rule scope widens {field}: attempted {attempted}, allowed {allowed}")]
    ScopeWidened {
        field: &'static str,
        attempted: String,
        allowed: String,
    },
}

impl RuleValidationError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::EmptyCapabilities => "empty_capabilities",
            Self::UnsupportedCapability(_) => "unsupported_capability",
            Self::DuplicateCapability(_) => "duplicate_capability",
            Self::EmptyDataClasses => "empty_data_classes",
            Self::UnsupportedDataClass(_) => "unsupported_data_class",
            Self::DuplicateDataClass(_) => "duplicate_data_class",
            Self::MissingMessageClass => "missing_message_class",
            Self::NonCanonicalDataClasses => "noncanonical_data_classes",
            Self::EmptyText => "empty_text",
            Self::TextTooLong => "text_too_long",
            Self::ControlCharacter => "control_character",
            Self::InvalidTimeWindow => "invalid_time_window",
            Self::Expired => "expired",
            Self::ExpiryTooLong => "expiry_too_long",
            Self::MissingExpiry => "missing_expiry",
            Self::PermanentNotAllowed => "permanent_not_allowed",
            Self::InvalidExpiryBasis => "invalid_expiry_basis",
            Self::InvalidRuleText => "invalid_rule_text",
            Self::InvalidOrigin => "invalid_origin",
            Self::InvalidSetupGroup => "invalid_setup_group",
            Self::ScopeWidened { .. } => "scope_widened",
        }
    }
}

/// A validated rule scope ready to be persisted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedRuleFields {
    pub capabilities: Vec<Capability>,
    pub data_classes: Vec<String>,
    pub constraints: RuleConstraints,
    pub expires_at_ms: Option<u64>,
    pub text: String,
}

fn nfkc_lower(text: &str) -> String {
    text.nfkc().collect::<String>().to_lowercase()
}

fn normalized_raw(text: &str) -> String {
    nfkc_lower(text)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn word_tokens(normalized_raw: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    for ch in normalized_raw.chars() {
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

fn phrase_tokens(phrase: &str) -> Vec<&str> {
    phrase.split_whitespace().collect()
}

fn contains_phrase(tokens: &[String], phrase: &str) -> bool {
    let needle = phrase_tokens(phrase);
    if needle.is_empty() || tokens.len() < needle.len() {
        return false;
    }
    tokens
        .windows(needle.len())
        .any(|window| window.iter().zip(&needle).all(|(a, b)| a == b))
}

fn is_negated_at(tokens: &[String], start: usize) -> bool {
    if start == 0 {
        return false;
    }
    let prev = tokens[start - 1].as_str();
    if matches!(prev, "never" | "not" | "dont" | "tidak" | "jangan") {
        return true;
    }
    if start >= 2 {
        let prev2 = tokens[start - 2].as_str();
        if matches!((prev2, prev), ("do", "not") | ("don", "t")) {
            return true;
        }
    }
    false
}

/// True when `phrase` occurs without a negation token immediately before it.
fn contains_positive_phrase(tokens: &[String], phrase: &str) -> bool {
    let needle = phrase_tokens(phrase);
    if needle.is_empty() || tokens.len() < needle.len() {
        return false;
    }
    tokens
        .windows(needle.len())
        .enumerate()
        .any(|(start, window)| {
            window.iter().zip(&needle).all(|(a, b)| a == b) && !is_negated_at(tokens, start)
        })
}

const ALLOW_CUES: &[&str] = &[
    "allow",
    "auto send",
    "automatically send",
    "auto reply",
    "izinkan",
    "bolehkan",
    "kirim otomatis",
    "balas otomatis",
];
const DENY_CUES: &[&str] = &[
    "deny",
    "block",
    "never allow",
    "never send",
    "do not send",
    "don t send",
    "refuse",
    "tolak",
    "blokir",
    "larang",
    "jangan kirim",
    "jangan izinkan",
];
const ASK_CUES: &[&str] = &[
    "ask me before",
    "ask before",
    "always ask",
    "require approval",
    "require my approval",
    "hold for approval",
    "tanya aku dulu",
    "tanya saya dulu",
    "selalu tanya",
    "minta persetujuan",
    "butuh persetujuan",
];

const UNSUPPORTED_SCOPE_WORDS: &[&str] = &[
    "calendar",
    "kalender",
    "memory",
    "memori",
    "space",
    "spaces",
    "ruang",
    "contact",
    "contacts",
    "kontak",
    "email",
    "surel",
    "location",
    "lokasi",
    "camera",
    "kamera",
    "microphone",
    "mikrofon",
    "password",
    "credential",
    "kredensial",
    "money",
    "payment",
    "pembayaran",
    "purchase",
    "beli",
];
const UNSUPPORTED_LITERAL_TOKENS: &[&str] = &[
    "file.share",
    "calendar.freebusy.read",
    "chat.read_history",
    "memory.read",
    "task.propose",
    "space.view",
    "space.use",
    "space.edit",
    "space.grant",
];
const WORKFLOW_CUES: &[&str] = &[
    "watch",
    "monitor",
    "every",
    "daily",
    "hourly",
    "weekly",
    "schedule",
    "scheduled",
    "recurring",
    "cron",
    "remind me",
    "follow up",
    "pantau",
    "setiap",
    "harian",
    "mingguan",
    "jadwal",
    "terjadwal",
    "berulang",
    "ingatkan",
    "tindak lanjut",
];
const SCHEDULE_CUES: &[&str] = &[
    "weekday",
    "weekdays",
    "weekend",
    "weekends",
    "between",
    "hari kerja",
    "akhir pekan",
];
const MESSAGE_CUES: &[&str] = &[
    "message",
    "messages",
    "text",
    "texts",
    "plain text",
    "chat",
    "reply",
    "replies",
    "pesan",
    "teks",
    "balasan",
    "obrolan",
];
const LINK_CUES: &[&str] = &["link", "links", "url", "urls", "tautan", "pranala"];
const FILE_CUES: &[&str] = &[
    "file",
    "files",
    "attachment",
    "attachments",
    "lampiran",
    "berkas",
];
const ALL_DATA_CUES: &[&str] = &[
    "anything",
    "everything",
    "any content",
    "all content",
    "apa saja",
    "semua konten",
    "semua isi",
];
const PERMANENT_CUES: &[&str] = &[
    "permanent",
    "permanently",
    "no expiry",
    "never expires",
    "never expire",
    "without expiry",
    "until i remove it",
    "until removed",
    "selamanya",
    "permanen",
    "tanpa kedaluwarsa",
    "tidak kedaluwarsa",
    "sampai saya hapus",
    "sampai aku hapus",
];
const RESIDUAL_EXPIRY_CUES: &[&str] = &["for", "until", "sampai", "hingga", "forever", "selama"];

fn duration_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\b(for|during|selama|untuk)\s+(\d{1,4})\s*(minutes?|mins?|menit|hours?|hrs?|jam|days?|hari|weeks?|minggu)\b",
        )
        .expect("duration regex is valid")
    })
}

fn unit_number_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b\d{1,4}\s*(minutes?|mins?|menit|hours?|hrs?|jam|days?|hari|weeks?|minggu)\b")
            .expect("unit regex is valid")
    })
}

fn absolute_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\b(until|sampai|hingga)\s+(\d{4})-(\d{2})-(\d{2})(?:t(\d{2}):(\d{2})(?::(\d{2}))?z)?\b",
        )
        .expect("absolute expiry regex is valid")
    })
}

fn unit_ms(unit: &str) -> Option<u64> {
    match unit {
        "minute" | "minutes" | "min" | "mins" | "menit" => Some(60_000),
        "hour" | "hours" | "hr" | "hrs" | "jam" => Some(3_600_000),
        "day" | "days" | "hari" => Some(86_400_000),
        "week" | "weeks" | "minggu" => Some(604_800_000),
        _ => None,
    }
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

/// Format Unix milliseconds as RFC 3339 UTC with millisecond precision.
pub fn format_utc_ms(ms: u64) -> String {
    let days = (ms / 86_400_000) as i64;
    let day_ms = ms % 86_400_000;
    let (year, month, day) = civil_from_days(days);
    let hour = day_ms / 3_600_000;
    let minute = (day_ms % 3_600_000) / 60_000;
    let second = (day_ms % 60_000) / 1000;
    let millis = day_ms % 1000;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

struct AbsoluteParts {
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    has_time: bool,
    match_end: usize,
}

fn absolute_matches(raw: &str) -> Vec<AbsoluteParts> {
    absolute_regex()
        .captures_iter(raw)
        .filter_map(|caps| {
            let year = caps.get(2)?.as_str().parse::<i64>().ok()?;
            let month = caps.get(3)?.as_str().parse::<u32>().ok()?;
            let day = caps.get(4)?.as_str().parse::<u32>().ok()?;
            let hour = caps
                .get(5)
                .and_then(|m| m.as_str().parse::<u32>().ok())
                .unwrap_or(0);
            let minute = caps
                .get(6)
                .and_then(|m| m.as_str().parse::<u32>().ok())
                .unwrap_or(0);
            let second = caps
                .get(7)
                .and_then(|m| m.as_str().parse::<u32>().ok())
                .unwrap_or(0);
            let has_time = caps.get(5).is_some();
            let match_end = caps.get(0)?.end();
            Some(AbsoluteParts {
                year,
                month,
                day,
                hour,
                minute,
                second,
                has_time,
                match_end,
            })
        })
        .collect()
}

fn absolute_expiry_ms(parts: &AbsoluteParts) -> Option<u64> {
    if !(1970..=9999).contains(&parts.year) || parts.month == 0 || parts.month > 12 {
        return None;
    }
    if parts.day == 0 || parts.day > days_in_month(parts.year, parts.month) {
        return None;
    }
    if parts.hour > 23 || parts.minute > 59 || parts.second > 59 {
        return None;
    }
    let mut days = days_from_civil(parts.year, i64::from(parts.month), i64::from(parts.day));
    if !parts.has_time {
        // Date-only expiry is valid through the end of that UTC day.
        days = days.checked_add(1)?;
    }
    let day_ms = i64::from(parts.hour) * 3_600_000
        + i64::from(parts.minute) * 60_000
        + i64::from(parts.second) * 1000;
    let total = days.checked_mul(86_400_000)?.checked_add(day_ms)?;
    u64::try_from(total).ok()
}

/// Canonical human/reviewer-facing rule text for a scope.
pub fn canonical_rule_text(effect: RuleEffect, data_classes: &[String]) -> String {
    let list = data_classes.join(", ");
    match effect {
        RuleEffect::Allow => {
            format!("Allow chat.send for data classes: {list} on this connection.")
        }
        RuleEffect::Deny => {
            format!("Deny chat.send for data classes: {list} on this connection.")
        }
        RuleEffect::Ask => {
            format!(
                "Require approval (ask) for chat.send with data classes: {list} on this connection."
            )
        }
    }
}

/// Parse a bounded natural-language rule request deterministically.
pub fn parse_rule_request(
    text: &str,
    now_ms: u64,
) -> Result<ParsedRuleRequest, RuleAuthoringError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(RuleAuthoringError::EmptyRequest);
    }
    if trimmed.chars().count() > MAX_RULE_REQUEST_CHARS {
        return Err(RuleAuthoringError::RequestTooLong);
    }
    if trimmed.chars().any(char::is_control) {
        return Err(RuleAuthoringError::ControlCharacter);
    }

    let raw = normalized_raw(trimmed);
    let tokens = word_tokens(&raw);

    // Literal capability tokens are never valid rule scopes in NL authoring.
    for literal in UNSUPPORTED_LITERAL_TOKENS {
        if raw.contains(literal) {
            return Err(RuleAuthoringError::UnsupportedScope);
        }
    }
    if UNSUPPORTED_SCOPE_WORDS
        .iter()
        .any(|cue| contains_phrase(&tokens, cue))
    {
        return Err(RuleAuthoringError::UnsupportedScope);
    }
    if WORKFLOW_CUES
        .iter()
        .any(|cue| contains_phrase(&tokens, cue))
    {
        return Err(RuleAuthoringError::UnsupportedWorkflow);
    }
    if SCHEDULE_CUES
        .iter()
        .any(|cue| contains_phrase(&tokens, cue))
    {
        return Err(RuleAuthoringError::UnsupportedSchedule);
    }

    let allow = ALLOW_CUES
        .iter()
        .any(|cue| contains_positive_phrase(&tokens, cue));
    let deny = DENY_CUES.iter().any(|cue| contains_phrase(&tokens, cue));
    let ask = ASK_CUES.iter().any(|cue| contains_phrase(&tokens, cue));
    let effect_count = usize::from(allow) + usize::from(deny) + usize::from(ask);
    if effect_count == 0 {
        return Err(RuleAuthoringError::MissingEffect);
    }
    if effect_count > 1 {
        return Err(RuleAuthoringError::AmbiguousEffect);
    }
    let effect = if allow {
        RuleEffect::Allow
    } else if deny {
        RuleEffect::Deny
    } else {
        RuleEffect::Ask
    };

    let all_classes = ALL_DATA_CUES
        .iter()
        .any(|cue| contains_phrase(&tokens, cue));
    let mut want_message =
        all_classes || MESSAGE_CUES.iter().any(|cue| contains_phrase(&tokens, cue));
    let want_link = all_classes || LINK_CUES.iter().any(|cue| contains_phrase(&tokens, cue));
    let want_file = all_classes || FILE_CUES.iter().any(|cue| contains_phrase(&tokens, cue));
    if want_link || want_file {
        want_message = true;
    }
    if !(want_message || want_link || want_file) {
        return Err(RuleAuthoringError::MissingDataClasses);
    }
    let mut data_classes = Vec::new();
    if want_message {
        data_classes.push("message".to_string());
    }
    if want_link {
        data_classes.push("link".to_string());
    }
    if want_file {
        data_classes.push("file".to_string());
    }

    let permanent = PERMANENT_CUES
        .iter()
        .any(|cue| contains_phrase(&tokens, cue));
    let duration_matches: Vec<(u64, &str, usize)> = duration_regex()
        .captures_iter(&raw)
        .filter_map(|caps| {
            let n = caps.get(2)?.as_str().parse::<u64>().ok()?;
            let unit = caps.get(3)?.as_str();
            let match_end = caps.get(0)?.end();
            Some((n, unit, match_end))
        })
        .collect();
    let unit_number_matches = unit_number_regex().find_iter(&raw).count();
    let absolute_matches = absolute_matches(&raw);

    let form_count = usize::from(permanent) + duration_matches.len() + absolute_matches.len();
    if form_count > 1 {
        return Err(RuleAuthoringError::ConflictingExpiry);
    }
    if unit_number_matches > duration_matches.len() {
        return Err(RuleAuthoringError::ConflictingExpiry);
    }
    // Expiry must be the final clause of the deterministic grammar; trailing
    // time/junk (e.g. "until 2026-12-28 23:59") fails closed rather than being
    // silently approximated to a shorter phrase.
    if let Some((_, _, match_end)) = duration_matches.first()
        && !raw[*match_end..].trim().is_empty()
    {
        return Err(RuleAuthoringError::UnsupportedExpiry);
    }
    if let Some(parts) = absolute_matches.first()
        && !raw[parts.match_end..].trim().is_empty()
    {
        return Err(RuleAuthoringError::UnsupportedExpiry);
    }

    let (expires_at_ms, expiry_basis) = if permanent {
        (None, ExpiryBasis::Permanent)
    } else if let Some((count, unit, _)) = duration_matches.first() {
        let unit = *unit;
        let count = *count;
        let multiplier = unit_ms(unit).ok_or(RuleAuthoringError::InvalidExpiry)?;
        let delta = count
            .checked_mul(multiplier)
            .ok_or(RuleAuthoringError::ExpiryTooLong)?;
        if delta < MIN_RULE_TTL_MS {
            return Err(RuleAuthoringError::ExpiryTooShort);
        }
        if delta > MAX_RULE_TTL_MS {
            return Err(RuleAuthoringError::ExpiryTooLong);
        }
        let expiry = now_ms
            .checked_add(delta)
            .ok_or(RuleAuthoringError::ExpiryTooLong)?;
        (Some(expiry), ExpiryBasis::Explicit)
    } else if let Some(parts) = absolute_matches.first() {
        let expiry = absolute_expiry_ms(parts).ok_or(RuleAuthoringError::InvalidExpiry)?;
        if expiry <= now_ms {
            return Err(RuleAuthoringError::AlreadyExpired);
        }
        let span = expiry - now_ms;
        if span < MIN_RULE_TTL_MS {
            return Err(RuleAuthoringError::ExpiryTooShort);
        }
        if span > MAX_RULE_TTL_MS {
            return Err(RuleAuthoringError::ExpiryTooLong);
        }
        (Some(expiry), ExpiryBasis::Explicit)
    } else {
        if RESIDUAL_EXPIRY_CUES
            .iter()
            .any(|cue| contains_phrase(&tokens, cue))
        {
            return Err(RuleAuthoringError::UnsupportedExpiry);
        }
        let expiry = now_ms
            .checked_add(DEFAULT_RULE_TTL_MS)
            .ok_or(RuleAuthoringError::ExpiryTooLong)?;
        (Some(expiry), ExpiryBasis::Default24h)
    };

    Ok(ParsedRuleRequest {
        effect,
        capabilities: RULE_CAPABILITIES.to_vec(),
        data_classes: data_classes.clone(),
        constraints: RuleConstraints::default(),
        expires_at_ms,
        expiry_basis,
        rule_text: canonical_rule_text(effect, &data_classes),
    })
}

/// Canonicalize CLI-provided data-class input: trim/lowercase, deduplicate,
/// reject unknown classes, add `message` when link/file is present, and sort.
pub fn normalize_supported_data_classes(
    input: &[String],
) -> Result<Vec<String>, RuleValidationError> {
    if input.is_empty() {
        return Err(RuleValidationError::EmptyDataClasses);
    }
    let mut requested = [false; 3];
    for raw in input {
        let class = raw.trim().to_lowercase();
        if class.is_empty() {
            continue;
        }
        match class.as_str() {
            "message" => requested[0] = true,
            "link" => requested[1] = true,
            "file" => requested[2] = true,
            other => {
                return Err(RuleValidationError::UnsupportedDataClass(other.to_string()));
            }
        }
    }
    if !requested.iter().any(|v| *v) {
        return Err(RuleValidationError::EmptyDataClasses);
    }
    if requested[1] || requested[2] {
        requested[0] = true;
    }
    Ok(RULE_DATA_CLASSES
        .iter()
        .zip(requested)
        .filter(|(_, chosen)| *chosen)
        .map(|(class, _)| (*class).to_string())
        .collect())
}

fn class_rank(class: &str) -> Option<usize> {
    RULE_DATA_CLASSES.iter().position(|known| *known == class)
}

/// Deterministically validate a structured rule scope.
pub fn validate_rule_fields(
    capabilities: &[Capability],
    data_classes: &[String],
    constraints: &RuleConstraints,
    expires_at_ms: Option<u64>,
    text: &str,
    now_ms: u64,
) -> Result<ValidatedRuleFields, RuleValidationError> {
    if capabilities.is_empty() {
        return Err(RuleValidationError::EmptyCapabilities);
    }
    let mut seen_caps = Vec::with_capacity(capabilities.len());
    for capability in capabilities {
        if seen_caps.contains(capability) {
            return Err(RuleValidationError::DuplicateCapability(
                capability.as_str().to_string(),
            ));
        }
        if !RULE_CAPABILITIES.contains(capability) {
            return Err(RuleValidationError::UnsupportedCapability(
                capability.as_str().to_string(),
            ));
        }
        seen_caps.push(*capability);
    }

    if data_classes.is_empty() {
        return Err(RuleValidationError::EmptyDataClasses);
    }
    let mut seen_classes: Vec<&str> = Vec::with_capacity(data_classes.len());
    for class in data_classes {
        if seen_classes.contains(&class.as_str()) {
            return Err(RuleValidationError::DuplicateDataClass(class.clone()));
        }
        if class_rank(class).is_none() {
            return Err(RuleValidationError::UnsupportedDataClass(class.clone()));
        }
        seen_classes.push(class.as_str());
    }
    if !seen_classes.contains(&"message") {
        return Err(RuleValidationError::MissingMessageClass);
    }
    let ranks: Vec<usize> = seen_classes
        .iter()
        .filter_map(|class| class_rank(class))
        .collect();
    if !ranks.windows(2).all(|pair| pair[0] < pair[1]) {
        return Err(RuleValidationError::NonCanonicalDataClasses);
    }

    let trimmed_text = text.trim();
    if trimmed_text.is_empty() {
        return Err(RuleValidationError::EmptyText);
    }
    if trimmed_text.chars().count() > MAX_RULE_TEXT_CHARS {
        return Err(RuleValidationError::TextTooLong);
    }
    if trimmed_text.chars().any(char::is_control) {
        return Err(RuleValidationError::ControlCharacter);
    }

    let effective_end = match (constraints.time_window_end_ms, expires_at_ms) {
        (Some(window_end), Some(expiry)) => Some(window_end.min(expiry)),
        (Some(window_end), None) => Some(window_end),
        (None, Some(expiry)) => Some(expiry),
        (None, None) => None,
    };
    if let (Some(start), Some(end)) = (constraints.time_window_start_ms, effective_end)
        && start >= end
    {
        return Err(RuleValidationError::InvalidTimeWindow);
    }
    if constraints
        .time_window_end_ms
        .is_some_and(|window_end| window_end <= now_ms)
    {
        return Err(RuleValidationError::Expired);
    }
    if let Some(expiry) = expires_at_ms {
        if expiry <= now_ms {
            return Err(RuleValidationError::Expired);
        }
        if expiry - now_ms > MAX_RULE_TTL_MS {
            return Err(RuleValidationError::ExpiryTooLong);
        }
    }

    Ok(ValidatedRuleFields {
        capabilities: capabilities.to_vec(),
        data_classes: data_classes.to_vec(),
        constraints: constraints.clone(),
        expires_at_ms,
        text: trimmed_text.to_string(),
    })
}
