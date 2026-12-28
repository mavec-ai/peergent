use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum broker triggers allowed for one ongoing job.
pub const MAX_JOB_TRIGGERS: u32 = 10;
/// Minimum lifetime of an ongoing job (1 minute).
pub const MIN_JOB_TTL_MS: u64 = 60_000;
/// Maximum lifetime of an ongoing job (7 days).
pub const MAX_JOB_TTL_MS: u64 = 7 * 24 * 3_600_000;
/// Fixed broker task for Reply-watch jobs. User input never changes this text.
pub const ONGOING_JOB_TASK: &str = "Draft a concise, helpful reply to the peer's latest message. Do not claim anything is approved. If no useful reply is possible, choose no_reply.";

/// The only supported ongoing workflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OngoingJobKind {
    ReplyWatch,
}

impl OngoingJobKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReplyWatch => "reply_watch",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "reply_watch" => Some(Self::ReplyWatch),
            _ => None,
        }
    }
}

impl std::fmt::Display for OngoingJobKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lifecycle of an ongoing job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OngoingJobStatus {
    Active,
    Cancelled,
    Exhausted,
    Expired,
}

impl OngoingJobStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Cancelled => "cancelled",
            Self::Exhausted => "exhausted",
            Self::Expired => "expired",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "active" => Some(Self::Active),
            "cancelled" => Some(Self::Cancelled),
            "exhausted" => Some(Self::Exhausted),
            "expired" => Some(Self::Expired),
            _ => None,
        }
    }
}

impl std::fmt::Display for OngoingJobStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Stable validation failures for bounded job definitions.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum JobValidationError {
    #[error("ongoing job kind is not supported")]
    InvalidKind,
    #[error("ongoing job trigger must be new_inbound")]
    InvalidTrigger,
    #[error("ongoing job task must be the fixed built-in Reply-watch task")]
    InvalidTask,
    #[error(
        "ongoing job triggers must be within 1..={MAX_JOB_TRIGGERS} and used must not exceed max"
    )]
    InvalidTriggers,
    #[error("ongoing job lifetime must be within {MIN_JOB_TTL_MS}..={MAX_JOB_TTL_MS} ms")]
    InvalidTtl,
}

impl JobValidationError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidKind => "invalid_kind",
            Self::InvalidTrigger => "invalid_trigger",
            Self::InvalidTask => "invalid_task",
            Self::InvalidTriggers => "invalid_triggers",
            Self::InvalidTtl => "invalid_ttl",
        }
    }
}

/// A persisted bounded Reply-watch job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OngoingJob {
    pub id: String,
    pub relationship_id: String,
    pub peer_agent_id: String,
    pub kind: OngoingJobKind,
    pub status: OngoingJobStatus,
    pub task: String,
    pub trigger: String,
    pub max_triggers: u32,
    pub triggers_used: u32,
    pub expires_at_ms: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

impl OngoingJob {
    /// Expiry is exclusive: the job is expired at/after `expires_at_ms`.
    pub fn is_expired(&self, now_ms: u64) -> bool {
        now_ms >= self.expires_at_ms
    }

    /// Stored terminal status wins; an active job past expiry reports `Expired`.
    pub fn effective_status(&self, now_ms: u64) -> OngoingJobStatus {
        if self.status == OngoingJobStatus::Active && self.is_expired(now_ms) {
            OngoingJobStatus::Expired
        } else {
            self.status
        }
    }

    /// Validate structural and bound invariants of a job definition.
    pub fn validate(&self) -> Result<(), JobValidationError> {
        match self.kind {
            OngoingJobKind::ReplyWatch => {}
        }
        if self.trigger != "new_inbound" {
            return Err(JobValidationError::InvalidTrigger);
        }
        if self.task != ONGOING_JOB_TASK {
            return Err(JobValidationError::InvalidTask);
        }
        if self.max_triggers == 0
            || self.max_triggers > MAX_JOB_TRIGGERS
            || self.triggers_used > self.max_triggers
        {
            return Err(JobValidationError::InvalidTriggers);
        }
        let ttl = self.expires_at_ms.saturating_sub(self.created_at_ms);
        if self.expires_at_ms <= self.created_at_ms
            || !(MIN_JOB_TTL_MS..=MAX_JOB_TTL_MS).contains(&ttl)
        {
            return Err(JobValidationError::InvalidTtl);
        }
        Ok(())
    }
}

/// Validate user-supplied creation bounds before any job row exists.
pub fn validate_job_creation(
    kind: OngoingJobKind,
    max_triggers: u32,
    ttl_ms: u64,
) -> Result<(), JobValidationError> {
    match kind {
        OngoingJobKind::ReplyWatch => {}
    }
    if !(1..=MAX_JOB_TRIGGERS).contains(&max_triggers) {
        return Err(JobValidationError::InvalidTriggers);
    }
    if !(MIN_JOB_TTL_MS..=MAX_JOB_TTL_MS).contains(&ttl_ms) {
        return Err(JobValidationError::InvalidTtl);
    }
    Ok(())
}

/// Preview of a job about to be created (or shown in dry-run).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobPreview {
    pub kind: OngoingJobKind,
    pub max_triggers: u32,
    pub expires_at_ms: u64,
    pub task: String,
    pub trigger: String,
}

impl JobPreview {
    pub fn new(kind: OngoingJobKind, max_triggers: u32, expires_at_ms: u64) -> Self {
        Self {
            kind,
            max_triggers,
            expires_at_ms,
            task: ONGOING_JOB_TASK.to_string(),
            trigger: "new_inbound".to_string(),
        }
    }
}
