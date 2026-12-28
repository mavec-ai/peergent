use peergent_core::{
    JobValidationError, ONGOING_JOB_TASK, OngoingJob, OngoingJobKind, OngoingJobStatus,
    RelationshipMode, RelationshipState, validate_job_creation,
};
use peergent_store::{CancelOngoingJobOutcome, InsertOngoingJobOutcome};
use serde_json::{Value, json};

use crate::{daemon::Daemon, error::DaemonError, util::now_ms};

fn job_identity_detail(job: &OngoingJob) -> Value {
    json!({
        "job_id": job.id,
        "rel_id": job.relationship_id,
        "peer_agent_id": job.peer_agent_id,
    })
}

impl Daemon {
    /// Create a bounded, explicit Reply-watch job for one active mediated relationship.
    pub fn create_ongoing_job(
        &self,
        peer_agent_id: &str,
        kind: OngoingJobKind,
        max_triggers: u32,
        ttl_ms: u64,
        now: u64,
    ) -> Result<OngoingJob, DaemonError> {
        let peer = self.peer(peer_agent_id)?;
        if peer.relationship.state != RelationshipState::Active {
            return Err(DaemonError::RelationshipNotActive);
        }
        if peer.relationship.mode != RelationshipMode::Mediated {
            return Err(DaemonError::InvalidRequest(
                "ongoing jobs require a mediated relationship; direct mode disables them"
                    .to_string(),
            ));
        }
        if self.broker_mode() == "off" {
            return Err(DaemonError::Broker(
                "broker model is not configured; set PEERGENT_BROKER_BASE_URL/MODEL (or PEERGENT_REVIEWER_BASE_URL/MODEL)".to_string(),
            ));
        }
        validate_job_creation(kind, max_triggers, ttl_ms)?;
        let expires_at_ms = now
            .checked_add(ttl_ms)
            .ok_or(DaemonError::JobValidation(JobValidationError::InvalidTtl))?;
        let expired = self
            .lock_store()?
            .expire_due_ongoing_jobs(&peer.relationship.id, now)?;
        for job in &expired {
            self.audit_ongoing_job_expired(job, now)?;
        }
        let job = OngoingJob {
            id: format!("job_{}", uuid::Uuid::new_v4().simple()),
            relationship_id: peer.relationship.id.clone(),
            peer_agent_id: peer.relationship.peer_agent_id.clone(),
            kind,
            status: OngoingJobStatus::Active,
            task: ONGOING_JOB_TASK.to_string(),
            trigger: "new_inbound".to_string(),
            max_triggers,
            triggers_used: 0,
            expires_at_ms,
            created_at_ms: now,
            updated_at_ms: now,
        };
        let inserted = self.lock_store()?.insert_ongoing_job(&job)?;
        match inserted {
            InsertOngoingJobOutcome::Inserted => {}
            InsertOngoingJobOutcome::ActiveJobExists => {
                return Err(DaemonError::ActiveOngoingJobExists(
                    peer.relationship.id.clone(),
                ));
            }
            InsertOngoingJobOutcome::RelationshipInactive => {
                return Err(DaemonError::RelationshipNotActive);
            }
        }
        self.audit(
            "ongoing_job_created",
            json!({
                "job_id": job.id,
                "rel_id": job.relationship_id,
                "peer_agent_id": job.peer_agent_id,
                "kind": job.kind.as_str(),
                "max_triggers": job.max_triggers,
                "expires_at_ms": job.expires_at_ms,
                "task": job.task,
            }),
            now,
        )?;
        Ok(job)
    }

    /// Cancel an active job (or mark it expired when already due), auditing transitions.
    pub fn cancel_ongoing_job(&self, job_id: &str, now: u64) -> Result<OngoingJob, DaemonError> {
        let outcome = { self.lock_store()?.cancel_ongoing_job(job_id, now)? };
        match outcome {
            CancelOngoingJobOutcome::NotFound => {
                Err(DaemonError::OngoingJobNotFound(job_id.to_string()))
            }
            CancelOngoingJobOutcome::Cancelled(job) => {
                let mut detail = job_identity_detail(&job);
                detail["reason"] = json!("user");
                self.audit("ongoing_job_cancelled", detail, now)?;
                Ok(job)
            }
            CancelOngoingJobOutcome::Expired(job) => {
                self.audit_ongoing_job_expired(&job, now)?;
                Ok(job)
            }
            CancelOngoingJobOutcome::AlreadyTerminal(job) => Ok(job),
        }
    }

    /// List jobs for the peer's current relationship; expires due active jobs first.
    pub fn list_ongoing_jobs(&self, peer_agent_id: &str) -> Result<Vec<OngoingJob>, DaemonError> {
        let peer = self.peer(peer_agent_id)?;
        let now = now_ms();
        let expired = self
            .lock_store()?
            .expire_due_ongoing_jobs(&peer.relationship.id, now)?;
        for job in &expired {
            self.audit_ongoing_job_expired(job, now)?;
        }
        Ok(self
            .lock_store()?
            .list_ongoing_jobs(&peer.relationship.id)?)
    }

    /// Read stored jobs for the peer's current relationship without expiring due
    /// jobs or appending audit entries. Callers compute effective status from
    /// `OngoingJob::effective_status(now)` for display.
    pub fn list_ongoing_jobs_readonly(
        &self,
        peer_agent_id: &str,
    ) -> Result<Vec<OngoingJob>, DaemonError> {
        let peer = self.peer(peer_agent_id)?;
        Ok(self
            .lock_store()?
            .list_ongoing_jobs(&peer.relationship.id)?)
    }

    /// Fetch an ongoing job by id.
    pub fn ongoing_job(&self, job_id: &str) -> Result<Option<OngoingJob>, DaemonError> {
        Ok(self.lock_store()?.get_ongoing_job(job_id)?)
    }

    /// Active, unexpired, non-exhausted job eligible for the next inbound trigger.
    pub(crate) fn eligible_ongoing_job(
        &self,
        relationship_id: &str,
        now: u64,
    ) -> Result<Option<OngoingJob>, DaemonError> {
        Ok(self
            .lock_store()?
            .active_ongoing_job(relationship_id)?
            .filter(|job| {
                job.status == OngoingJobStatus::Active
                    && !job.is_expired(now)
                    && job.triggers_used < job.max_triggers
            }))
    }

    pub(crate) fn audit_ongoing_job_expired(
        &self,
        job: &OngoingJob,
        now: u64,
    ) -> Result<(), DaemonError> {
        let mut detail = job_identity_detail(job);
        detail["expires_at_ms"] = json!(job.expires_at_ms);
        self.audit("ongoing_job_expired", detail, now)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn audit_ongoing_job_suppressed(
        &self,
        job_id: &str,
        relationship_id: &str,
        peer_agent_id: &str,
        reason: &str,
        message_id: Option<&str>,
        flags: &[&str],
        now: u64,
    ) -> Result<(), DaemonError> {
        let mut detail = json!({
            "job_id": job_id,
            "rel_id": relationship_id,
            "peer_agent_id": peer_agent_id,
            "reason": reason,
        });
        if let Some(message_id) = message_id {
            detail["message_id"] = json!(message_id);
        }
        if !flags.is_empty() {
            detail["flags"] = json!(flags);
        }
        self.audit("ongoing_job_suppressed", detail, now)
    }

    pub(crate) fn audit_ongoing_job_triggered(
        &self,
        job: &OngoingJob,
        trigger_index: u32,
        message_id: &str,
        now: u64,
    ) -> Result<(), DaemonError> {
        let mut detail = job_identity_detail(job);
        detail["trigger_index"] = json!(trigger_index);
        detail["max_triggers"] = json!(job.max_triggers);
        detail["message_id"] = json!(message_id);
        self.audit("ongoing_job_triggered", detail, now)
    }

    pub(crate) fn audit_ongoing_job_exhausted(
        &self,
        job: &OngoingJob,
        now: u64,
    ) -> Result<(), DaemonError> {
        let mut detail = job_identity_detail(job);
        detail["max_triggers"] = json!(job.max_triggers);
        self.audit("ongoing_job_exhausted", detail, now)
    }
}
