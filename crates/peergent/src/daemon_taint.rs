//! Phase 4 centralized taint/turn fact loading.
//!
//! All daemon paths (broker, auto-draft, MCP/ACP/free-text submissions, connector
//! queries) derive persisted flags + durable latch + turn-correlated sensitive
//! reads through these helpers so policy labels cannot drift. Store transaction
//! fences remain authoritative for reserve/queue/drain/consume mutations.

use peergent_core::InboundFlag;
use peergent_store::RelationshipFlagLatch;

use crate::{daemon::Daemon, error::DaemonError};

#[derive(Debug, Clone)]
pub(crate) struct TurnTaintSnapshot {
    /// Whether the supplied pinned turn is still the latest inbound turn.
    pub(crate) turn_current: bool,
    /// Persisted latest flags unioned with caller/current assessment flags.
    pub(crate) flags: Vec<InboundFlag>,
    /// Durable conversation taint latch, if set.
    pub(crate) latch: Option<RelationshipFlagLatch>,
}

impl Daemon {
    /// Load a consistent-as-possible read-only snapshot for `pinned_turn_id`
    /// (rowid-ordered latest inbound, stored flags ∪ assessment flags, durable
    /// latch, and completed sensitive read for the pinned turn). Mutating
    /// store fences re-check these facts inside their own transactions.
    pub(crate) fn load_turn_taint(
        &self,
        relationship_id: &str,
        pinned_turn_id: Option<&str>,
        extra_flags: &[InboundFlag],
    ) -> Result<TurnTaintSnapshot, DaemonError> {
        let store = self.lock_store()?;
        let state = store.latest_inbound_state(relationship_id)?;
        let latest_turn_id = state.as_ref().map(|state| state.message_id.clone());
        let mut flags = state.map(|state| state.flags).unwrap_or_default();
        for flag in extra_flags {
            if !flags.contains(flag) {
                flags.push(*flag);
            }
        }
        let latch = store.relationship_flag_latch(relationship_id)?;
        let turn_current = match pinned_turn_id {
            Some(turn) => latest_turn_id.as_deref() == Some(turn),
            None => latest_turn_id.is_none(),
        };
        Ok(TurnTaintSnapshot {
            turn_current,
            flags,
            latch,
        })
    }

    /// Load latest persisted inbound flags (∪ caller flags) + durable latch for
    /// free-text submissions and auto-draft suppression (no turn pin).
    pub(crate) fn load_conversation_taint(
        &self,
        relationship_id: &str,
        extra_flags: &[InboundFlag],
    ) -> Result<(Vec<InboundFlag>, bool), DaemonError> {
        let store = self.lock_store()?;
        let mut flags = store.latest_inbound_flags(relationship_id)?;
        for flag in extra_flags {
            if !flags.contains(flag) {
                flags.push(*flag);
            }
        }
        let tainted = store.relationship_flag_latch(relationship_id)?.is_some();
        Ok((flags, tainted))
    }
}
