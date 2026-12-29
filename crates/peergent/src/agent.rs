#![forbid(unsafe_code)]
//! Restricted daemon facade for the MCP host-agent surface.
//!
//! `AgentHandle` wraps a `Daemon` privately and exposes only the methods and
//! content-free metadata DTOs the MCP server is allowed to see: status/peer
//! metadata, pending approval metadata (no draft parts or free-text reason),
//! host-agent draft submission, and audit verification. It has no approval,
//! local-send, rule, mode, revoke, identity, or raw-peer accessors, so MCP
//! code cannot accidentally call a human-only method even though it runs in
//! the daemon's address space (the OS-level same-UID boundary remains a
//! documented residual).

use peergent_core::{EndpointDescriptor, Part, RelationshipState};
use peergent_store::{PostboxOutboxCounts, StoredRelationship};
use serde::Serialize;

use crate::{
    daemon::{Daemon, SubmitOutcome, relationship_key_state},
    error::DaemonError,
};

/// MCP-safe peer metadata (no ignored mode fields, no raw messages).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AgentPeer {
    pub agent_id: String,
    pub display_name: String,
    pub relationship_id: String,
    pub state: String,
    pub preset: String,
    pub key_state: String,
    pub legacy_v2: bool,
    pub peer_key_generation: u32,
    pub endpoints: Vec<EndpointDescriptor>,
    pub listen_addr: Option<String>,
}

/// MCP-safe pending-approval metadata. Deliberately contains no draft parts,
/// no reviewer/hold prose, and no free-text reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AgentPendingApproval {
    pub approval_id: String,
    pub peer: String,
    pub relationship_id: String,
    pub draft_hash: String,
    pub trigger: String,
    pub status: String,
    pub created_at_ms: u64,
    pub capability: String,
    pub data_classes: Vec<String>,
}

/// Cloneable restricted handle for the MCP surface.
#[derive(Clone)]
pub struct AgentHandle {
    daemon: Daemon,
}

impl AgentHandle {
    /// Wrap a daemon for the restricted host-agent surface.
    pub fn new(daemon: Daemon) -> Self {
        Self { daemon }
    }

    /// Local agent id.
    pub fn agent_id(&self) -> &str {
        self.daemon.agent_id()
    }

    /// Local display name.
    pub fn display_name(&self) -> &str {
        self.daemon.display_name()
    }

    /// Active identity key generation.
    pub fn key_generation(&self) -> u32 {
        self.daemon.key_generation()
    }

    /// MCP-safe peer metadata.
    pub fn list_peers(&self) -> Result<Vec<AgentPeer>, DaemonError> {
        Ok(self.daemon.list_peers()?.iter().map(agent_peer).collect())
    }

    /// MCP-safe pending-approval metadata for live relationships only.
    pub fn pending_approvals(&self) -> Result<Vec<AgentPendingApproval>, DaemonError> {
        let peers = self.daemon.list_peers()?;
        let live_ids: std::collections::HashSet<&str> = peers
            .iter()
            .filter(|peer| {
                matches!(
                    peer.relationship.state,
                    RelationshipState::Active | RelationshipState::Paused
                )
            })
            .map(|peer| peer.relationship.id.as_str())
            .collect();
        Ok(self
            .daemon
            .pending_approvals()?
            .into_iter()
            .filter(|approval| live_ids.contains(approval.relationship_id.as_str()))
            .map(|approval| AgentPendingApproval {
                approval_id: approval.id,
                peer: approval.peer_agent_id,
                relationship_id: approval.relationship_id,
                draft_hash: approval.draft_hash,
                trigger: closed_trigger(&approval.trigger).to_string(),
                status: "pending".to_string(),
                created_at_ms: approval.created_at_ms,
                capability: approval.draft.capability.as_str().to_string(),
                data_classes: approval.draft.data_classes,
            })
            .collect())
    }

    /// Whether Postbox queueing/fetching is configured.
    pub fn postbox_enabled(&self) -> bool {
        self.daemon.postbox_enabled()
    }

    /// Pending/deposited Postbox outbox counts (metadata only).
    pub fn postbox_outbox_counts(&self) -> Result<PostboxOutboxCounts, DaemonError> {
        self.daemon.postbox_outbox_counts()
    }

    /// Whether tightening reviewer triage is configured.
    pub fn has_reviewer(&self) -> bool {
        self.daemon.has_reviewer()
    }

    /// Broker mode label (`off|manual|auto`).
    pub fn broker_mode(&self) -> &'static str {
        self.daemon.broker_mode()
    }

    /// Configured ACP agent label, if any.
    pub fn acp_agent(&self) -> Option<&str> {
        self.daemon.acp_agent()
    }

    /// Submit a host-agent draft. Always holds or denies free text; never sends.
    pub async fn submit_host_agent_draft(
        &self,
        peer_agent_id: &str,
        parts: Vec<Part>,
        idempotency_key: Option<&str>,
        now: u64,
    ) -> Result<SubmitOutcome, DaemonError> {
        self.daemon
            .submit_host_agent_draft(peer_agent_id, parts, idempotency_key, now)
            .await
    }

    /// Number of audit entries after verifying the local hash chain.
    pub fn audit_verify(&self) -> Result<u64, DaemonError> {
        self.daemon.audit_verify()
    }
}

fn agent_peer(peer: &StoredRelationship) -> AgentPeer {
    let key_state = relationship_key_state(peer);
    AgentPeer {
        agent_id: peer.relationship.peer_agent_id.clone(),
        display_name: peer.relationship.peer_display_name.clone(),
        relationship_id: peer.relationship.id.clone(),
        state: peer.relationship.state.as_str().to_string(),
        preset: peer.relationship.preset.as_str().to_string(),
        key_state: key_state.to_string(),
        legacy_v2: key_state == "legacy_v2",
        peer_key_generation: peer.peer_key_generation,
        endpoints: peer.peer_endpoints.clone(),
        listen_addr: peer.primary_tcp_addr().map(str::to_string),
    }
}

fn closed_trigger(trigger: &str) -> &'static str {
    match trigger {
        "flagged_inbound" => "flagged_inbound",
        "human_approval_required" => "human_approval_required",
        "reviewer_ask" => "reviewer_ask",
        "reviewer_error" => "reviewer_error",
        _ => "human_approval_required",
    }
}
