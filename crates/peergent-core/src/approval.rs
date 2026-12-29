use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{capability::Capability, envelope::Part, error::CoreError};

/// A proposed outbound draft presented to the safety pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Draft {
    pub parts: Vec<Part>,
    pub capability: Capability,
    pub data_classes: Vec<String>,
}

impl Draft {
    /// Construct a draft.
    pub fn new(parts: Vec<Part>, capability: Capability, data_classes: Vec<String>) -> Self {
        Self {
            parts,
            capability,
            data_classes,
        }
    }

    /// Construct a canonical chat-send draft, deriving data classes from parts.
    pub fn chat_send(parts: Vec<Part>) -> Self {
        let data_classes = crate::submission::derive_data_classes(&parts);
        Self::new(parts, Capability::ChatSend, data_classes)
    }
}

#[derive(Serialize)]
struct DraftHashPayload<'a> {
    v: u8,
    relationship_id: &'a str,
    capability: &'a str,
    data_classes: &'a [String],
    parts: &'a [Part],
}

/// Canonical SHA-256 hash of a draft bound to a relationship.
///
/// Data classes are sorted so logically identical drafts hash identically.
/// Returns `sha256:<hex>`.
pub fn draft_hash(relationship_id: &str, draft: &Draft) -> String {
    let mut classes = draft.data_classes.clone();
    classes.sort();
    classes.dedup();
    let payload = DraftHashPayload {
        v: 1,
        relationship_id,
        capability: draft.capability.as_str(),
        data_classes: &classes,
        parts: &draft.parts,
    };
    let bytes = serde_json::to_vec(&payload).unwrap_or_else(|_| Vec::new());
    let digest = Sha256::digest(&bytes);
    format!("sha256:{}", hex::encode(digest))
}

/// Approval state for a held draft.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    /// Transient claim while a human resolution is being delivered (crash-recovered to pending).
    Sending,
    Approved,
    Denied,
    /// Explicit human discard of the held draft; terminal, never delivered.
    Dropped,
}

/// A held outbound draft awaiting human resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    pub id: String,
    pub relationship_id: String,
    pub peer_agent_id: String,
    pub draft_hash: String,
    pub draft: Draft,
    pub trigger: String,
    pub status: ApprovalStatus,
    #[serde(default)]
    pub reason: Option<String>,
    pub created_at_ms: u64,
    #[serde(default)]
    pub resolved_at_ms: Option<u64>,
}

impl Approval {
    /// Verify that the stored draft still hashes to `draft_hash`.
    pub fn verify_integrity(&self) -> Result<(), CoreError> {
        let current = draft_hash(&self.relationship_id, &self.draft);
        if current == self.draft_hash {
            Ok(())
        } else {
            Err(CoreError::Verdict(
                "approval draft hash mismatch: held draft was modified".to_string(),
            ))
        }
    }
}
