use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};

use crate::{capability::Capability, error::CoreError};

const RESTRICTED_CAPABILITIES: &[Capability] = &[Capability::ChatSend, Capability::ChatReadHistory];

const COLLABORATOR_CAPABILITIES: &[Capability] = &[
    Capability::ChatSend,
    Capability::ChatReadHistory,
    Capability::FileShare,
    Capability::CalendarFreebusyRead,
];

const TRUSTED_CAPABILITIES: &[Capability] = &[
    Capability::ChatSend,
    Capability::ChatReadHistory,
    Capability::FileShare,
    Capability::CalendarFreebusyRead,
    Capability::MemoryRead,
    Capability::TaskPropose,
    Capability::SpaceView,
    Capability::SpaceUse,
    Capability::SpaceEdit,
    Capability::SpaceGrant,
];

/// Trust presets are additive ladders: restricted < collaborator < trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustPreset {
    #[default]
    Restricted,
    Collaborator,
    Trusted,
}

impl TrustPreset {
    /// Capabilities granted to the peer's agent for an active relationship.
    pub const fn capabilities(self) -> &'static [Capability] {
        match self {
            TrustPreset::Restricted => RESTRICTED_CAPABILITIES,
            TrustPreset::Collaborator => COLLABORATOR_CAPABILITIES,
            TrustPreset::Trusted => TRUSTED_CAPABILITIES,
        }
    }

    /// Wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            TrustPreset::Restricted => "restricted",
            TrustPreset::Collaborator => "collaborator",
            TrustPreset::Trusted => "trusted",
        }
    }
}

impl fmt::Display for TrustPreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TrustPreset {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "restricted" => Ok(TrustPreset::Restricted),
            "collaborator" => Ok(TrustPreset::Collaborator),
            "trusted" => Ok(TrustPreset::Trusted),
            other => Err(CoreError::InvalidTransition {
                from: other.to_string(),
                to: "trust_preset".to_string(),
            }),
        }
    }
}

/// Outbound delivery policy for a relationship.
///
/// `Mediated` (the default) requires deterministic precheck, optional reviewer and human
/// hold/approval. `Direct` is an explicit human opt-in lower-security tier that bypasses
/// only reviewer and hold/approval while keeping precheck, signing, audit, revocation
/// checks and all transport invariants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationshipMode {
    #[default]
    Mediated,
    Direct,
}

impl RelationshipMode {
    /// Wire/CLI name.
    pub const fn as_str(self) -> &'static str {
        match self {
            RelationshipMode::Mediated => "mediated",
            RelationshipMode::Direct => "direct",
        }
    }
}

impl fmt::Display for RelationshipMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RelationshipMode {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "mediated" => Ok(RelationshipMode::Mediated),
            "direct" => Ok(RelationshipMode::Direct),
            other => Err(CoreError::InvalidMode(other.to_string())),
        }
    }
}

/// Lifecycle of a 1:1 relationship.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationshipState {
    Pending,
    Accepted,
    Connecting,
    Active,
    Paused,
    Revoked,
    Expired,
}

impl RelationshipState {
    /// Wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            RelationshipState::Pending => "pending",
            RelationshipState::Accepted => "accepted",
            RelationshipState::Connecting => "connecting",
            RelationshipState::Active => "active",
            RelationshipState::Paused => "paused",
            RelationshipState::Revoked => "revoked",
            RelationshipState::Expired => "expired",
        }
    }

    /// Whether moving from `self` to `next` is legal.
    pub const fn can_transition_to(self, next: RelationshipState) -> bool {
        use RelationshipState::{Accepted, Active, Connecting, Expired, Paused, Pending, Revoked};
        match self {
            Pending => matches!(next, Accepted | Revoked | Expired),
            Accepted => matches!(next, Connecting | Revoked | Expired),
            Connecting => matches!(next, Active | Revoked | Expired),
            Active => matches!(next, Paused | Revoked | Expired),
            Paused => matches!(next, Active | Revoked | Expired),
            Revoked | Expired => false,
        }
    }
}

impl fmt::Display for RelationshipState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RelationshipState {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pending" => Ok(RelationshipState::Pending),
            "accepted" => Ok(RelationshipState::Accepted),
            "connecting" => Ok(RelationshipState::Connecting),
            "active" => Ok(RelationshipState::Active),
            "paused" => Ok(RelationshipState::Paused),
            "revoked" => Ok(RelationshipState::Revoked),
            "expired" => Ok(RelationshipState::Expired),
            other => Err(CoreError::InvalidState(other.to_string())),
        }
    }
}

/// A persisted 1:1 relationship between the local agent and one peer agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Relationship {
    pub id: String,
    pub peer_agent_id: String,
    pub peer_display_name: String,
    pub preset: TrustPreset,
    pub mode: RelationshipMode,
    pub state: RelationshipState,
    pub space_only: bool,
    pub generation: u64,
    pub revision: u64,
    pub started_at_ms: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

impl Relationship {
    /// Create a new pending relationship in generation 1, revision 1.
    pub fn new(
        id: impl Into<String>,
        peer_agent_id: impl Into<String>,
        peer_display_name: impl Into<String>,
        preset: TrustPreset,
        now_ms: u64,
    ) -> Self {
        Self {
            id: id.into(),
            peer_agent_id: peer_agent_id.into(),
            peer_display_name: peer_display_name.into(),
            preset,
            mode: RelationshipMode::Mediated,
            state: RelationshipState::Pending,
            space_only: false,
            generation: 1,
            revision: 1,
            started_at_ms: 0,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        }
    }

    /// Transition to a new state, bumping revision and updated_at_ms.
    ///
    /// Activation records `started_at_ms` the first time the relationship becomes active.
    pub fn transition(&mut self, next: RelationshipState, now_ms: u64) -> Result<(), CoreError> {
        if !self.state.can_transition_to(next) {
            return Err(CoreError::InvalidTransition {
                from: self.state.as_str().to_string(),
                to: next.as_str().to_string(),
            });
        }
        self.state = next;
        if next == RelationshipState::Active && self.started_at_ms == 0 {
            self.started_at_ms = now_ms;
        }
        self.revision = self.revision.saturating_add(1);
        self.updated_at_ms = now_ms;
        Ok(())
    }

    /// Whether the peer currently holds `capability` under this relationship.
    ///
    /// Only active relationships grant capabilities. `space_only` relationships
    /// expose only space-scoped capabilities.
    pub fn has_capability(&self, capability: Capability) -> bool {
        if self.state != RelationshipState::Active {
            return false;
        }
        if self.space_only && !capability.is_space_capability() {
            return false;
        }
        self.preset.capabilities().contains(&capability)
    }
}
