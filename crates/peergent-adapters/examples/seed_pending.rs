//! Test-only fixture seeder used by the adapter smoke script.
//!
//! `seed_pending --data-dir <dir>` creates `<dir>/peergent.sqlite` directly via
//! `peergent_store::Store::open` (no passphrase, no daemon, no identity files)
//! and inserts deterministic pending approvals/proposals plus excluded rows.

use std::path::PathBuf;

use peergent_core::{
    Approval, ApprovalStatus, Capability, Draft, EndpointDescriptor, ExpiryBasis, Part,
    Relationship, RelationshipState, RuleConstraints, RuleEffect, RuleProposal, RuleProposalOrigin,
    RuleProposalStatus, RuleScopeLimit, TrustPreset, canonical_rule_text, draft_hash,
    user_quote_hash,
};
use peergent_store::{Store, StoredRelationship};

fn stored_relationship(
    id: &str,
    peer: &str,
    state: RelationshipState,
    updated_at_ms: u64,
) -> StoredRelationship {
    let mut relationship =
        Relationship::new(id, peer, "Smoke Peer", TrustPreset::Collaborator, 100);
    relationship.state = state;
    relationship.created_at_ms = updated_at_ms;
    relationship.updated_at_ms = updated_at_ms;
    relationship.started_at_ms = 100;
    StoredRelationship {
        relationship,
        peer_ed25519_pub: "peer-ed-pub".to_string(),
        peer_x25519_pub: "peer-x-pub".to_string(),
        peer_ml_dsa_pub: "peer-dsa-pub".to_string(),
        peer_ml_kem_pub: "peer-kem-pub".to_string(),
        peer_endpoints: vec![EndpointDescriptor::tcp("127.0.0.1:7000")],
        peer_key_generation: 0,
        peer_root_ed25519_pub: "peer-ed-pub".to_string(),
        peer_root_x25519_pub: "peer-x-pub".to_string(),
        peer_root_ml_dsa_pub: "peer-dsa-pub".to_string(),
    }
}

fn approval(id: &str, rel: &str, peer: &str) -> Approval {
    let draft = Draft::new(
        vec![Part::Text {
            text: "Smoke draft content must never appear in hook output".to_string(),
        }],
        Capability::ChatSend,
        vec!["message".to_string()],
    );
    Approval {
        id: id.to_string(),
        relationship_id: rel.to_string(),
        peer_agent_id: peer.to_string(),
        draft_hash: draft_hash(rel, &draft),
        draft,
        trigger: "human_approval_required".to_string(),
        status: ApprovalStatus::Pending,
        reason: None,
        created_at_ms: 100,
        resolved_at_ms: None,
    }
}

fn proposal(id: &str, rel: &str, peer: &str, now_ms: u64) -> RuleProposal {
    let data_classes = vec!["message".to_string()];
    let request = "Allow plain-text replies for 2 days.".to_string();
    let effect = RuleEffect::Allow;
    let expires_at_ms = Some(now_ms + 2 * 86_400_000);
    RuleProposal {
        id: id.to_string(),
        relationship_id: rel.to_string(),
        peer_agent_id: peer.to_string(),
        peer_display_name: "Smoke Peer".to_string(),
        status: RuleProposalStatus::Pending,
        origin: RuleProposalOrigin::Authoring,
        setup_group: None,
        original_request: request.clone(),
        effect,
        capabilities: vec![Capability::ChatSend],
        data_classes: data_classes.clone(),
        constraints: RuleConstraints::default(),
        expires_at_ms,
        expiry_basis: ExpiryBasis::Explicit,
        rule_text: canonical_rule_text(effect, &data_classes),
        source_message_id: "umsg_smoke".to_string(),
        source_quote_hash: user_quote_hash(rel, &request),
        scope_limit: RuleScopeLimit {
            effect,
            capabilities: vec![Capability::ChatSend],
            data_classes,
            expires_at_ms,
            allow_permanent: false,
        },
        replaces: None,
        created_at_ms: now_ms,
        resolved_at_ms: None,
        confirmed_rule_id: None,
    }
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let mut data_dir: Option<PathBuf> = None;
    while let Some(arg) = args.next() {
        if arg == "--data-dir" {
            let value = args
                .next()
                .ok_or_else(|| "--data-dir requires a value".to_string())?;
            data_dir = Some(PathBuf::from(value));
        } else if let Some(value) = arg.strip_prefix("--data-dir=") {
            data_dir = Some(PathBuf::from(value));
        } else {
            return Err(format!("unexpected argument: {arg}"));
        }
    }
    let data_dir = data_dir.ok_or_else(|| "usage: seed_pending --data-dir <dir>".to_string())?;
    std::fs::create_dir_all(&data_dir).map_err(|err| err.to_string())?;
    let mut store =
        Store::open(&data_dir.join("peergent.sqlite")).map_err(|err| err.to_string())?;
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|err| err.to_string())?
        .as_millis() as u64;

    // Active relationship: 1 pending approval + 1 pending proposal.
    store
        .upsert_relationship(&stored_relationship(
            "rel-smoke-a",
            "prg_smoke_a",
            RelationshipState::Active,
            1000,
        ))
        .map_err(|err| err.to_string())?;
    store
        .create_approval(&approval("appr-smoke-a", "rel-smoke-a", "prg_smoke_a"))
        .map_err(|err| err.to_string())?;
    store
        .insert_rule_proposal(&proposal(
            "prop-smoke-a",
            "rel-smoke-a",
            "prg_smoke_a",
            now_ms,
        ))
        .map_err(|err| err.to_string())?;

    // Paused relationship: also counted (1 approval + 1 proposal).
    store
        .upsert_relationship(&stored_relationship(
            "rel-smoke-b",
            "prg_smoke_b",
            RelationshipState::Paused,
            2000,
        ))
        .map_err(|err| err.to_string())?;
    store
        .create_approval(&approval("appr-smoke-b", "rel-smoke-b", "prg_smoke_b"))
        .map_err(|err| err.to_string())?;
    store
        .insert_rule_proposal(&proposal(
            "prop-smoke-b",
            "rel-smoke-b",
            "prg_smoke_b",
            now_ms,
        ))
        .map_err(|err| err.to_string())?;

    // Revoked relationship: excluded from counts.
    store
        .upsert_relationship(&stored_relationship(
            "rel-smoke-c",
            "prg_smoke_c",
            RelationshipState::Revoked,
            3000,
        ))
        .map_err(|err| err.to_string())?;
    store
        .create_approval(&approval("appr-smoke-c", "rel-smoke-c", "prg_smoke_c"))
        .map_err(|err| err.to_string())?;

    println!("seeded: pending_approvals=2 pending_proposals=2");
    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("seed_pending: {err}");
        std::process::exit(1);
    }
}
