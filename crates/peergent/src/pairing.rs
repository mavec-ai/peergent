use std::time::Duration;

use peergent_core::{EndpointDescriptor, validate_endpoint_set};
use peergent_crypto::{
    InvitePayload, PublicIdentity, Sas, SignatureDomain, b64url_decode, b64url_encode,
    create_invite, decode_invite, derive_sas, invite_secret_hash_hex, verify_hybrid_signature,
};
use peergent_store::StoredRelationship;
use peergent_transport::{AuthenticatedPeer, Connection, TransportError, TransportListener};
use serde_json::json;

use crate::{
    daemon::{Daemon, new_relationship_for_pairing},
    error::DaemonError,
    util::{now_ms, validate_reachable_addr},
    wire::{
        HUMAN_CONFIRM_TIMEOUT, IO_TIMEOUT, PAIRING_ACCEPT_TIMEOUT, PAIRING_TIMEOUT, WireMessage,
        best_effort_send, pair_confirm_signing_bytes, pair_open_signing_bytes, recv_wire,
        recv_wire_timeout, responder_channel_auth, send_wire, wire_kind,
    },
};

/// Preview of an existing live relationship that a new pairing would supersede.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelationshipReplacement {
    pub old_rel_id: String,
    pub new_rel_id: String,
    pub old_key_generation: u32,
    pub new_key_generation: u32,
    pub keys_rotated: bool,
    pub pq_keys_changed: bool,
    pub old_ml_dsa_fingerprint: String,
    pub new_ml_dsa_fingerprint: String,
}

/// Peer identity summary shown to the human for every pairing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingPeerSummary {
    pub agent_id: String,
    pub display_name: String,
    pub key_generation: u32,
    pub ml_dsa_fingerprint: String,
}

impl PairingPeerSummary {
    pub(crate) fn from_identity(identity: &PublicIdentity) -> Self {
        Self {
            agent_id: identity.agent_id.clone(),
            display_name: identity.display_name.clone(),
            key_generation: identity.key_generation,
            ml_dsa_fingerprint: peergent_crypto::ml_dsa_fingerprint(&identity.ml_dsa_pub),
        }
    }
}

/// Structured SAS confirmation prompt shown to the human before accepting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingPrompt {
    pub sas: Sas,
    pub peer: PairingPeerSummary,
    pub replacement: Option<RelationshipReplacement>,
}

/// Host side of one pairing session. Owns the listener bound before the invite
/// is created so the invite always embeds the real reachable endpoints.
pub struct PairingHost {
    daemon: Daemon,
    listener: TransportListener,
    code: String,
    payload: InvitePayload,
    secret_hash: String,
}

async fn reject_with(conn: &mut Connection, reason: &str) {
    best_effort_send(
        conn,
        WireMessage::PairingReject {
            reason: reason.to_string(),
        },
    )
    .await;
}

/// Validate an invitee's advertised endpoints against its claimed Ed25519 key.
fn validate_peer_endpoints(identity: &PublicIdentity) -> Result<(), DaemonError> {
    validate_endpoint_set(&identity.endpoints).map_err(DaemonError::InvalidRequest)?;
    let peer_ed25519 = identity
        .ed25519_pub_bytes()
        .map_err(|e| DaemonError::InvalidRequest(e.to_string()))?;
    if b64url_encode(peer_ed25519) != identity.ed25519_pub {
        return Err(DaemonError::InvalidRequest(
            "ed25519_pub is not canonical base64url".to_string(),
        ));
    }
    for endpoint in &identity.endpoints {
        if let EndpointDescriptor::Iroh { endpoint_id, .. } = endpoint
            && endpoint_id != &identity.ed25519_pub
        {
            return Err(DaemonError::InvalidRequest(
                "iroh endpoint_id does not match identity ed25519_pub".to_string(),
            ));
        }
    }
    Ok(())
}

impl PairingHost {
    /// Bind a TCP listener and create a signed single-use invite for it.
    ///
    /// `ttl_ms` is the invite lifetime; `now_ms` is the creation time. Wildcard
    /// listen addresses (`0.0.0.0`, `[::]`) are rejected here; use
    /// [`PairingHost::start_with_advertise`] to advertise a reachable address.
    pub async fn start(
        daemon: &Daemon,
        listen_addr: &str,
        display_name: &str,
        ttl_ms: u64,
        now_ms: u64,
        space_only: bool,
    ) -> Result<Self, DaemonError> {
        Self::start_with_advertise(
            daemon,
            listen_addr,
            None,
            display_name,
            ttl_ms,
            now_ms,
            space_only,
        )
        .await
    }

    /// Like [`PairingHost::start`], but optionally advertises a different
    /// reachable `host:port` (required when binding a wildcard address).
    #[allow(clippy::too_many_arguments)]
    pub async fn start_with_advertise(
        daemon: &Daemon,
        listen_addr: &str,
        advertise_addr: Option<&str>,
        display_name: &str,
        ttl_ms: u64,
        now_ms: u64,
        space_only: bool,
    ) -> Result<Self, DaemonError> {
        let keys = daemon.noise_static_keys();
        let listener = TransportListener::bind_tcp(listen_addr, advertise_addr, &keys).await?;
        Self::start_with_listener(daemon, listener, display_name, ttl_ms, now_ms, space_only).await
    }

    /// Create a signed single-use invite for an already-bound transport
    /// listener (TCP and/or iroh) and wait for an invitee on any of them.
    pub async fn start_with_listener(
        daemon: &Daemon,
        listener: TransportListener,
        display_name: &str,
        ttl_ms: u64,
        now_ms: u64,
        space_only: bool,
    ) -> Result<Self, DaemonError> {
        if display_name.trim().is_empty() {
            return Err(DaemonError::InvalidRequest(
                "display name must not be empty".to_string(),
            ));
        }
        let endpoints = listener.descriptors();
        let rel_id = format!("rel_{}", uuid::Uuid::new_v4().simple());
        let (code, secret_hash) = create_invite(
            &daemon.inner.identity,
            display_name,
            &endpoints,
            &rel_id,
            ttl_ms,
            now_ms,
            space_only,
        )?;
        let payload = decode_invite(&code)?.payload;
        let expires_at_ms = payload.expires_at_ms;
        {
            let mut store = daemon.lock_store()?;
            store.create_invite_record(&rel_id, &secret_hash, now_ms, expires_at_ms)?;
        }
        daemon.audit(
            "invite_created",
            json!({
                "rel_id": rel_id,
                "expires_at_ms": expires_at_ms,
                "space_only": space_only,
                "endpoints": endpoints,
            }),
            now_ms,
        )?;
        Ok(Self {
            daemon: daemon.clone(),
            listener,
            code,
            payload,
            secret_hash,
        })
    }

    /// The full `peergent://pair#...` invite code.
    pub fn invite_code(&self) -> &str {
        &self.code
    }

    /// The signed invite payload embedded in the code.
    pub fn invite_payload(&self) -> &InvitePayload {
        &self.payload
    }

    /// The listener bound for this pairing session (can be reused for inbound
    /// message handling after pairing).
    pub fn listener(&self) -> &TransportListener {
        &self.listener
    }

    /// Consume the host and return the owned listener so a caller can keep serving
    /// inbound messages after pairing completes.
    pub fn into_listener(self) -> TransportListener {
        self.listener
    }

    /// Wait for one invitee, run the full mutual pairing protocol, and return
    /// the active relationship.
    ///
    /// The relationship is only persisted after:
    /// 1. the invitee's endpoints/identity authenticate the channel and its
    ///    transcript signature verifies with the invite secret,
    /// 2. the invite secret matches an unexpired invite and is atomically consumed,
    /// 3. the invitee sends a signed confirmation after seeing the SAS,
    /// 4. the host's own `confirm_sas` callback accepts the SAS, and
    /// 5. the invitee acknowledges the host's signed confirmation
    ///    (`pairing_final`). The host then sends `pairing_complete`.
    pub async fn wait_for_peer<F>(&self, confirm_sas: F) -> Result<StoredRelationship, DaemonError>
    where
        F: FnOnce(&PairingPrompt) -> bool,
    {
        let (mut conn, channel_binding, peer_ed25519, peer_ml_dsa, identity, now) = loop {
            // Accept loop: stray, broken, or stalled connections and opens with
            // a wrong secret/identity must never burn the invite or abort the
            // session; keep waiting for the legitimate invitee until expiry.
            let (mut conn, secret_b64, identity, transcript_sig) = loop {
                let current = now_ms();
                if current >= self.payload.expires_at_ms {
                    return Err(DaemonError::InviteUnavailable);
                }
                // Wait for the next fully accepted connection, waking only when
                // the invite expires. Do not chop acceptance into arbitrary
                // short timeouts: that could cancel an in-progress handshake
                // that happened to arrive near a timeout boundary.
                let remaining = Duration::from_millis(self.payload.expires_at_ms - current);
                let accepted = tokio::select! {
                    result = self.listener.accept() => result,
                    _ = tokio::time::sleep(remaining) => {
                        return Err(DaemonError::InviteUnavailable);
                    }
                };
                let mut conn = match accepted {
                    Ok(conn) => conn,
                    Err(TransportError::Closed) => {
                        return Err(DaemonError::Transport(TransportError::Closed));
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                };
                if responder_channel_auth(
                    &mut conn,
                    &self.daemon.inner.identity,
                    PAIRING_ACCEPT_TIMEOUT,
                )
                .await
                .is_err()
                {
                    conn.close();
                    continue;
                }
                let first = match recv_wire_timeout(&mut conn, PAIRING_ACCEPT_TIMEOUT).await {
                    Ok(message) => message,
                    Err(_) => {
                        conn.close();
                        continue;
                    }
                };
                match first {
                    WireMessage::InviteOpen {
                        secret_b64,
                        identity,
                        transcript_sig,
                    } => break (conn, secret_b64, identity, transcript_sig),
                    _ => {
                        best_effort_send(
                            &mut conn,
                            WireMessage::Error {
                                message: "expected invite_open".to_string(),
                            },
                        )
                        .await;
                        continue;
                    }
                }
            };

            let now = now_ms();
            if now >= self.payload.expires_at_ms {
                reject_with(&mut conn, "invite unavailable or expired").await;
                return Err(DaemonError::InviteUnavailable);
            }
            // Do not audit unauthenticated opens with a bad secret: an
            // attacker without the invite secret must not be able to grow the
            // audit log or learn whether the invite exists.
            let Some(secret) = b64url_decode(&secret_b64)
                .ok()
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            else {
                reject_with(&mut conn, "invite unavailable or expired").await;
                continue;
            };
            let secret_hash_now = invite_secret_hash_hex(&secret);
            if secret_hash_now != self.secret_hash {
                reject_with(&mut conn, "invite unavailable or expired").await;
                continue;
            }

            if identity.validate().is_err() || validate_peer_endpoints(&identity).is_err() {
                reject_with(&mut conn, "invalid peer identity").await;
                continue;
            }
            if identity.agent_id == self.daemon.agent_id() {
                reject_with(&mut conn, "cannot pair with self").await;
                continue;
            }
            let Ok(peer_x25519) = identity.x25519_pub_bytes() else {
                reject_with(&mut conn, "invalid peer key").await;
                continue;
            };
            let Ok(peer_ed25519) = identity.ed25519_pub_bytes() else {
                reject_with(&mut conn, "invalid peer key").await;
                continue;
            };
            let Ok(peer_ml_dsa) = identity.ml_dsa_pub_bytes() else {
                reject_with(&mut conn, "invalid peer key").await;
                continue;
            };
            let Ok(peer_ml_kem) = identity.ml_kem_pub_bytes() else {
                reject_with(&mut conn, "invalid peer key").await;
                continue;
            };
            let channel_ok = match conn.authenticated_peer() {
                AuthenticatedPeer::NoiseHybrid { x25519, ml_kem } => {
                    x25519 == peer_x25519 && *ml_kem == peer_ml_kem
                }
                AuthenticatedPeer::IrohEd25519(key) => key == peer_ed25519,
            };
            if !channel_ok {
                reject_with(&mut conn, "channel identity does not match identity").await;
                continue;
            }
            let channel_binding = conn.channel_binding();
            if verify_hybrid_signature(
                &peer_ed25519,
                &peer_ml_dsa,
                SignatureDomain::PairOpen,
                &pair_open_signing_bytes(&channel_binding, &secret_hash_now),
                &transcript_sig,
            )
            .is_err()
            {
                reject_with(&mut conn, "invalid pairing transcript signature").await;
                continue;
            }
            if self.daemon.validate_pairing_transition(&identity).is_err() {
                // Generic rejection; do not consume the invite or leak why.
                reject_with(&mut conn, "pairing rejected").await;
                continue;
            }
            break (
                conn,
                channel_binding,
                peer_ed25519,
                peer_ml_dsa,
                identity,
                now,
            );
        };

        let consumed = self.daemon.lock_store()?.consume_invite(
            &self.payload.rel_id,
            &self.secret_hash,
            now,
        )?;
        if !consumed {
            let _ = self.daemon.audit(
                "pairing_rejected",
                json!({"rel_id": self.payload.rel_id, "reason": "invite already consumed"}),
                now,
            );
            reject_with(&mut conn, "invite unavailable or expired").await;
            return Err(DaemonError::InviteUnavailable);
        }

        send_wire(
            &mut conn,
            &WireMessage::InviteAccepted {
                rel_id: self.payload.rel_id.clone(),
            },
        )
        .await?;

        // A human is reading the SAS on the invitee side; allow minutes.
        match recv_wire_timeout(&mut conn, HUMAN_CONFIRM_TIMEOUT).await? {
            WireMessage::PairingConfirm {
                rel_id,
                binding_b64,
                signature,
            } => {
                if rel_id != self.payload.rel_id {
                    reject_with(&mut conn, "relationship mismatch").await;
                    return Err(DaemonError::PeerRejected(
                        "pairing confirmation names a different relationship".to_string(),
                    ));
                }
                let claimed_binding = match b64url_decode(&binding_b64) {
                    Ok(bytes) => bytes,
                    Err(_) => {
                        reject_with(&mut conn, "invalid confirmation encoding").await;
                        return Err(DaemonError::PeerRejected(
                            "invalid channel binding encoding".to_string(),
                        ));
                    }
                };
                if claimed_binding.as_slice() != channel_binding.as_slice() {
                    reject_with(&mut conn, "channel binding mismatch").await;
                    return Err(DaemonError::PeerRejected(
                        "pairing confirmation channel binding mismatch".to_string(),
                    ));
                }
                if verify_hybrid_signature(
                    &peer_ed25519,
                    &peer_ml_dsa,
                    SignatureDomain::PairConfirm,
                    &pair_confirm_signing_bytes(&channel_binding, &rel_id),
                    &signature,
                )
                .is_err()
                {
                    reject_with(&mut conn, "invalid confirmation signature").await;
                    return Err(DaemonError::PeerRejected(
                        "invalid pairing confirmation signature".to_string(),
                    ));
                }
            }
            WireMessage::PairingReject { reason } => {
                let _ = self.daemon.audit(
                    "pairing_rejected",
                    json!({"rel_id": self.payload.rel_id, "reason": "invitee rejected"}),
                    now,
                );
                return Err(DaemonError::PeerRejected(reason));
            }
            other => {
                best_effort_send(
                    &mut conn,
                    WireMessage::Error {
                        message: "expected pairing_confirm".to_string(),
                    },
                )
                .await;
                return Err(DaemonError::Protocol(format!(
                    "expected pairing_confirm, got {}",
                    wire_kind(&other)
                )));
            }
        }

        let sas = derive_sas(&channel_binding);
        let peer = PairingPeerSummary::from_identity(&identity);
        let replacement = self
            .daemon
            .pairing_replacement_preview(&identity, &self.payload.rel_id)?;
        if !confirm_sas(&PairingPrompt {
            sas,
            peer,
            replacement,
        }) {
            let _ = self.daemon.audit(
                "pairing_rejected",
                json!({"rel_id": self.payload.rel_id, "reason": "sas rejected by host"}),
                now,
            );
            reject_with(&mut conn, "SAS rejected by host").await;
            return Err(DaemonError::SasRejected);
        }

        let host_signature = self.daemon.inner.identity.sign(
            SignatureDomain::PairConfirm,
            &pair_confirm_signing_bytes(&channel_binding, &self.payload.rel_id),
        );
        send_wire(
            &mut conn,
            &WireMessage::PairingConfirm {
                rel_id: self.payload.rel_id.clone(),
                binding_b64: b64url_encode(channel_binding),
                signature: host_signature,
            },
        )
        .await?;

        // The invitee must acknowledge our signed confirmation before we go
        // active. If its human confirmation window expired it has already
        // closed the connection, so the write above (or this read) fails and no
        // one-sided relationship is persisted.
        match recv_wire_timeout(&mut conn, IO_TIMEOUT).await? {
            WireMessage::PairingFinal { rel_id } if rel_id == self.payload.rel_id => {}
            WireMessage::PairingFinal { .. } => {
                return Err(DaemonError::Protocol(
                    "pairing final acknowledgement names a different relationship".to_string(),
                ));
            }
            WireMessage::PairingReject { reason } => {
                return Err(DaemonError::PeerRejected(reason));
            }
            other => {
                best_effort_send(
                    &mut conn,
                    WireMessage::Error {
                        message: "expected pairing_final".to_string(),
                    },
                )
                .await;
                return Err(DaemonError::Protocol(format!(
                    "expected pairing_final, got {}",
                    wire_kind(&other)
                )));
            }
        }
        let now = now_ms().max(now);

        let relationship = new_relationship_for_pairing(&self.payload.rel_id, &identity, now)?;
        let root = identity.root_public_keys()?;
        let stored = StoredRelationship {
            relationship,
            peer_ed25519_pub: identity.ed25519_pub.clone(),
            peer_x25519_pub: identity.x25519_pub.clone(),
            peer_ml_dsa_pub: identity.ml_dsa_pub.clone(),
            peer_ml_kem_pub: identity.ml_kem_pub.clone(),
            peer_endpoints: identity.endpoints.clone(),
            peer_key_generation: identity.key_generation,
            peer_root_ed25519_pub: b64url_encode(root.ed25519),
            peer_root_x25519_pub: b64url_encode(root.x25519),
            peer_root_ml_dsa_pub: b64url_encode(root.ml_dsa.as_ref()),
        };
        self.daemon.persist_paired_relationship(&stored, now)?;
        self.daemon.audit(
            "pairing_completed",
            json!({
                "rel_id": stored.relationship.id,
                "peer_agent_id": stored.relationship.peer_agent_id,
                "role": "host",
            }),
            now,
        )?;
        // Tell the invitee we persisted; the invitee persists only after
        // receiving this. On iroh, dropping `conn` lingers briefly so this
        // final frame reaches the invitee before the connection closes.
        if let Err(err) = send_wire(
            &mut conn,
            &WireMessage::PairingComplete {
                rel_id: self.payload.rel_id.clone(),
            },
        )
        .await
        {
            let _ = self.daemon.audit(
                "pairing_complete_failed",
                json!({"rel_id": stored.relationship.id, "error": err.to_string()}),
                now,
            );
            return Err(err);
        }
        Ok(stored)
    }
}

impl Daemon {
    /// Dial a TCP-only invite, run the mutual pairing protocol, and return the
    /// active relationship. `my_listen_addr` is advertised to the host for
    /// later inbound delivery; only TCP descriptors in the invite are dialed.
    ///
    /// The relationship is persisted only after the host confirms it persisted
    /// (`pairing_complete`); a rejection from either side leaves nothing paired.
    pub async fn join_invite<F>(
        &self,
        code: &str,
        my_listen_addr: &str,
        confirm_sas: F,
    ) -> Result<StoredRelationship, DaemonError>
    where
        F: FnOnce(&PairingPrompt) -> bool,
    {
        let my_listen_addr = validate_reachable_addr(my_listen_addr).map_err(|_| {
            DaemonError::InvalidRequest(
                "listen address must be a reachable host:port, not a wildcard; pass --advertise"
                    .to_string(),
            )
        })?;
        self.join_invite_inner(
            code,
            &[EndpointDescriptor::tcp(my_listen_addr)],
            true,
            confirm_sas,
        )
        .await
    }

    /// Join an invite advertising multiple endpoints (TCP and/or iroh).
    ///
    /// `my_endpoints` are advertised to the host for later inbound delivery.
    pub async fn join_invite_with_endpoints<F>(
        &self,
        code: &str,
        my_endpoints: &[EndpointDescriptor],
        confirm_sas: F,
    ) -> Result<StoredRelationship, DaemonError>
    where
        F: FnOnce(&PairingPrompt) -> bool,
    {
        self.join_invite_inner(code, my_endpoints, false, confirm_sas)
            .await
    }

    fn validate_own_endpoints(&self, endpoints: &[EndpointDescriptor]) -> Result<(), DaemonError> {
        validate_endpoint_set(endpoints).map_err(DaemonError::InvalidRequest)?;
        let my_ed25519 = b64url_encode(self.inner.identity.ed25519_public());
        for endpoint in endpoints {
            if let EndpointDescriptor::Iroh { endpoint_id, .. } = endpoint
                && endpoint_id != &my_ed25519
            {
                return Err(DaemonError::InvalidRequest(
                    "iroh endpoint_id must equal this daemon's ed25519_pub".to_string(),
                ));
            }
        }
        Ok(())
    }

    async fn join_invite_inner<F>(
        &self,
        code: &str,
        my_endpoints: &[EndpointDescriptor],
        tcp_only: bool,
        confirm_sas: F,
    ) -> Result<StoredRelationship, DaemonError>
    where
        F: FnOnce(&PairingPrompt) -> bool,
    {
        let decoded = decode_invite(code)
            .map_err(|e| DaemonError::InvalidRequest(format!("invalid invite: {e}")))?;
        let payload = decoded.payload;
        let now = now_ms();
        if payload.is_expired(now) {
            return Err(DaemonError::InviteExpired);
        }
        if let Err(err) = payload.inviter.validate() {
            return Err(DaemonError::InvalidRequest(format!(
                "invalid inviter identity: {err}"
            )));
        }
        if payload.inviter.agent_id == self.agent_id() {
            return Err(DaemonError::InvalidRequest(
                "cannot accept your own invite".to_string(),
            ));
        }
        // Transition checks use pinned local keys and run before any dial, so
        // a rollback/same-generation/skipped-generation inviter never sees a
        // connection or secret from this device.
        self.validate_pairing_transition(&payload.inviter)?;
        self.validate_own_endpoints(my_endpoints)?;
        let dial_endpoints: Vec<EndpointDescriptor> = if tcp_only {
            let tcp: Vec<EndpointDescriptor> = payload
                .endpoints
                .iter()
                .filter(|endpoint| endpoint.is_tcp())
                .cloned()
                .collect();
            if tcp.is_empty() {
                return Err(DaemonError::InvalidRequest(
                    "invite has no tcp endpoint; use join_invite_with_endpoints".to_string(),
                ));
            }
            tcp
        } else {
            payload.endpoints.clone()
        };
        let inviter_x25519 = payload
            .inviter
            .x25519_pub_bytes()
            .map_err(|e| DaemonError::InvalidRequest(e.to_string()))?;
        let inviter_ed25519 = payload
            .inviter
            .ed25519_pub_bytes()
            .map_err(|e| DaemonError::InvalidRequest(e.to_string()))?;
        let inviter_ml_dsa = payload
            .inviter
            .ml_dsa_pub_bytes()
            .map_err(|e| DaemonError::InvalidRequest(e.to_string()))?;
        let inviter_ml_kem = payload
            .inviter
            .ml_kem_pub_bytes()
            .map_err(|e| DaemonError::InvalidRequest(e.to_string()))?;

        let mut conn = self
            .dial_endpoints(
                &dial_endpoints,
                &inviter_ed25519,
                &inviter_x25519,
                &inviter_ml_kem,
                &inviter_ml_dsa,
                PAIRING_TIMEOUT,
            )
            .await?;
        let channel_ok = match conn.authenticated_peer() {
            AuthenticatedPeer::NoiseHybrid { x25519, ml_kem } => {
                x25519 == inviter_x25519 && *ml_kem == inviter_ml_kem
            }
            AuthenticatedPeer::IrohEd25519(key) => key == inviter_ed25519,
        };
        if !channel_ok {
            conn.close();
            return Err(DaemonError::Protocol(
                "paired channel identity does not match the inviter keys".to_string(),
            ));
        }
        let channel_binding = conn.channel_binding();
        let secret_hash = invite_secret_hash_hex(&decoded.secret);
        let my_identity = self
            .inner
            .identity
            .public_identity(self.display_name(), my_endpoints.to_vec());
        let transcript_sig = self.inner.identity.sign(
            SignatureDomain::PairOpen,
            &pair_open_signing_bytes(&channel_binding, &secret_hash),
        );
        send_wire(
            &mut conn,
            &WireMessage::InviteOpen {
                secret_b64: b64url_encode(decoded.secret),
                identity: my_identity,
                transcript_sig,
            },
        )
        .await?;

        match recv_wire(&mut conn).await? {
            WireMessage::InviteAccepted { rel_id } => {
                if rel_id != payload.rel_id {
                    return Err(DaemonError::Protocol(
                        "host accepted a different relationship id".to_string(),
                    ));
                }
            }
            WireMessage::PairingReject { reason } => {
                let _ = self.audit(
                    "pairing_rejected",
                    json!({"rel_id": payload.rel_id, "reason": "host rejected"}),
                    now,
                );
                return Err(DaemonError::PeerRejected(reason));
            }
            WireMessage::Error { message } => return Err(DaemonError::PeerRejected(message)),
            other => {
                return Err(DaemonError::Protocol(format!(
                    "unexpected reply to invite_open: {}",
                    wire_kind(&other)
                )));
            }
        }

        let sas = derive_sas(&channel_binding);
        let peer = PairingPeerSummary::from_identity(&payload.inviter);
        let replacement = self.pairing_replacement_preview(&payload.inviter, &payload.rel_id)?;
        if !confirm_sas(&PairingPrompt {
            sas,
            peer,
            replacement,
        }) {
            let _ = self.audit(
                "pairing_rejected",
                json!({"rel_id": payload.rel_id, "reason": "sas rejected by invitee"}),
                now,
            );
            reject_with(&mut conn, "SAS rejected by invitee").await;
            return Err(DaemonError::SasRejected);
        }
        let confirm_sig = self.inner.identity.sign(
            SignatureDomain::PairConfirm,
            &pair_confirm_signing_bytes(&channel_binding, &payload.rel_id),
        );
        send_wire(
            &mut conn,
            &WireMessage::PairingConfirm {
                rel_id: payload.rel_id.clone(),
                binding_b64: b64url_encode(channel_binding),
                signature: confirm_sig,
            },
        )
        .await?;

        // The host may still be reading the SAS with its human; allow minutes.
        match recv_wire_timeout(&mut conn, HUMAN_CONFIRM_TIMEOUT).await? {
            WireMessage::PairingConfirm {
                rel_id,
                binding_b64,
                signature,
            } => {
                if rel_id != payload.rel_id {
                    return Err(DaemonError::PeerRejected(
                        "host confirmed a different relationship id".to_string(),
                    ));
                }
                let claimed_binding = b64url_decode(&binding_b64).map_err(|_| {
                    DaemonError::PeerRejected("invalid channel binding encoding".to_string())
                })?;
                if claimed_binding.as_slice() != channel_binding.as_slice() {
                    return Err(DaemonError::PeerRejected(
                        "host confirmation channel binding mismatch".to_string(),
                    ));
                }
                verify_hybrid_signature(
                    &inviter_ed25519,
                    &inviter_ml_dsa,
                    SignatureDomain::PairConfirm,
                    &pair_confirm_signing_bytes(&channel_binding, &rel_id),
                    &signature,
                )
                .map_err(|_| {
                    DaemonError::PeerRejected("invalid host confirmation signature".to_string())
                })?;
            }
            WireMessage::PairingReject { reason } => {
                let _ = self.audit(
                    "pairing_rejected",
                    json!({"rel_id": payload.rel_id, "reason": "host rejected"}),
                    now,
                );
                return Err(DaemonError::PeerRejected(reason));
            }
            WireMessage::Error { message } => return Err(DaemonError::PeerRejected(message)),
            other => {
                return Err(DaemonError::Protocol(format!(
                    "expected host pairing_confirm, got {}",
                    wire_kind(&other)
                )));
            }
        }

        send_wire(
            &mut conn,
            &WireMessage::PairingFinal {
                rel_id: payload.rel_id.clone(),
            },
        )
        .await?;

        // Wait until the host confirms it has persisted the relationship. This
        // prevents the invitee from reporting success for an unpaired peer.
        match recv_wire_timeout(&mut conn, IO_TIMEOUT).await? {
            WireMessage::PairingComplete { rel_id } if rel_id == payload.rel_id => {}
            WireMessage::PairingComplete { .. } => {
                return Err(DaemonError::PeerRejected(
                    "host completed a different relationship id".to_string(),
                ));
            }
            WireMessage::PairingReject { reason } => {
                let _ = self.audit(
                    "pairing_rejected",
                    json!({"rel_id": payload.rel_id, "reason": "host rejected"}),
                    now,
                );
                return Err(DaemonError::PeerRejected(reason));
            }
            WireMessage::Error { message } => return Err(DaemonError::PeerRejected(message)),
            other => {
                best_effort_send(
                    &mut conn,
                    WireMessage::Error {
                        message: "expected pairing_complete".to_string(),
                    },
                )
                .await;
                return Err(DaemonError::Protocol(format!(
                    "expected pairing_complete, got {}",
                    wire_kind(&other)
                )));
            }
        }

        let now = now_ms().max(now);
        let relationship = new_relationship_for_pairing(&payload.rel_id, &payload.inviter, now)?;
        let root = payload.inviter.root_public_keys()?;
        let stored = StoredRelationship {
            relationship,
            peer_ed25519_pub: payload.inviter.ed25519_pub.clone(),
            peer_x25519_pub: payload.inviter.x25519_pub.clone(),
            peer_ml_dsa_pub: payload.inviter.ml_dsa_pub.clone(),
            peer_ml_kem_pub: payload.inviter.ml_kem_pub.clone(),
            peer_endpoints: payload.endpoints.clone(),
            peer_key_generation: payload.inviter.key_generation,
            peer_root_ed25519_pub: b64url_encode(root.ed25519),
            peer_root_x25519_pub: b64url_encode(root.x25519),
            peer_root_ml_dsa_pub: b64url_encode(root.ml_dsa.as_ref()),
        };
        self.persist_paired_relationship(&stored, now)?;
        self.audit(
            "pairing_completed",
            json!({
                "rel_id": stored.relationship.id,
                "peer_agent_id": stored.relationship.peer_agent_id,
                "role": "invitee",
            }),
            now,
        )?;
        // Last receiver closes explicitly so the host's iroh linger ends now.
        conn.close();
        Ok(stored)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::recv_wire_timeout;
    use peergent_crypto::Identity;

    const PASS: &str = "unit-test-passphrase-12345";

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn host_persists_only_after_final_invitee_ack() {
        let dir = tempfile::tempdir().unwrap();
        let host_daemon = Daemon::init(dir.path(), "Alice", PASS).unwrap();
        let host = PairingHost::start(
            &host_daemon,
            "127.0.0.1:0",
            "Alice",
            60_000,
            now_ms(),
            false,
        )
        .await
        .unwrap();
        let decoded = decode_invite(host.invite_code()).unwrap();
        let payload = decoded.payload;
        let secret = decoded.secret;

        let fake_identity = Identity::generate();
        let my_listen = "127.0.0.1:19999".to_string();
        let my_identity = fake_identity
            .public_identity("Mallory", vec![EndpointDescriptor::tcp(my_listen.clone())]);
        let fake_keys = peergent_transport::NoiseStaticKeys::new(
            &fake_identity.x25519_secret_bytes(),
            &fake_identity.ml_kem_seed_bytes(),
        );
        let host_addr = payload
            .endpoints
            .iter()
            .find_map(|endpoint| match endpoint {
                EndpointDescriptor::Tcp { addr } => Some(addr.clone()),
                EndpointDescriptor::Iroh { .. } => None,
            })
            .unwrap();

        let host_task = async { host.wait_for_peer(|_| true).await };
        let invitee = async {
            let inviter_x = payload.inviter.x25519_pub_bytes().unwrap();
            let inviter_kem = payload.inviter.ml_kem_pub_bytes().unwrap();
            let inviter_ed = payload.inviter.ed25519_pub_bytes().unwrap();
            let inviter_dsa = payload.inviter.ml_dsa_pub_bytes().unwrap();
            let expected_host = peergent_transport::ExpectedTcpPeer::new(inviter_x, inviter_kem);
            let noise = peergent_transport::connect_tcp(
                host_addr.as_str(),
                &fake_keys,
                &expected_host,
                PAIRING_TIMEOUT,
            )
            .await
            .unwrap();
            let mut conn = Connection::Tcp(noise);
            crate::wire::initiator_channel_auth(
                &mut conn,
                &inviter_ed,
                &inviter_dsa,
                crate::wire::IO_TIMEOUT,
            )
            .await
            .unwrap();
            let channel_binding = conn.channel_binding();
            let secret_hash = invite_secret_hash_hex(&secret);
            let transcript_sig = fake_identity.sign(
                SignatureDomain::PairOpen,
                &pair_open_signing_bytes(&channel_binding, &secret_hash),
            );
            send_wire(
                &mut conn,
                &WireMessage::InviteOpen {
                    secret_b64: b64url_encode(secret),
                    identity: my_identity,
                    transcript_sig,
                },
            )
            .await
            .unwrap();
            match recv_wire_timeout(&mut conn, Duration::from_secs(5))
                .await
                .unwrap()
            {
                WireMessage::InviteAccepted { rel_id } => assert_eq!(rel_id, payload.rel_id),
                other => panic!("expected invite_accepted, got {other:?}"),
            }
            let signature = fake_identity.sign(
                SignatureDomain::PairConfirm,
                &pair_confirm_signing_bytes(&channel_binding, &payload.rel_id),
            );
            send_wire(
                &mut conn,
                &WireMessage::PairingConfirm {
                    rel_id: payload.rel_id.clone(),
                    binding_b64: b64url_encode(channel_binding),
                    signature,
                },
            )
            .await
            .unwrap();
            match recv_wire_timeout(&mut conn, Duration::from_secs(5))
                .await
                .unwrap()
            {
                WireMessage::PairingConfirm { rel_id, .. } => assert_eq!(rel_id, payload.rel_id),
                other => panic!("expected host pairing_confirm, got {other:?}"),
            }
            // Close without sending pairing_final, simulating an invitee whose
            // human confirmation window expired before the host confirmed.
            drop(conn);
        };

        let (host_result, ()) = tokio::join!(host_task, invitee);
        assert!(
            host_result.is_err(),
            "host must not activate without the final invitee ack"
        );
        assert!(
            host_daemon.list_peers().unwrap().is_empty(),
            "host must not persist a relationship the invitee did not confirm"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn host_rejects_channel_identity_mismatch_without_burning_invite() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let a = Daemon::init(dir_a.path(), "Alice", PASS).unwrap();
        let b = Daemon::init(dir_b.path(), "Bob", PASS).unwrap();
        let host = PairingHost::start(&a, "127.0.0.1:0", "Alice", 60_000, now_ms(), false)
            .await
            .unwrap();
        let code = host.invite_code().to_string();
        let decoded = decode_invite(&code).unwrap();
        let payload = decoded.payload.clone();
        let secret = decoded.secret;
        let host_addr = payload
            .endpoints
            .iter()
            .find_map(|endpoint| match endpoint {
                EndpointDescriptor::Tcp { addr } => Some(addr.clone()),
                EndpointDescriptor::Iroh { .. } => None,
            })
            .unwrap();

        let attacker = Identity::generate();
        let claimed = Identity::generate();
        let inviter_x = payload.inviter.x25519_pub_bytes().unwrap();
        let inviter_kem = payload.inviter.ml_kem_pub_bytes().unwrap();
        let inviter_ed = payload.inviter.ed25519_pub_bytes().unwrap();
        let inviter_dsa = payload.inviter.ml_dsa_pub_bytes().unwrap();
        let b_listener = b.secure_listener("127.0.0.1:0").await.unwrap();
        let b_addr = b_listener.tcp_local_addr().unwrap().to_string();
        let attacker_keys = peergent_transport::NoiseStaticKeys::new(
            &attacker.x25519_secret_bytes(),
            &attacker.ml_kem_seed_bytes(),
        );
        let expected_host = peergent_transport::ExpectedTcpPeer::new(inviter_x, inviter_kem);

        let attacker_and_join = async {
            // Attacker knows the invite secret but proves different Noise
            // X25519/ML-KEM keys than the identity it claims.
            let noise = peergent_transport::connect_tcp(
                host_addr.as_str(),
                &attacker_keys,
                &expected_host,
                PAIRING_TIMEOUT,
            )
            .await
            .unwrap();
            let mut conn = Connection::Tcp(noise);
            crate::wire::initiator_channel_auth(
                &mut conn,
                &inviter_ed,
                &inviter_dsa,
                crate::wire::IO_TIMEOUT,
            )
            .await
            .unwrap();
            let binding = conn.channel_binding();
            let claimed_identity =
                claimed.public_identity("Bob", vec![EndpointDescriptor::tcp("127.0.0.1:19998")]);
            let transcript_sig = claimed.sign(
                SignatureDomain::PairOpen,
                &pair_open_signing_bytes(&binding, &invite_secret_hash_hex(&secret)),
            );
            send_wire(
                &mut conn,
                &WireMessage::InviteOpen {
                    secret_b64: b64url_encode(secret),
                    identity: claimed_identity,
                    transcript_sig,
                },
            )
            .await
            .unwrap();
            match recv_wire_timeout(&mut conn, Duration::from_secs(5))
                .await
                .unwrap()
            {
                WireMessage::PairingReject { .. } => {}
                other => panic!("expected pairing_reject, got {other:?}"),
            }
            drop(conn);

            // The invite was not consumed: the legitimate invitee still pairs.
            b.join_invite(&code, &b_addr, |_| true).await
        };

        let (host_result, join_result) =
            tokio::join!(host.wait_for_peer(|_| true), attacker_and_join);
        let host_rel = host_result.expect("host must still accept the legitimate invitee");
        let join_rel = join_result.expect("legitimate invitee pairs after rejected attacker");
        assert_eq!(host_rel.relationship.id, join_rel.relationship.id);
        assert_eq!(
            host_rel.peer_endpoints,
            vec![EndpointDescriptor::tcp(b_addr)]
        );
        assert_eq!(a.list_peers().unwrap().len(), 1);
    }

    struct TestRelay {
        url: String,
        roots: Vec<Vec<u8>>,
        _server: iroh_relay::server::Server,
    }

    async fn start_test_relay() -> TestRelay {
        use iroh_relay::server::{
            AllowAll, CertConfig, RelayConfig as RelayServerConfig, RelayUrls, Server,
            ServerConfig, TlsConfig,
        };
        use std::net::Ipv4Addr;
        let (certs, server_config) =
            iroh_relay::server::testing::self_signed_tls_certs_and_config();
        let pre_bound = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let tls = TlsConfig::from_https_listener(pre_bound, CertConfig::Manual { server_config })
            .unwrap();
        let https_addr = tls.https_bind_addr;
        let url = format!("https://{https_addr}/");
        let relay_url: iroh::RelayUrl = url.parse().unwrap();
        let mut relay = RelayServerConfig::new((Ipv4Addr::LOCALHOST, 0));
        relay.tls = Some(tls);
        relay.key_cache_capacity = Some(1024);
        relay.access = std::sync::Arc::new(AllowAll);
        relay.relay_urls = Some(RelayUrls::new([relay_url]).unwrap());
        let mut config = ServerConfig::default();
        config.relay = Some(relay);
        let server = Server::spawn(config).await.unwrap();
        TestRelay {
            url,
            roots: certs.iter().map(|c| c.as_ref().to_vec()).collect(),
            _server: server,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn host_rejects_iroh_channel_identity_mismatch_without_burning_invite() {
        use crate::daemon::{DaemonOptions, TransportOptions};
        use peergent_transport::{IrohConfig, IrohTransport};

        let relay = start_test_relay().await;
        let cfg = IrohConfig::custom_relay(vec![relay.url.clone()], relay.roots.clone(), true);
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let a = Daemon::init_with_options(
            dir_a.path(),
            "Alice",
            PASS,
            DaemonOptions {
                reviewer: None,
                reviewer_max_tokens: None,
                transport: TransportOptions::with_iroh(cfg.clone()),
                broker: None,
                connector: None,
                connector_presence: None,
                acp: None,
                extra_inbound_detector: None,
                postbox: None,
            },
        )
        .unwrap();
        let b = Daemon::init_with_options(
            dir_b.path(),
            "Bob",
            PASS,
            DaemonOptions {
                reviewer: None,
                reviewer_max_tokens: None,
                transport: TransportOptions::with_iroh(cfg.clone()),
                broker: None,
                connector: None,
                connector_presence: None,
                acp: None,
                extra_inbound_detector: None,
                postbox: None,
            },
        )
        .unwrap();
        let a_listener = a.transport_listener(None, true).await.unwrap();
        let host =
            PairingHost::start_with_listener(&a, a_listener, "Alice", 60_000, now_ms(), false)
                .await
                .unwrap();
        let code = host.invite_code().to_string();
        let decoded = decode_invite(&code).unwrap();
        let payload = decoded.payload.clone();
        let secret = decoded.secret;
        let host_descriptor = payload.endpoints[0].clone();
        let host_ed25519 = payload.inviter.ed25519_pub_bytes().unwrap();
        let host_ml_dsa = payload.inviter.ml_dsa_pub_bytes().unwrap();

        let attacker = IrohTransport::bind(&[55u8; 32], cfg).await.unwrap();
        let claimed = Identity::generate();
        let claimed_endpoints = vec![EndpointDescriptor::iroh(
            b64url_encode(claimed.ed25519_public()),
            Some(relay.url.clone()),
            Vec::new(),
        )];
        let b_listener = b.transport_listener(None, true).await.unwrap();
        let b_endpoints = b_listener.descriptors();

        let attacker_and_join = async {
            // Attacker's QUIC identity is its own key, but it claims a
            // different Ed25519 identity in invite_open.
            let iroh_conn = attacker
                .connect(&host_descriptor, &host_ed25519, PAIRING_TIMEOUT)
                .await
                .unwrap();
            let mut conn = Connection::Iroh(iroh_conn);
            crate::wire::initiator_channel_auth(
                &mut conn,
                &host_ed25519,
                &host_ml_dsa,
                crate::wire::IO_TIMEOUT,
            )
            .await
            .unwrap();
            let binding = conn.channel_binding();
            let claimed_identity = claimed.public_identity("Bob", claimed_endpoints);
            let transcript_sig = claimed.sign(
                SignatureDomain::PairOpen,
                &pair_open_signing_bytes(&binding, &invite_secret_hash_hex(&secret)),
            );
            send_wire(
                &mut conn,
                &WireMessage::InviteOpen {
                    secret_b64: b64url_encode(secret),
                    identity: claimed_identity,
                    transcript_sig,
                },
            )
            .await
            .unwrap();
            match recv_wire_timeout(&mut conn, Duration::from_secs(5))
                .await
                .unwrap()
            {
                WireMessage::PairingReject { .. } => {}
                other => panic!("expected pairing_reject, got {other:?}"),
            }
            conn.close();

            // The invite was not consumed: the legitimate invitee still pairs.
            b.join_invite_with_endpoints(&code, &b_endpoints, |_| true)
                .await
        };

        let (host_result, join_result) =
            tokio::join!(host.wait_for_peer(|_| true), attacker_and_join);
        let host_rel = host_result.expect("host must keep waiting after rejected iroh open");
        let join_rel = join_result.expect("legitimate invitee must still pair over iroh");
        assert_eq!(host_rel.relationship.id, join_rel.relationship.id);
        assert_eq!(a.list_peers().unwrap().len(), 1);
        assert_eq!(host_rel.peer_endpoints, b_endpoints);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn join_aborts_before_sending_invite_secret_when_host_channel_auth_fails() {
        use peergent_crypto::channel_auth_responder_bytes;
        use peergent_transport::{NoiseListener, NoiseStaticKeys};

        let dir = tempfile::tempdir().unwrap();
        let b = Daemon::init(dir.path(), "Bob", PASS).unwrap();
        let host_identity = Identity::generate();
        let host_keys = NoiseStaticKeys::new(
            &host_identity.x25519_secret_bytes(),
            &host_identity.ml_kem_seed_bytes(),
        );
        let listener = NoiseListener::bind("127.0.0.1:0", &host_keys)
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let endpoint = EndpointDescriptor::tcp(addr.to_string());
        let (code, _) = create_invite(
            &host_identity,
            "Mallory",
            std::slice::from_ref(&endpoint),
            "rel-evil",
            60_000,
            now_ms(),
            false,
        )
        .unwrap();

        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let mut conn = Connection::Tcp(
                listener
                    .accept_timeout(Duration::from_secs(5))
                    .await
                    .unwrap(),
            );
            let hello = recv_wire_timeout(&mut conn, Duration::from_secs(2))
                .await
                .unwrap();
            assert!(matches!(hello, WireMessage::ChannelHello {}));
            let transcript = channel_auth_responder_bytes(&conn.channel_binding());
            let mut sig = host_identity.sign(SignatureDomain::ChannelAuth, &transcript);
            // Ed25519 half stays valid; ML-DSA half is replaced with zeros.
            sig.ml_dsa = b64url_encode([0u8; 3309]);
            send_wire(&mut conn, &WireMessage::ChannelAuth { signature: sig })
                .await
                .unwrap();
            let next = recv_wire_timeout(&mut conn, Duration::from_millis(400)).await;
            let _ = tx.send(next.is_ok());
        });

        let err = b
            .join_invite(&code, "127.0.0.1:19998", |_| true)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, DaemonError::Protocol(msg) if msg.contains("channel authentication failed")),
            "unexpected error: {err:?}"
        );
        let leaked_invite_open = rx.await.unwrap();
        assert!(
            !leaked_invite_open,
            "invitee must not send InviteOpen/bearer secret after failed host ChannelAuth"
        );
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn repair_prompts_include_replacement_key_change_before_confirm_and_audit() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let a = Daemon::init(dir_a.path(), "Alice", PASS).unwrap();
        let b = Daemon::init(dir_b.path(), "Bob", PASS).unwrap();
        let b_listener = b.secure_listener("127.0.0.1:0").await.unwrap();
        let b_addr = b_listener.tcp_local_addr().unwrap().to_string();

        let host1 = PairingHost::start(&a, "127.0.0.1:0", "Alice", 60_000, now_ms(), false)
            .await
            .unwrap();
        let code1 = host1.invite_code().to_string();
        let (h1, j1) = tokio::join!(
            host1.wait_for_peer(|_| true),
            b.join_invite(&code1, &b_addr, |_| true)
        );
        let first_rel_id = h1.unwrap().relationship.id;
        assert_eq!(j1.unwrap().relationship.id, first_rel_id);

        // Simulate both sides having pinned different (older) PQ keys for the peer.
        let fake_pq = Identity::generate();
        for daemon in [&a, &b] {
            let mut store = daemon.lock_store().unwrap();
            let mut stored = store
                .get_relationship_by_agent(if std::ptr::eq(daemon, &a) {
                    b.agent_id()
                } else {
                    a.agent_id()
                })
                .unwrap()
                .unwrap();
            stored.peer_ml_dsa_pub = b64url_encode(fake_pq.ml_dsa_public());
            stored.peer_ml_kem_pub = b64url_encode(fake_pq.ml_kem_public());
            // No valid pinned root baseline: legacy/corrupt rows allow a fresh
            // v3 replacement with SAS (and show pq_keys_changed).
            stored.peer_root_ed25519_pub.clear();
            stored.peer_root_x25519_pub.clear();
            stored.peer_root_ml_dsa_pub.clear();
            store.upsert_relationship(&stored).unwrap();
        }

        let host2 = PairingHost::start(&a, "127.0.0.1:0", "Alice", 60_000, now_ms(), false)
            .await
            .unwrap();
        let code2 = host2.invite_code().to_string();
        let host_prompt = std::sync::Arc::new(std::sync::Mutex::new(None::<PairingPrompt>));
        let join_prompt = std::sync::Arc::new(std::sync::Mutex::new(None::<PairingPrompt>));
        let host_prompt_cb = host_prompt.clone();
        let join_prompt_cb = join_prompt.clone();
        let (h2, j2) = tokio::join!(
            host2.wait_for_peer(move |prompt| {
                *host_prompt_cb.lock().unwrap() = Some(prompt.clone());
                true
            }),
            b.join_invite(&code2, &b_addr, move |prompt| {
                *join_prompt_cb.lock().unwrap() = Some(prompt.clone());
                true
            })
        );
        let host_rel = h2.unwrap();
        let join_rel = j2.unwrap();
        assert_eq!(host_rel.relationship.id, join_rel.relationship.id);
        assert_ne!(host_rel.relationship.id, first_rel_id);

        for prompt in [&host_prompt, &join_prompt] {
            let prompt = prompt
                .lock()
                .unwrap()
                .clone()
                .expect("prompt recorded before confirm");
            let replacement = prompt.replacement.expect("replacement preview present");
            assert_eq!(replacement.old_rel_id, first_rel_id);
            assert_eq!(replacement.new_rel_id, host_rel.relationship.id);
            assert!(replacement.pq_keys_changed);
            assert!(replacement.keys_rotated);
            assert_ne!(
                replacement.old_ml_dsa_fingerprint,
                replacement.new_ml_dsa_fingerprint
            );
            assert!(replacement.new_ml_dsa_fingerprint.starts_with("sha256:"));
        }
        // Host audit carries pq_keys_changed=true.
        let superseded = a
            .audit_events()
            .unwrap()
            .into_iter()
            .filter(|entry| entry.event == "relationship_superseded")
            .collect::<Vec<_>>();
        assert_eq!(superseded.len(), 1);
        let detail: serde_json::Value = serde_json::from_str(&superseded[0].detail_json).unwrap();
        assert_eq!(detail["pq_keys_changed"], true);
        assert_eq!(detail["old_rel_id"], first_rel_id.as_str());
        assert_eq!(
            host_rel.peer_ml_dsa_pub,
            b64url_encode(b.inner.identity.ml_dsa_public())
        );
        assert_eq!(
            join_rel.peer_ml_dsa_pub,
            b64url_encode(a.inner.identity.ml_dsa_public())
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn join_rejects_host_channel_auth_signed_for_another_binding() {
        use peergent_crypto::channel_auth_responder_bytes;
        use peergent_transport::{NoiseListener, NoiseStaticKeys};

        let dir = tempfile::tempdir().unwrap();
        let b = Daemon::init(dir.path(), "Bob", PASS).unwrap();
        let host_identity = Identity::generate();
        let host_keys = NoiseStaticKeys::new(
            &host_identity.x25519_secret_bytes(),
            &host_identity.ml_kem_seed_bytes(),
        );
        let listener = NoiseListener::bind("127.0.0.1:0", &host_keys)
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let endpoint = EndpointDescriptor::tcp(addr.to_string());
        let (code, _) = create_invite(
            &host_identity,
            "ReplayHost",
            std::slice::from_ref(&endpoint),
            "rel-replay",
            60_000,
            now_ms(),
            false,
        )
        .unwrap();

        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let mut conn = Connection::Tcp(
                listener
                    .accept_timeout(Duration::from_secs(5))
                    .await
                    .unwrap(),
            );
            let hello = recv_wire_timeout(&mut conn, Duration::from_secs(2))
                .await
                .unwrap();
            assert!(matches!(hello, WireMessage::ChannelHello {}));
            // Valid hybrid signature, but bound to a different channel binding
            // (as if replayed from another connection/session).
            let wrong_binding_transcript = channel_auth_responder_bytes(&[0u8; 32]);
            let sig = host_identity.sign(SignatureDomain::ChannelAuth, &wrong_binding_transcript);
            send_wire(&mut conn, &WireMessage::ChannelAuth { signature: sig })
                .await
                .unwrap();
            let next = recv_wire_timeout(&mut conn, Duration::from_millis(400)).await;
            let _ = tx.send(next.is_ok());
        });

        let err = b
            .join_invite(&code, "127.0.0.1:19997", |_| true)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, DaemonError::Protocol(msg) if msg.contains("channel authentication failed")),
            "unexpected error: {err:?}"
        );
        assert!(
            !rx.await.unwrap(),
            "replayed/cross-session ChannelAuth must not lead to InviteOpen being sent"
        );
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn host_retries_after_failed_channel_auth_attempts_without_burning_invite() {
        use peergent_transport::{ExpectedTcpPeer, NoiseStaticKeys, connect_tcp};

        let dir_a = tempfile::tempdir().unwrap();
        let host_daemon = Daemon::init(dir_a.path(), "Alice", PASS).unwrap();
        let host = PairingHost::start(
            &host_daemon,
            "127.0.0.1:0",
            "Alice",
            60_000,
            now_ms(),
            false,
        )
        .await
        .unwrap();
        let code = host.invite_code().to_string();
        let payload = decode_invite(&code).unwrap().payload;
        let host_addr = payload
            .endpoints
            .iter()
            .find_map(|endpoint| match endpoint {
                EndpointDescriptor::Tcp { addr } => Some(addr.clone()),
                EndpointDescriptor::Iroh { .. } => None,
            })
            .unwrap();
        let expected_host = ExpectedTcpPeer::new(
            payload.inviter.x25519_pub_bytes().unwrap(),
            payload.inviter.ml_kem_pub_bytes().unwrap(),
        );
        let stray_keys = NoiseStaticKeys::new(&[0x55; 32], &[0x56; 64]);

        let dir_b = tempfile::tempdir().unwrap();
        let b = Daemon::init(dir_b.path(), "Bob", PASS).unwrap();
        let bob_agent_id = b.agent_id().to_string();
        let b_addr = "127.0.0.1:19996".to_string();
        let attacker_and_join = async move {
            // Attempt 1: a valid v3 frame that is not ChannelHello. The host
            // responder must close without sending ChannelAuth.
            let noise = connect_tcp(
                host_addr.as_str(),
                &stray_keys,
                &expected_host,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            let mut conn = Connection::Tcp(noise);
            send_wire(
                &mut conn,
                &WireMessage::Ack {
                    message_id: "stray".to_string(),
                    duplicate: false,
                },
            )
            .await
            .unwrap();
            let reply = recv_wire_timeout(&mut conn, Duration::from_millis(500)).await;
            assert!(
                reply.is_err(),
                "host must close a non-hello attempt without ChannelAuth: {reply:?}"
            );
            drop(conn);

            // Attempt 2: valid hello/ChannelAuth, then disconnects before
            // InviteOpen. The host must keep waiting without burning the invite.
            let noise = connect_tcp(
                host_addr.as_str(),
                &stray_keys,
                &expected_host,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            let mut conn = Connection::Tcp(noise);
            send_wire(&mut conn, &WireMessage::ChannelHello {})
                .await
                .unwrap();
            let reply = recv_wire_timeout(&mut conn, Duration::from_secs(2))
                .await
                .unwrap();
            assert!(
                matches!(reply, WireMessage::ChannelAuth { .. }),
                "unexpected reply: {reply:?}"
            );
            drop(conn);

            let rel = b.join_invite(&code, &b_addr, |_| true).await?;
            Ok::<_, DaemonError>(rel)
        };

        let (host_result, join_result) =
            tokio::join!(host.wait_for_peer(|_| true), attacker_and_join);
        let host_rel = host_result
            .expect("host must still accept the legitimate invitee after failed auth attempts");
        let join_rel =
            join_result.expect("legitimate invitee pairs after failed channel-auth attempts");
        assert_eq!(host_rel.relationship.id, join_rel.relationship.id);
        assert_eq!(host_rel.relationship.peer_agent_id, bob_agent_id);
        assert_eq!(host_daemon.list_peers().unwrap().len(), 1);
    }

    async fn raw_stale_open(
        host_payload: &InvitePayload,
        secret: &[u8; 32],
        host_addr: &str,
        stale: &Identity,
        stale_listen: &str,
    ) -> WireMessage {
        use peergent_crypto::secret_hash_hex;
        let stale_keys = peergent_transport::NoiseStaticKeys::new(
            &stale.x25519_secret_bytes(),
            &stale.ml_kem_seed_bytes(),
        );
        let expected_host = peergent_transport::ExpectedTcpPeer::new(
            host_payload.inviter.x25519_pub_bytes().unwrap(),
            host_payload.inviter.ml_kem_pub_bytes().unwrap(),
        );
        let noise = peergent_transport::connect_tcp(
            host_addr,
            &stale_keys,
            &expected_host,
            PAIRING_TIMEOUT,
        )
        .await
        .unwrap();
        let mut conn = Connection::Tcp(noise);
        crate::wire::initiator_channel_auth(
            &mut conn,
            &host_payload.inviter.ed25519_pub_bytes().unwrap(),
            &host_payload.inviter.ml_dsa_pub_bytes().unwrap(),
            crate::wire::IO_TIMEOUT,
        )
        .await
        .unwrap();
        let binding = conn.channel_binding();
        let secret_hash = secret_hash_hex(secret);
        let transcript_sig = stale.sign(
            SignatureDomain::PairOpen,
            &pair_open_signing_bytes(&binding, &secret_hash),
        );
        let identity = stale.public_identity("Alice", vec![EndpointDescriptor::tcp(stale_listen)]);
        send_wire(
            &mut conn,
            &WireMessage::InviteOpen {
                secret_b64: b64url_encode(secret),
                identity,
                transcript_sig,
            },
        )
        .await
        .unwrap();
        recv_wire_timeout(&mut conn, Duration::from_secs(5))
            .await
            .unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn host_rejects_stale_rollback_swap_and_skipped_generation_without_consuming_invite() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let a0 = Daemon::init(dir_a.path(), "Alice", PASS).unwrap();
        let b = Daemon::init(dir_b.path(), "Bob", PASS).unwrap();

        // Pair gen0, then capture stale identities with the same root anchor.
        let host0 = PairingHost::start(&a0, "127.0.0.1:0", "Alice", 60_000, now_ms(), false)
            .await
            .unwrap();
        let code0 = host0.invite_code().to_string();
        let (h0, j0) = tokio::join!(
            host0.wait_for_peer(|_| true),
            b.join_invite(&code0, "127.0.0.1:19901", |_| true)
        );
        h0.unwrap();
        j0.unwrap();
        drop(host0);

        let a0_identity = peergent_crypto::decrypt_keystore(
            &std::fs::read_to_string(dir_a.path().join("identity.json")).unwrap(),
            PASS,
        )
        .unwrap();
        let stale0 = Identity::from_secret_material(
            &a0_identity.ed25519_secret_bytes(),
            &a0_identity.x25519_secret_bytes(),
            &a0_identity.ml_dsa_seed_bytes(),
            &a0_identity.ml_kem_seed_bytes(),
        )
        .unwrap();
        let stale1 = stale0.rotate().unwrap();
        let stale2 = stale1.rotate().unwrap();

        // Legitimately rotate Alice to gen1 and re-pair so B is pinned at gen1.
        let (a1, _) = a0.rotate_identity(PASS, 2_000).unwrap();
        let host1 = PairingHost::start(&b, "127.0.0.1:0", "Bob", 60_000, now_ms(), false)
            .await
            .unwrap();
        let code1 = host1.invite_code().to_string();
        let (h1, j1) = tokio::join!(
            host1.wait_for_peer(|_| true),
            a1.join_invite(&code1, "127.0.0.1:19902", |_| true)
        );
        let pinned = h1.unwrap();
        j1.unwrap();
        assert_eq!(pinned.peer_key_generation, 1);

        // Host a fresh invite and receive raw stale opens (no invitee-side precheck).
        let host2 = PairingHost::start(&b, "127.0.0.1:0", "Bob", 60_000, now_ms(), false)
            .await
            .unwrap();
        let code2 = host2.invite_code().to_string();
        let decoded = decode_invite(&code2).unwrap();
        let payload = decoded.payload.clone();
        let secret = decoded.secret;
        let host_addr = payload
            .endpoints
            .iter()
            .find_map(|endpoint| match endpoint {
                EndpointDescriptor::Tcp { addr } => Some(addr.clone()),
                EndpointDescriptor::Iroh { .. } => None,
            })
            .unwrap();
        let prompt_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let prompt_count_cb = prompt_count.clone();
        let host_task = async {
            host2
                .wait_for_peer(move |prompt| {
                    prompt_count_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    prompt.replacement.is_some()
                })
                .await
        };
        let client_task = async {
            for (label, stale) in [
                ("rollback", &stale0),
                ("same-generation swap", &stale1),
                ("skipped generation", &stale2),
            ] {
                let reply =
                    raw_stale_open(&payload, &secret, &host_addr, stale, "127.0.0.1:19903").await;
                match reply {
                    WireMessage::PairingReject { reason } => {
                        assert_eq!(reason, "pairing rejected", "{label}");
                    }
                    other => panic!("{label}: expected pairing_reject, got {other:?}"),
                }
            }
            // Invite remained unconsumed: a legitimate gen1 invitee now succeeds.
            a1.join_invite(&code2, "127.0.0.1:19904", |_| true).await
        };
        let (host_result, join_result) = tokio::join!(host_task, client_task);
        let active = host_result.unwrap();
        let joined = join_result.unwrap();
        assert_eq!(active.relationship.id, joined.relationship.id);
        assert_eq!(active.peer_key_generation, 1);
        assert_eq!(
            prompt_count.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "stale opens must be rejected before any SAS prompt"
        );
    }
}
