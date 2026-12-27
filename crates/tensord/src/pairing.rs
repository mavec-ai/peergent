use serde_json::json;
use tensord_crypto::{
    InvitePayload, Sas, b64url_decode, b64url_encode, create_invite, decode_invite, derive_sas,
    invite_secret_hash_hex, verify_signature,
};
use tensord_store::StoredRelationship;
use tensord_transport::{SecureConnection, SecureListener, connect};

use crate::{
    daemon::{Daemon, new_relationship_for_pairing},
    error::DaemonError,
    util::now_ms,
    wire::{
        PAIRING_TIMEOUT, WireMessage, best_effort_send, pair_confirm_signing_bytes,
        pair_open_signing_bytes, recv_wire, send_wire,
    },
};

/// Host side of one pairing session. Owns the listener bound before the invite
/// is created so the invite always embeds the real listening port.
pub struct PairingHost {
    daemon: Daemon,
    listener: SecureListener,
    code: String,
    payload: InvitePayload,
    secret_hash: String,
}

async fn reject_with(conn: &mut SecureConnection, reason: &str) {
    best_effort_send(
        conn,
        WireMessage::PairingReject {
            reason: reason.to_string(),
        },
    )
    .await;
}

impl PairingHost {
    /// Bind a listener and create a signed single-use invite for it.
    ///
    /// `ttl_ms` is the invite lifetime; `now_ms` is the creation time.
    pub async fn start(
        daemon: &Daemon,
        listen_addr: &str,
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
        let secret = *daemon.inner.identity.x25519_secret_bytes();
        let listener = SecureListener::bind(listen_addr, &secret).await?;
        let local = listener.local_addr()?.to_string();
        let rel_id = format!("rel_{}", uuid::Uuid::new_v4().simple());
        let (code, secret_hash) = create_invite(
            &daemon.inner.identity,
            display_name,
            &local,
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

    /// The full `tensord://pair#...` invite code.
    pub fn invite_code(&self) -> &str {
        &self.code
    }

    /// The signed invite payload embedded in the code.
    pub fn invite_payload(&self) -> &InvitePayload {
        &self.payload
    }

    /// The listener bound for this pairing session (can be reused for inbound
    /// message handling after pairing).
    pub fn listener(&self) -> &SecureListener {
        &self.listener
    }

    /// Wait for one invitee, run the full mutual pairing protocol, and return
    /// the active relationship.
    ///
    /// The relationship is only persisted after:
    /// 1. the invite secret matches an unexpired invite and is atomically consumed,
    /// 2. the invitee's public identity matches its Noise static key and signs
    ///    the pairing transcript,
    /// 3. the invitee sends a signed confirmation after seeing the SAS, and
    /// 4. the host's own `confirm_sas` callback also accepts the SAS.
    pub async fn wait_for_peer<F>(&self, confirm_sas: F) -> Result<StoredRelationship, DaemonError>
    where
        F: FnOnce(&Sas) -> bool,
    {
        let mut conn = self.listener.accept_timeout(PAIRING_TIMEOUT).await?;
        let first = recv_wire(&mut conn).await?;
        let (secret_b64, identity, listen_addr, transcript_sig) = match first {
            WireMessage::InviteOpen {
                secret_b64,
                identity,
                listen_addr,
                transcript_sig,
            } => (secret_b64, identity, listen_addr, transcript_sig),
            other => {
                best_effort_send(
                    &mut conn,
                    WireMessage::Error {
                        message: "expected invite_open".to_string(),
                    },
                )
                .await;
                return Err(DaemonError::Protocol(format!(
                    "expected invite_open, got {}",
                    wire_kind(&other)
                )));
            }
        };

        let now = now_ms();
        let secret_bytes =
            b64url_decode(&secret_b64).map_err(|_| DaemonError::InviteUnavailable)?;
        let secret: [u8; 32] = secret_bytes
            .try_into()
            .map_err(|_| DaemonError::InviteUnavailable)?;
        let secret_hash_now = invite_secret_hash_hex(&secret);
        if secret_hash_now != self.secret_hash || now >= self.payload.expires_at_ms {
            let _ = self.daemon.audit(
                "pairing_rejected",
                json!({"rel_id": self.payload.rel_id, "reason": "invite unavailable"}),
                now,
            );
            reject_with(&mut conn, "invite unavailable or expired").await;
            return Err(DaemonError::InviteUnavailable);
        }

        if let Err(err) = identity.validate() {
            reject_with(&mut conn, "invalid peer identity").await;
            return Err(DaemonError::PeerRejected(format!(
                "invalid peer identity: {err}"
            )));
        }
        if identity.agent_id == self.daemon.agent_id() {
            reject_with(&mut conn, "cannot pair with self").await;
            return Err(DaemonError::PeerRejected(
                "cannot pair an agent with itself".to_string(),
            ));
        }
        let peer_x25519 = match identity.x25519_pub_bytes() {
            Ok(key) => key,
            Err(err) => {
                reject_with(&mut conn, "invalid peer key").await;
                return Err(DaemonError::PeerRejected(format!(
                    "invalid peer x25519 key: {err}"
                )));
            }
        };
        if peer_x25519 != conn.remote_static() {
            reject_with(&mut conn, "noise key does not match identity").await;
            return Err(DaemonError::PeerRejected(
                "peer Noise static key does not match its claimed identity".to_string(),
            ));
        }
        if listen_addr.trim().is_empty()
            || identity.listen_addr.as_deref() != Some(listen_addr.as_str())
        {
            reject_with(&mut conn, "invalid listen address").await;
            return Err(DaemonError::PeerRejected(
                "peer listen address is missing or inconsistent".to_string(),
            ));
        }
        let peer_ed25519 = match identity.ed25519_pub_bytes() {
            Ok(key) => key,
            Err(err) => {
                reject_with(&mut conn, "invalid peer key").await;
                return Err(DaemonError::PeerRejected(format!(
                    "invalid peer ed25519 key: {err}"
                )));
            }
        };
        let handshake_hash = conn.handshake_hash();
        if verify_signature(
            &peer_ed25519,
            &pair_open_signing_bytes(&handshake_hash, &secret_hash_now),
            &transcript_sig,
        )
        .is_err()
        {
            reject_with(&mut conn, "invalid pairing transcript signature").await;
            return Err(DaemonError::PeerRejected(
                "invalid pairing transcript signature".to_string(),
            ));
        }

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

        match recv_wire(&mut conn).await? {
            WireMessage::PairingConfirm {
                rel_id,
                handshake_hash_b64,
                signature,
            } => {
                if rel_id != self.payload.rel_id {
                    reject_with(&mut conn, "relationship mismatch").await;
                    return Err(DaemonError::PeerRejected(
                        "pairing confirmation names a different relationship".to_string(),
                    ));
                }
                let claimed_hash = match b64url_decode(&handshake_hash_b64) {
                    Ok(bytes) => bytes,
                    Err(_) => {
                        reject_with(&mut conn, "invalid confirmation encoding").await;
                        return Err(DaemonError::PeerRejected(
                            "invalid handshake hash encoding".to_string(),
                        ));
                    }
                };
                if claimed_hash.as_slice() != handshake_hash.as_slice() {
                    reject_with(&mut conn, "handshake hash mismatch").await;
                    return Err(DaemonError::PeerRejected(
                        "pairing confirmation handshake hash mismatch".to_string(),
                    ));
                }
                if verify_signature(
                    &peer_ed25519,
                    &pair_confirm_signing_bytes(&handshake_hash, &rel_id),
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

        let sas = derive_sas(&handshake_hash);
        if !confirm_sas(&sas) {
            let _ = self.daemon.audit(
                "pairing_rejected",
                json!({"rel_id": self.payload.rel_id, "reason": "sas rejected by host"}),
                now,
            );
            reject_with(&mut conn, "SAS rejected by host").await;
            return Err(DaemonError::SasRejected);
        }

        let host_signature = self.daemon.inner.identity.sign(&pair_confirm_signing_bytes(
            &handshake_hash,
            &self.payload.rel_id,
        ));
        send_wire(
            &mut conn,
            &WireMessage::PairingConfirm {
                rel_id: self.payload.rel_id.clone(),
                handshake_hash_b64: b64url_encode(handshake_hash),
                signature: host_signature,
            },
        )
        .await?;

        let relationship = new_relationship_for_pairing(&self.payload.rel_id, &identity, now)?;
        let stored = StoredRelationship {
            relationship,
            peer_ed25519_pub: identity.ed25519_pub.clone(),
            peer_x25519_pub: identity.x25519_pub.clone(),
            peer_listen_addr: Some(listen_addr),
        };
        {
            let mut store = self.daemon.lock_store()?;
            store.upsert_relationship(&stored)?;
        }
        self.daemon.audit(
            "pairing_completed",
            json!({
                "rel_id": stored.relationship.id,
                "peer_agent_id": stored.relationship.peer_agent_id,
                "role": "host",
            }),
            now,
        )?;
        Ok(stored)
    }
}

impl Daemon {
    /// Dial an invite, run the mutual pairing protocol, and return the active
    /// relationship. `my_listen_addr` is advertised to the host for later
    /// inbound delivery.
    ///
    /// The relationship is persisted only after the host also sends a signed
    /// confirmation; a rejection from either side leaves nothing paired.
    pub async fn join_invite<F>(
        &self,
        code: &str,
        my_listen_addr: &str,
        confirm_sas: F,
    ) -> Result<StoredRelationship, DaemonError>
    where
        F: FnOnce(&Sas) -> bool,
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
        if my_listen_addr.trim().is_empty() {
            return Err(DaemonError::InvalidRequest(
                "listen address must not be empty".to_string(),
            ));
        }
        let inviter_x25519 = payload
            .inviter
            .x25519_pub_bytes()
            .map_err(|e| DaemonError::InvalidRequest(e.to_string()))?;
        let inviter_ed25519 = payload
            .inviter
            .ed25519_pub_bytes()
            .map_err(|e| DaemonError::InvalidRequest(e.to_string()))?;

        let local_secret = *self.inner.identity.x25519_secret_bytes();
        let mut conn = connect(
            payload.listen_addr.as_str(),
            &local_secret,
            &inviter_x25519,
            PAIRING_TIMEOUT,
        )
        .await?;
        let handshake_hash = conn.handshake_hash();
        let secret_hash = invite_secret_hash_hex(&decoded.secret);
        let my_identity = self
            .inner
            .identity
            .public_identity(self.display_name(), Some(my_listen_addr.to_string()));
        let transcript_sig = self
            .inner
            .identity
            .sign(&pair_open_signing_bytes(&handshake_hash, &secret_hash));
        send_wire(
            &mut conn,
            &WireMessage::InviteOpen {
                secret_b64: b64url_encode(decoded.secret),
                identity: my_identity,
                listen_addr: my_listen_addr.to_string(),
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

        let sas = derive_sas(&handshake_hash);
        if !confirm_sas(&sas) {
            let _ = self.audit(
                "pairing_rejected",
                json!({"rel_id": payload.rel_id, "reason": "sas rejected by invitee"}),
                now,
            );
            reject_with(&mut conn, "SAS rejected by invitee").await;
            return Err(DaemonError::SasRejected);
        }
        let confirm_sig = self.inner.identity.sign(&pair_confirm_signing_bytes(
            &handshake_hash,
            &payload.rel_id,
        ));
        send_wire(
            &mut conn,
            &WireMessage::PairingConfirm {
                rel_id: payload.rel_id.clone(),
                handshake_hash_b64: b64url_encode(handshake_hash),
                signature: confirm_sig,
            },
        )
        .await?;

        match recv_wire(&mut conn).await? {
            WireMessage::PairingConfirm {
                rel_id,
                handshake_hash_b64,
                signature,
            } => {
                if rel_id != payload.rel_id {
                    return Err(DaemonError::PeerRejected(
                        "host confirmed a different relationship id".to_string(),
                    ));
                }
                let claimed_hash = b64url_decode(&handshake_hash_b64).map_err(|_| {
                    DaemonError::PeerRejected("invalid handshake hash encoding".to_string())
                })?;
                if claimed_hash.as_slice() != handshake_hash.as_slice() {
                    return Err(DaemonError::PeerRejected(
                        "host confirmation handshake hash mismatch".to_string(),
                    ));
                }
                verify_signature(
                    &inviter_ed25519,
                    &pair_confirm_signing_bytes(&handshake_hash, &rel_id),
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

        let relationship = new_relationship_for_pairing(&payload.rel_id, &payload.inviter, now)?;
        let stored = StoredRelationship {
            relationship,
            peer_ed25519_pub: payload.inviter.ed25519_pub.clone(),
            peer_x25519_pub: payload.inviter.x25519_pub.clone(),
            peer_listen_addr: Some(payload.listen_addr.clone()),
        };
        {
            let mut store = self.lock_store()?;
            store.upsert_relationship(&stored)?;
        }
        self.audit(
            "pairing_completed",
            json!({
                "rel_id": stored.relationship.id,
                "peer_agent_id": stored.relationship.peer_agent_id,
                "role": "invitee",
            }),
            now,
        )?;
        Ok(stored)
    }
}

fn wire_kind(message: &WireMessage) -> &'static str {
    match message {
        WireMessage::InviteOpen { .. } => "invite_open",
        WireMessage::InviteAccepted { .. } => "invite_accepted",
        WireMessage::PairingConfirm { .. } => "pairing_confirm",
        WireMessage::PairingReject { .. } => "pairing_reject",
        WireMessage::Envelope { .. } => "envelope",
        WireMessage::Ack { .. } => "ack",
        WireMessage::Error { .. } => "error",
    }
}
