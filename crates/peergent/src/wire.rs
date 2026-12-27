use std::time::Duration;

use peergent_core::MessageEnvelope;
use peergent_crypto::PublicIdentity;
use peergent_transport::Connection;
use serde::{Deserialize, Serialize};

use crate::error::DaemonError;

/// Timeout for a single wire read/write on an established pairing or message connection.
pub(crate) const IO_TIMEOUT: Duration = Duration::from_secs(15);
/// Timeout for the pairing handshake exchange.
pub(crate) const PAIRING_TIMEOUT: Duration = Duration::from_secs(120);
/// Timeout for a single incoming pairing connection handshake + first frame.
pub(crate) const PAIRING_ACCEPT_TIMEOUT: Duration = Duration::from_secs(10);
/// Human confirmation (SAS) can take minutes; wait this long for the peer's
/// signed confirmation once a human is involved.
pub(crate) const HUMAN_CONFIRM_TIMEOUT: Duration = Duration::from_secs(300);

/// Messages exchanged over a Noise connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum WireMessage {
    InviteOpen {
        secret_b64: String,
        identity: PublicIdentity,
        transcript_sig: String,
    },
    InviteAccepted {
        rel_id: String,
    },
    PairingConfirm {
        rel_id: String,
        binding_b64: String,
        signature: String,
    },
    /// Final acknowledgement from the invitee after it verified the host's
    /// signed confirmation. The host persists the relationship only after
    /// receiving it, so a host whose human confirmed after the invitee timed
    /// out can never end up active alone.
    PairingFinal {
        rel_id: String,
    },
    /// Host acknowledgement sent after it persisted the relationship; the
    /// invitee persists only after receiving this.
    PairingComplete {
        rel_id: String,
    },
    PairingReject {
        reason: String,
    },
    Envelope {
        envelope: MessageEnvelope,
    },
    Ack {
        message_id: String,
        duplicate: bool,
    },
    Error {
        message: String,
    },
}

/// The pairing transcript signed by both identities, bound to the transport
/// channel binding (Noise handshake hash or iroh TLS exporter) and the
/// one-time invite secret hash.
pub(crate) fn pair_open_signing_bytes(handshake_hash: &[u8; 32], secret_hash_hex: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    out.extend_from_slice(b"peergent/pair/open/v2\0");
    out.extend_from_slice(hex::encode(handshake_hash).as_bytes());
    out.push(b'\n');
    out.extend_from_slice(secret_hash_hex.as_bytes());
    out
}

/// The confirmation transcript signed by both identities once a human accepts
/// the SAS. Bound to the channel binding and the relationship id.
pub(crate) fn pair_confirm_signing_bytes(handshake_hash: &[u8; 32], rel_id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    out.extend_from_slice(b"peergent/pair/confirm/v2\0");
    out.extend_from_slice(hex::encode(handshake_hash).as_bytes());
    out.push(b'\n');
    out.extend_from_slice(rel_id.as_bytes());
    out
}

pub(crate) async fn send_wire(
    conn: &mut Connection,
    message: &WireMessage,
) -> Result<(), DaemonError> {
    tokio::time::timeout(IO_TIMEOUT, conn.send_json(message))
        .await
        .map_err(|_| DaemonError::Timeout)?
        .map_err(DaemonError::Transport)
}

pub(crate) async fn recv_wire(conn: &mut Connection) -> Result<WireMessage, DaemonError> {
    recv_wire_timeout(conn, IO_TIMEOUT).await
}

pub(crate) async fn recv_wire_timeout(
    conn: &mut Connection,
    max_wait: Duration,
) -> Result<WireMessage, DaemonError> {
    let message: WireMessage = tokio::time::timeout(max_wait, conn.recv_json())
        .await
        .map_err(|_| DaemonError::Timeout)?
        .map_err(DaemonError::Transport)?;
    Ok(message)
}

/// Best-effort send of a rejection/error frame before closing a connection.
pub(crate) async fn best_effort_send(conn: &mut Connection, message: WireMessage) {
    let _ = tokio::time::timeout(IO_TIMEOUT, conn.send_json(&message)).await;
}

pub(crate) fn decode_b64_32(value: &str, what: &str) -> Result<[u8; 32], DaemonError> {
    let bytes = peergent_crypto::b64url_decode(value)
        .map_err(|e| DaemonError::Protocol(format!("invalid {what}: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| DaemonError::Protocol(format!("{what} must be 32 bytes")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use peergent_core::EndpointDescriptor;
    use peergent_crypto::Identity;

    #[test]
    fn wire_messages_reject_unknown_fields_including_v1_listen_addr() {
        let identity = Identity::generate()
            .public_identity("Bob", vec![EndpointDescriptor::tcp("127.0.0.1:7778")]);
        let v1 = serde_json::json!({
            "type": "invite_open",
            "secret_b64": "AAAA",
            "identity": identity,
            "listen_addr": "127.0.0.1:7778",
            "transcript_sig": "sig"
        });
        assert!(serde_json::from_value::<WireMessage>(v1).is_err());

        let v2 = serde_json::json!({
            "type": "invite_open",
            "secret_b64": "AAAA",
            "identity": identity,
            "transcript_sig": "sig"
        });
        assert!(serde_json::from_value::<WireMessage>(v2).is_ok());

        let bad_confirm = serde_json::json!({
            "type": "pairing_confirm",
            "rel_id": "r",
            "binding_b64": "x",
            "signature": "s",
            "extra": true
        });
        assert!(serde_json::from_value::<WireMessage>(bad_confirm).is_err());
    }
}
