use std::{fmt, time::Duration};

use peergent_core::{HybridSignature, MessageEnvelope, PROTOCOL_VERSION};
use peergent_crypto::{Identity, PublicIdentity, SignatureDomain, verify_hybrid_signature};
pub(crate) use peergent_crypto::{
    channel_auth_responder_bytes, pair_confirm_signing_bytes, pair_open_signing_bytes,
};
use peergent_transport::Connection;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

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

/// Wire wrapper version (protocol v3).
pub const WIRE_PROTOCOL_VERSION: u32 = PROTOCOL_VERSION;

/// Secret identity bundle carried by `device_enroll_bundle`. Redacted `Debug`
/// and zeroized on drop; serialized transparently as a JSON string.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretBundleWire(Zeroizing<String>);

impl SecretBundleWire {
    pub fn new(bundle: Zeroizing<String>) -> Self {
        Self(bundle)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretBundleWire {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl Serialize for SecretBundleWire {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for SecretBundleWire {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bundle = String::deserialize(deserializer)?;
        Ok(Self(Zeroizing::new(bundle)))
    }
}

/// Messages exchanged over a Peergent connection.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum WireMessage {
    /// First dialer frame; wakes the iroh bidirectional stream and triggers the
    /// responder's hybrid channel-auth proof. Carries no sensitive data.
    ChannelHello {},
    /// Responder's hybrid signature over the per-connection channel-auth transcript.
    ChannelAuth {
        signature: HybridSignature,
    },
    InviteOpen {
        secret_b64: String,
        identity: PublicIdentity,
        transcript_sig: HybridSignature,
    },
    InviteAccepted {
        rel_id: String,
    },
    PairingConfirm {
        rel_id: String,
        binding_b64: String,
        signature: HybridSignature,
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
    DeviceEnrollOpen {
        secret_b64: String,
        identity: PublicIdentity,
        device_id: String,
        device_name: String,
        transcript_sig: HybridSignature,
    },
    DeviceEnrollConfirm {
        signature: HybridSignature,
    },
    DeviceEnrollBundle {
        bundle: SecretBundleWire,
    },
    DeviceEnrollComplete {
        signature: HybridSignature,
    },
    DeviceEnrollAck {},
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

impl fmt::Debug for WireMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Redact bearer secrets carried in wire frames (invite/enrollment secrets
        // and the secret bundle); other fields are safe metadata/signatures/envelopes.
        match self {
            Self::ChannelHello {} => f.write_str("ChannelHello"),
            Self::ChannelAuth { signature } => f
                .debug_struct("ChannelAuth")
                .field("signature", signature)
                .finish(),
            Self::InviteOpen {
                secret_b64: _,
                identity,
                transcript_sig,
            } => f
                .debug_struct("InviteOpen")
                .field("secret_b64", &"<redacted>")
                .field("identity", identity)
                .field("transcript_sig", transcript_sig)
                .finish(),
            Self::InviteAccepted { rel_id } => f
                .debug_struct("InviteAccepted")
                .field("rel_id", rel_id)
                .finish(),
            Self::PairingConfirm {
                rel_id,
                binding_b64,
                signature,
            } => f
                .debug_struct("PairingConfirm")
                .field("rel_id", rel_id)
                .field("binding_b64", binding_b64)
                .field("signature", signature)
                .finish(),
            Self::PairingFinal { rel_id } => f
                .debug_struct("PairingFinal")
                .field("rel_id", rel_id)
                .finish(),
            Self::PairingComplete { rel_id } => f
                .debug_struct("PairingComplete")
                .field("rel_id", rel_id)
                .finish(),
            Self::PairingReject { reason } => f
                .debug_struct("PairingReject")
                .field("reason", reason)
                .finish(),
            Self::DeviceEnrollOpen {
                secret_b64: _,
                identity,
                device_id,
                device_name,
                transcript_sig,
            } => f
                .debug_struct("DeviceEnrollOpen")
                .field("secret_b64", &"<redacted>")
                .field("identity", identity)
                .field("device_id", device_id)
                .field("device_name", device_name)
                .field("transcript_sig", transcript_sig)
                .finish(),
            Self::DeviceEnrollConfirm { signature } => f
                .debug_struct("DeviceEnrollConfirm")
                .field("signature", signature)
                .finish(),
            Self::DeviceEnrollBundle { bundle } => f
                .debug_struct("DeviceEnrollBundle")
                .field("bundle", bundle)
                .finish(),
            Self::DeviceEnrollComplete { signature } => f
                .debug_struct("DeviceEnrollComplete")
                .field("signature", signature)
                .finish(),
            Self::DeviceEnrollAck {} => f.write_str("DeviceEnrollAck"),
            Self::Envelope { envelope } => f
                .debug_struct("Envelope")
                .field("envelope", envelope)
                .finish(),
            Self::Ack {
                message_id,
                duplicate,
            } => f
                .debug_struct("Ack")
                .field("message_id", message_id)
                .field("duplicate", duplicate)
                .finish(),
            Self::Error { message } => f.debug_struct("Error").field("message", message).finish(),
        }
    }
}

/// Strict versioned wire frame (`{"v":3,"message":{...}}`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireFrame {
    v: u32,
    message: WireMessage,
}

/// Serialize a wire message inside the strict v3 frame wrapper.
pub fn serialize_wire_frame(message: &WireMessage) -> Result<Vec<u8>, DaemonError> {
    let frame = WireFrame {
        v: WIRE_PROTOCOL_VERSION,
        message: message.clone(),
    };
    serde_json::to_vec(&frame).map_err(DaemonError::Json)
}

/// Parse and strictly validate one wire frame. Checks the top-level version and
/// (for envelope frames) the envelope version before typed deserialization, so
/// legacy/v2 frames fail with clear protocol errors before any state change.
pub fn parse_wire_frame(bytes: &[u8]) -> Result<WireMessage, DaemonError> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|e| DaemonError::Protocol(format!("invalid wire frame: {e}")))?;
    let object = value.as_object().ok_or_else(|| {
        DaemonError::Protocol("invalid wire frame: expected JSON object".to_string())
    })?;
    match object.get("v") {
        None | Some(Value::Null) => {
            return Err(DaemonError::Protocol(
                "missing wire protocol version; protocol v3 required".to_string(),
            ));
        }
        Some(Value::Number(n)) if n.as_u64() == Some(u64::from(WIRE_PROTOCOL_VERSION)) => {}
        Some(_) => {
            return Err(DaemonError::Protocol(
                "unsupported wire protocol version; protocol v3 required".to_string(),
            ));
        }
    }
    if let Some(message) = object.get("message").and_then(Value::as_object)
        && message.get("type").and_then(Value::as_str) == Some("envelope")
    {
        let envelope = message
            .get("envelope")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                DaemonError::Protocol("invalid wire frame: missing envelope object".to_string())
            })?;
        match envelope.get("v").and_then(Value::as_u64) {
            Some(3) => {}
            Some(version) => {
                return Err(DaemonError::Protocol(format!(
                    "unsupported envelope version {version}; protocol v3 requires v=3"
                )));
            }
            None => {
                return Err(DaemonError::Protocol(
                    "missing envelope version; protocol v3 requires v=3".to_string(),
                ));
            }
        }
    }
    let frame: WireFrame = serde_json::from_value(value)
        .map_err(|e| DaemonError::Protocol(format!("invalid wire frame: {e}")))?;
    if frame.v != WIRE_PROTOCOL_VERSION {
        return Err(DaemonError::Protocol(
            "unsupported wire protocol version; protocol v3 required".to_string(),
        ));
    }
    Ok(frame.message)
}

pub(crate) async fn send_wire(
    conn: &mut Connection,
    message: &WireMessage,
) -> Result<(), DaemonError> {
    let bytes = Zeroizing::new(serialize_wire_frame(message)?);
    tokio::time::timeout(IO_TIMEOUT, conn.send_bytes(&bytes))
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
    let bytes = Zeroizing::new(
        tokio::time::timeout(max_wait, conn.recv_bytes())
            .await
            .map_err(|_| DaemonError::Timeout)?
            .map_err(DaemonError::Transport)?,
    );
    parse_wire_frame(&bytes)
}

/// Best-effort send of a rejection/error frame before closing a connection.
pub(crate) async fn best_effort_send(conn: &mut Connection, message: WireMessage) {
    let _ = tokio::time::timeout(IO_TIMEOUT, async {
        let bytes = Zeroizing::new(serialize_wire_frame(&message)?);
        conn.send_bytes(&bytes).await.map_err(DaemonError::from)
    })
    .await;
}

/// Responder side of the mandatory v3 channel authentication: expect the
/// dialer's `channel_hello` first, then send our `channel_auth` hybrid signature
/// over the per-connection channel-auth transcript. No application data is
/// read or state changed before this completes.
pub(crate) async fn responder_channel_auth(
    conn: &mut Connection,
    identity: &Identity,
    max_wait: Duration,
) -> Result<(), DaemonError> {
    let first = match recv_wire_timeout(conn, max_wait).await {
        Ok(message) => message,
        Err(err) => {
            conn.close();
            return Err(err);
        }
    };
    match first {
        WireMessage::ChannelHello {} => {}
        other => {
            conn.close();
            return Err(DaemonError::Protocol(format!(
                "expected channel_hello, got {}",
                wire_kind(&other)
            )));
        }
    }
    let transcript = channel_auth_responder_bytes(&conn.channel_binding());
    let signature = identity.sign(SignatureDomain::ChannelAuth, &transcript);
    if let Err(err) = send_wire(conn, &WireMessage::ChannelAuth { signature }).await {
        conn.close();
        return Err(err);
    }
    Ok(())
}

/// Dialer side of mandatory v3 channel authentication: send `channel_hello`, read
/// the responder's `channel_auth`, and verify its hybrid Ed25519+ML-DSA-65
/// signature against the expected pinned/claimed responder keys *before* the
/// caller emits an invite secret or envelope.
///
/// `max_wait` bounds the `channel_auth` wait (the dial race passes its remaining
/// attempt budget, capped at `IO_TIMEOUT`). A timeout while awaiting
/// `channel_auth` is a channel-auth failure (`Protocol`, non-queueable), not a
/// generic unreachable-peer timeout: once the transport connected and
/// `channel_hello` was sent, a responder that never authenticates must fail
/// closed rather than trigger Postbox fallback.
pub(crate) async fn initiator_channel_auth(
    conn: &mut Connection,
    expected_ed25519: &[u8; 32],
    expected_ml_dsa: &[u8; 1952],
    max_wait: Duration,
) -> Result<(), DaemonError> {
    match tokio::time::timeout(max_wait, send_wire(conn, &WireMessage::ChannelHello {})).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            conn.close();
            return Err(channel_auth_failed(format!(
                "failed to send channel_hello: {err}"
            )));
        }
        Err(_) => {
            conn.close();
            return Err(channel_auth_failed(
                "timed out sending channel_hello".to_string(),
            ));
        }
    }
    let message = match recv_wire_timeout(conn, max_wait).await {
        Ok(message) => message,
        Err(DaemonError::Timeout) => {
            conn.close();
            return Err(channel_auth_failed(
                "timed out waiting for channel_auth".to_string(),
            ));
        }
        Err(err) => {
            conn.close();
            return Err(channel_auth_failed(err.to_string()));
        }
    };
    let WireMessage::ChannelAuth { signature } = message else {
        conn.close();
        return Err(channel_auth_failed(format!(
            "expected channel_auth, got {}",
            wire_kind(&message)
        )));
    };
    let transcript = channel_auth_responder_bytes(&conn.channel_binding());
    if verify_hybrid_signature(
        expected_ed25519,
        expected_ml_dsa,
        SignatureDomain::ChannelAuth,
        &transcript,
        &signature,
    )
    .is_err()
    {
        conn.close();
        return Err(channel_auth_failed(
            "invalid responder hybrid signature".to_string(),
        ));
    }
    Ok(())
}

fn channel_auth_failed(detail: String) -> DaemonError {
    DaemonError::Protocol(format!("channel authentication failed: {detail}"))
}

pub(crate) fn wire_kind(message: &WireMessage) -> &'static str {
    match message {
        WireMessage::ChannelHello {} => "channel_hello",
        WireMessage::ChannelAuth { .. } => "channel_auth",
        WireMessage::InviteOpen { .. } => "invite_open",
        WireMessage::InviteAccepted { .. } => "invite_accepted",
        WireMessage::PairingConfirm { .. } => "pairing_confirm",
        WireMessage::PairingFinal { .. } => "pairing_final",
        WireMessage::PairingComplete { .. } => "pairing_complete",
        WireMessage::PairingReject { .. } => "pairing_reject",
        WireMessage::DeviceEnrollOpen { .. } => "device_enroll_open",
        WireMessage::DeviceEnrollConfirm { .. } => "device_enroll_confirm",
        WireMessage::DeviceEnrollBundle { .. } => "device_enroll_bundle",
        WireMessage::DeviceEnrollComplete { .. } => "device_enroll_complete",
        WireMessage::DeviceEnrollAck {} => "device_enroll_ack",
        WireMessage::Envelope { .. } => "envelope",
        WireMessage::Ack { .. } => "ack",
        WireMessage::Error { .. } => "error",
    }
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

    fn bob_identity() -> PublicIdentity {
        Identity::generate().public_identity("Bob", vec![EndpointDescriptor::tcp("127.0.0.1:7778")])
    }

    fn envelope_json() -> Value {
        let peer = bob_identity();
        let mut env = MessageEnvelope::new(
            "rel-1",
            1,
            "conv-1",
            peer.agent_id,
            "prg_bob",
            1_000,
            peergent_core::MessageKind::Message,
            vec![peergent_core::Part::Text {
                text: "hi".to_string(),
            }],
        );
        env.id = "m-1".to_string();
        serde_json::to_value(env).unwrap()
    }

    #[test]
    fn wire_frames_are_strict_and_versioned_v3() {
        let hello = WireMessage::ChannelHello {};
        let bytes = serialize_wire_frame(&hello).unwrap();
        assert_eq!(
            String::from_utf8(bytes.clone()).unwrap(),
            r#"{"v":3,"message":{"type":"channel_hello"}}"#
        );
        assert!(matches!(
            parse_wire_frame(&bytes).unwrap(),
            WireMessage::ChannelHello {}
        ));

        // Missing/wrong/non-integer versions are rejected clearly.
        for (raw, needle) in [
            (
                r#"{"message":{"type":"channel_hello"}}"#,
                "missing wire protocol version",
            ),
            (
                r#"{"v":2,"message":{"type":"channel_hello"}}"#,
                "unsupported wire protocol version",
            ),
            (
                r#"{"v":"3","message":{"type":"channel_hello"}}"#,
                "unsupported wire protocol version",
            ),
            (
                r#"{"v":3,"message":{"type":"channel_hello"},"extra":1}"#,
                "invalid wire frame",
            ),
            (
                r#"{"v":3,"message":{"type":"channel_hello","extra":1}}"#,
                "invalid wire frame",
            ),
            (r#"[]"#, "expected JSON object"),
            (r#"not json"#, "invalid wire frame"),
        ] {
            let err = parse_wire_frame(raw.as_bytes()).unwrap_err();
            assert!(err.to_string().contains(needle), "{raw}: {err}");
        }

        // Bare legacy v2 message frames (no wrapper) are rejected.
        let legacy = r#"{"type":"invite_accepted","rel_id":"r"}"#;
        let err = parse_wire_frame(legacy.as_bytes()).unwrap_err();
        assert!(err.to_string().contains("missing wire protocol version"));
    }

    #[test]
    fn wire_messages_require_hybrid_signature_objects_and_strict_fields() {
        let identity = bob_identity();
        let v1 = serde_json::json!({
            "type": "invite_open",
            "secret_b64": "AAAA",
            "identity": identity,
            "listen_addr": "127.0.0.1:7778",
            "transcript_sig": {"ed25519": "eA", "ml_dsa": "bWw"}
        });
        assert!(serde_json::from_value::<WireMessage>(v1).is_err());

        let v3 = serde_json::json!({
            "type": "invite_open",
            "secret_b64": "AAAA",
            "identity": identity,
            "transcript_sig": {"ed25519": "eA", "ml_dsa": "bWw"}
        });
        assert!(serde_json::from_value::<WireMessage>(v3).is_ok());

        // Old string signature fields fail strict parsing.
        let string_sig = serde_json::json!({
            "type": "invite_open",
            "secret_b64": "AAAA",
            "identity": identity,
            "transcript_sig": "sig"
        });
        assert!(serde_json::from_value::<WireMessage>(string_sig).is_err());

        let bad_confirm = serde_json::json!({
            "type": "pairing_confirm",
            "rel_id": "r",
            "binding_b64": "x",
            "signature": {"ed25519": "e", "ml_dsa": "m"},
            "extra": true
        });
        assert!(serde_json::from_value::<WireMessage>(bad_confirm).is_err());
    }

    #[test]
    fn envelope_frame_version_precheck_gives_clear_errors() {
        let mut env = envelope_json();
        let good = serde_json::json!({"v": 3, "message": {"type": "envelope", "envelope": env}});
        assert!(matches!(
            parse_wire_frame(&serde_json::to_vec(&good).unwrap()).unwrap(),
            WireMessage::Envelope { .. }
        ));

        env["v"] = serde_json::json!(1);
        env["sig"] = serde_json::json!("legacy-string-sig");
        let legacy = serde_json::json!({"v": 3, "message": {"type": "envelope", "envelope": env}});
        let err = parse_wire_frame(&serde_json::to_vec(&legacy).unwrap()).unwrap_err();
        assert!(
            err.to_string()
                .contains("unsupported envelope version 1; protocol v3 requires v=3"),
            "unexpected: {err}"
        );

        let mut missing = envelope_json();
        missing.as_object_mut().unwrap().remove("v");
        let missing_frame =
            serde_json::json!({"v": 3, "message": {"type": "envelope", "envelope": missing}});
        let err = parse_wire_frame(&serde_json::to_vec(&missing_frame).unwrap()).unwrap_err();
        assert!(err.to_string().contains("missing envelope version"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn initiator_channel_auth_timeout_is_non_queueable_protocol_failure() {
        use peergent_transport::{NoiseListener, NoiseStaticKeys, connect_tcp};

        let server_keys = NoiseStaticKeys::new(&[0x31; 32], &[0x32; 64]);
        let client_keys = NoiseStaticKeys::new(&[0x21; 32], &[0x22; 64]);
        let listener = NoiseListener::bind("127.0.0.1:0", &server_keys)
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let noise = listener
                .accept_timeout(Duration::from_secs(2))
                .await
                .unwrap();
            let mut conn = Connection::Tcp(noise);
            // Consume ChannelHello, then intentionally never send ChannelAuth.
            let hello = recv_wire(&mut conn).await.unwrap();
            assert!(matches!(hello, WireMessage::ChannelHello {}));
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let noise = connect_tcp(
            addr,
            &client_keys,
            &server_keys.expected_peer(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        let mut conn = Connection::Tcp(noise);
        let err = initiator_channel_auth(
            &mut conn,
            &[0u8; 32],
            &[0u8; 1952],
            Duration::from_millis(100),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, DaemonError::Protocol(msg) if msg.contains("channel authentication failed: timed out waiting for channel_auth")),
            "unexpected error: {err:?}"
        );
        assert!(
            !crate::postbox::is_postbox_queueable_delivery_error(&err),
            "channel-auth timeout must not trigger Postbox fallback"
        );
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn initiator_channel_auth_rejects_wrong_key_missing_and_short_auth() {
        use peergent_transport::{NoiseListener, NoiseStaticKeys, connect_tcp};

        let client_keys = NoiseStaticKeys::new(&[0x21; 32], &[0x22; 64]);
        for variant in ["wrong_key", "missing", "short"] {
            let server_identity =
                Identity::from_secret_material(&[0x31; 32], &[0x32; 32], &[0x33; 32], &[0x34; 64])
                    .unwrap();
            let attacker =
                Identity::from_secret_material(&[0x41; 32], &[0x42; 32], &[0x43; 32], &[0x44; 64])
                    .unwrap();
            let expected_ed = server_identity.ed25519_public();
            let expected_dsa = server_identity.ml_dsa_public();
            let server_keys = NoiseStaticKeys::new(
                &server_identity.x25519_secret_bytes(),
                &server_identity.ml_kem_seed_bytes(),
            );
            let expected_peer = server_keys.expected_peer();
            let listener = NoiseListener::bind("127.0.0.1:0", &server_keys)
                .await
                .unwrap();
            let addr = listener.local_addr().unwrap();
            let server_task = tokio::spawn(async move {
                let noise = listener
                    .accept_timeout(Duration::from_secs(2))
                    .await
                    .unwrap();
                let mut conn = Connection::Tcp(noise);
                let hello = recv_wire_timeout(&mut conn, Duration::from_secs(2))
                    .await
                    .unwrap();
                assert!(matches!(hello, WireMessage::ChannelHello {}));
                let transcript = channel_auth_responder_bytes(&conn.channel_binding());
                let response = match variant {
                    "wrong_key" => WireMessage::ChannelAuth {
                        signature: attacker.sign(SignatureDomain::ChannelAuth, &transcript),
                    },
                    "missing" => WireMessage::Ack {
                        message_id: "no-channel-auth".to_string(),
                        duplicate: false,
                    },
                    "short" => {
                        let mut signature =
                            server_identity.sign(SignatureDomain::ChannelAuth, &transcript);
                        signature.ml_dsa.truncate(signature.ml_dsa.len() - 4);
                        WireMessage::ChannelAuth { signature }
                    }
                    _ => unreachable!(),
                };
                send_wire(&mut conn, &response).await.unwrap();
                let next = recv_wire_timeout(&mut conn, Duration::from_millis(400)).await;
                assert!(
                    next.is_err(),
                    "{variant}: dialer must not send InviteOpen/Envelope after failed ChannelAuth, got {next:?}"
                );
            });

            let noise = connect_tcp(addr, &client_keys, &expected_peer, Duration::from_secs(2))
                .await
                .unwrap();
            let mut conn = Connection::Tcp(noise);
            let err = initiator_channel_auth(
                &mut conn,
                &expected_ed,
                &expected_dsa,
                Duration::from_secs(2),
            )
            .await
            .unwrap_err();
            assert!(
                matches!(&err, DaemonError::Protocol(msg) if msg.contains("channel authentication failed")),
                "{variant}: unexpected error {err:?}"
            );
            assert!(
                !crate::postbox::is_postbox_queueable_delivery_error(&err),
                "{variant}: channel-auth failure must not be queueable"
            );
            server_task.await.unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn responder_channel_auth_rejects_non_hello_first_frame() {
        use peergent_transport::{NoiseListener, NoiseStaticKeys, connect_tcp};

        let server_identity = Identity::generate();
        let server_keys = NoiseStaticKeys::new(
            &server_identity.x25519_secret_bytes(),
            &server_identity.ml_kem_seed_bytes(),
        );
        let expected_peer = server_keys.expected_peer();
        let listener = NoiseListener::bind("127.0.0.1:0", &server_keys)
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let noise = listener
                .accept_timeout(Duration::from_secs(2))
                .await
                .unwrap();
            let mut conn = Connection::Tcp(noise);
            let err = responder_channel_auth(&mut conn, &server_identity, Duration::from_secs(1))
                .await
                .unwrap_err();
            assert!(
                matches!(&err, DaemonError::Protocol(msg) if msg.contains("expected channel_hello")),
                "unexpected error: {err:?}"
            );
        });

        let client_keys = NoiseStaticKeys::new(&[0x21; 32], &[0x22; 64]);
        let noise = connect_tcp(addr, &client_keys, &expected_peer, Duration::from_secs(2))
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
            "responder must not send ChannelAuth after a non-hello first frame: {reply:?}"
        );
        server_task.await.unwrap();
    }

    #[test]
    fn seeded_malformed_wire_frames_never_panic() {
        let valid = serialize_wire_frame(&WireMessage::ChannelHello {}).unwrap();
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            let mut x = state;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            state = x;
            x
        };
        for _ in 0..400 {
            let len = (next() as usize) % 256;
            let bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            let _ = parse_wire_frame(&bytes);

            let mut mutated = valid.clone();
            let pos = (next() as usize) % mutated.len();
            mutated[pos] = next() as u8;
            let cut = (next() as usize) % (mutated.len() + 1);
            mutated.truncate(cut);
            let _ = parse_wire_frame(&mutated);
        }
    }

    #[test]
    fn v3_transcript_signers_use_domain_prefixes() {
        let binding = [0x42u8; 32];
        let open = pair_open_signing_bytes(&binding, &"0".repeat(64));
        assert!(open.starts_with(b"peergent/pair/open/v3\0"));
        let confirm = pair_confirm_signing_bytes(&binding, "rel-test");
        assert!(confirm.starts_with(b"peergent/pair/confirm/v3\0"));
        assert!(
            channel_auth_responder_bytes(&binding)
                .starts_with(b"peergent/channel-auth/v3/responder\0")
        );
    }

    #[test]
    fn device_enrollment_wire_frames_are_strict_and_bundle_debug_redacts() {
        let bundle = SecretBundleWire::new(zeroize::Zeroizing::new(
            "SUPER_SECRET_BUNDLE_CONTENT".to_string(),
        ));
        let message = WireMessage::DeviceEnrollBundle {
            bundle: bundle.clone(),
        };
        let debug = format!("{message:?}");
        assert!(!debug.contains("SUPER_SECRET_BUNDLE_CONTENT"), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");
        let bytes = serialize_wire_frame(&message).unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(text.contains(r#""type":"device_enroll_bundle""#));
        assert!(text.contains("SUPER_SECRET_BUNDLE_CONTENT"));
        match parse_wire_frame(&bytes).unwrap() {
            WireMessage::DeviceEnrollBundle { bundle } => {
                assert_eq!(bundle.as_str(), "SUPER_SECRET_BUNDLE_CONTENT");
                assert!(!format!("{bundle:?}").contains("SUPER_SECRET_BUNDLE_CONTENT"));
            }
            other => panic!("unexpected wire message: {other:?}"),
        }

        // Bearer secrets in invite/enrollment opens are redacted from Debug too.
        let identity = bob_identity();
        let sig = HybridSignature::default();
        let secret_open = WireMessage::DeviceEnrollOpen {
            secret_b64: "SHOULD_NOT_APPEAR_SECRET".to_string(),
            identity: identity.clone(),
            device_id: "0123456789abcdef0123456789abcdef".to_string(),
            device_name: "Laptop".to_string(),
            transcript_sig: sig.clone(),
        };
        let debug = format!("{secret_open:?}");
        assert!(!debug.contains("SHOULD_NOT_APPEAR_SECRET"));
        assert!(debug.contains("<redacted>"));
        let invite_open = WireMessage::InviteOpen {
            secret_b64: "INVITE_SECRET_SHOULD_NOT_APPEAR".to_string(),
            identity: identity.clone(),
            transcript_sig: sig.clone(),
        };
        let debug = format!("{invite_open:?}");
        assert!(!debug.contains("INVITE_SECRET_SHOULD_NOT_APPEAR"));
        assert!(debug.contains("<redacted>"));

        // All new variants roundtrip in strict v3 frames.
        let variants = [
            WireMessage::DeviceEnrollOpen {
                secret_b64: "AAAA".to_string(),
                identity: identity.clone(),
                device_id: "0123456789abcdef0123456789abcdef".to_string(),
                device_name: "Laptop".to_string(),
                transcript_sig: sig.clone(),
            },
            WireMessage::DeviceEnrollConfirm {
                signature: sig.clone(),
            },
            WireMessage::DeviceEnrollComplete { signature: sig },
            WireMessage::DeviceEnrollAck {},
        ];
        for variant in variants {
            let encoded = serialize_wire_frame(&variant).unwrap();
            let decoded = parse_wire_frame(&encoded).unwrap();
            assert_eq!(
                serde_json::to_value(&decoded).unwrap(),
                serde_json::to_value(&variant).unwrap()
            );
        }

        // Unknown fields and wrong versions fail before state changes.
        let mut value: Value = serde_json::from_slice(&bytes).unwrap();
        value["message"]["extra"] = serde_json::json!(true);
        assert!(parse_wire_frame(&serde_json::to_vec(&value).unwrap()).is_err());
        let mut value: Value = serde_json::from_slice(&bytes).unwrap();
        value["v"] = serde_json::json!(2);
        assert!(parse_wire_frame(&serde_json::to_vec(&value).unwrap()).is_err());
    }
}
