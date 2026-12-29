use std::{fmt, path::PathBuf, time::Duration};

use peergent_core::{EndpointDescriptor, new_device_id, validate_device_id, validate_device_name};
use peergent_crypto::{
    DEVICE_ENROLL_DIAL_TIMEOUT, Identity, Sas, SignatureDomain, b64url_decode, b64url_encode,
    create_device_enrollment_code, decode_device_enrollment_code, derive_sas,
    device_enroll_complete_signing_bytes, device_enroll_confirm_signing_bytes,
    device_enroll_open_signing_bytes, encrypt_keystore, is_valid_agent_id, ml_dsa_fingerprint,
    secret_hash_hex, verify_hybrid_signature,
};
use peergent_store::{DeviceStatus, StoredDevice};
use peergent_transport::{AuthenticatedPeer, NoiseStaticKeys, TransportError, TransportListener};
use serde_json::json;
use zeroize::Zeroizing;

use crate::{
    daemon::Daemon,
    error::DaemonError,
    identity::{persist_fresh_locked, prepare_fresh_target_locked, stored_identity_row},
    identity_lock::try_lock_identity,
    util::{ensure_private_dir, now_ms},
    wire::{
        HUMAN_CONFIRM_TIMEOUT, IO_TIMEOUT, PAIRING_ACCEPT_TIMEOUT,
        SecretBundleWire as WireSecretBundle, WireMessage, best_effort_send, recv_wire_timeout,
        responder_channel_auth, send_wire, wire_kind,
    },
};

/// New-device enrollment options.
#[derive(Clone)]
pub struct DeviceJoinOptions {
    pub data_dir: PathBuf,
    pub passphrase: String,
    pub device_name: String,
    pub device_id: Option<String>,
    pub listen_addr: String,
    pub advertise: Option<String>,
    pub ttl_ms: u64,
    pub now_ms: u64,
    /// Existing agent identity this new device is pinned to. Required: a
    /// bearer enrollment code alone must never let an unrelated identity
    /// install itself on the new device.
    pub expected_agent_id: String,
}

impl fmt::Debug for DeviceJoinOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceJoinOptions")
            .field("data_dir", &self.data_dir)
            .field("passphrase", &"<redacted>")
            .field("device_name", &self.device_name)
            .field("device_id", &self.device_id)
            .field("listen_addr", &self.listen_addr)
            .field("advertise", &self.advertise)
            .field("ttl_ms", &self.ttl_ms)
            .field("now_ms", &self.now_ms)
            .field("expected_agent_id", &self.expected_agent_id)
            .finish()
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct EnrollmentTimeouts {
    pub(crate) human: Duration,
    pub(crate) io: Duration,
    pub(crate) accept: Duration,
    pub(crate) dial: Duration,
}

impl Default for EnrollmentTimeouts {
    fn default() -> Self {
        Self {
            human: HUMAN_CONFIRM_TIMEOUT,
            io: IO_TIMEOUT,
            accept: PAIRING_ACCEPT_TIMEOUT,
            dial: DEVICE_ENROLL_DIAL_TIMEOUT,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceJoinPrompt {
    pub sas: Sas,
    pub agent_id: String,
    pub display_name: String,
    pub key_generation: u32,
    pub ml_dsa_fingerprint: String,
    pub existing_device_id: String,
    pub existing_device_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceJoinOutcome {
    pub sas: Sas,
    pub agent_id: String,
    pub display_name: String,
    pub key_generation: u32,
    pub device_id: String,
    pub device_name: String,
    pub parent_device_id: String,
    pub parent_device_name: String,
    pub pq_key_origin: String,
    pub root_pq_origin: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceEnrollPrompt {
    pub sas: Sas,
    pub agent_id: String,
    pub key_generation: u32,
    pub ml_dsa_fingerprint: String,
    pub new_device_id: String,
    pub new_device_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceEnrollmentOutcome {
    pub sas: Sas,
    pub agent_id: String,
    pub key_generation: u32,
    pub new_device_id: String,
    pub new_device_name: String,
    pub pq_key_origin: String,
    pub root_pq_origin: String,
}

pub struct DeviceJoinHost {
    data_dir: PathBuf,
    passphrase: Zeroizing<String>,
    device_id: String,
    device_name: String,
    temp_identity: Identity,
    code: String,
    secret_hash: String,
    expires_at_ms: u64,
    endpoints: Vec<EndpointDescriptor>,
    listener: TransportListener,
    expected_agent_id: String,
    timeouts: EnrollmentTimeouts,
}

impl fmt::Debug for DeviceJoinHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceJoinHost")
            .field("data_dir", &self.data_dir)
            .field("passphrase", &"<redacted>")
            .field("device_id", &self.device_id)
            .field("device_name", &self.device_name)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("expected_agent_id", &self.expected_agent_id)
            .finish_non_exhaustive()
    }
}

impl DeviceJoinHost {
    /// Check the fresh target, bind a TCP listener with a fresh temporary
    /// identity, and create the single-use enrollment code.
    pub async fn start(options: DeviceJoinOptions) -> Result<Self, DaemonError> {
        Self::start_with_timeouts(options, EnrollmentTimeouts::default()).await
    }

    pub(crate) async fn start_with_timeouts(
        options: DeviceJoinOptions,
        timeouts: EnrollmentTimeouts,
    ) -> Result<Self, DaemonError> {
        let device_name =
            validate_device_name(&options.device_name).map_err(DaemonError::InvalidRequest)?;
        let expected_agent_id = options.expected_agent_id.trim().to_string();
        if expected_agent_id.is_empty() {
            return Err(DaemonError::InvalidRequest(
                "devices join requires --expect-agent <existing agent_id>".to_string(),
            ));
        }
        if !is_valid_agent_id(&expected_agent_id) {
            return Err(DaemonError::InvalidRequest(
                "--expect-agent must be a canonical prg_ agent id (prg_ + 26 lowercase base32 characters)"
                    .to_string(),
            ));
        }
        let device_id = match options.device_id {
            Some(id) => {
                validate_device_id(&id).map_err(DaemonError::InvalidRequest)?;
                id
            }
            None => new_device_id(),
        };
        ensure_private_dir(&options.data_dir)?;
        {
            let _lock = try_lock_identity(&options.data_dir)?;
            prepare_fresh_target_locked(&options.data_dir)?;
        }
        let temp_identity = Identity::generate();
        let keys = NoiseStaticKeys::new(
            &temp_identity.x25519_secret_bytes(),
            &temp_identity.ml_kem_seed_bytes(),
        );
        let listener =
            TransportListener::bind_tcp(&options.listen_addr, options.advertise.as_deref(), &keys)
                .await?;
        let endpoints = listener.descriptors();
        let (code, secret) = create_device_enrollment_code(
            &temp_identity,
            &device_id,
            &device_name,
            &endpoints,
            options.ttl_ms,
            options.now_ms,
        )?;
        let expires_at_ms = options
            .now_ms
            .checked_add(options.ttl_ms)
            .ok_or_else(|| DaemonError::InvalidRequest("enrollment expiry overflow".to_string()))?;
        Ok(Self {
            data_dir: options.data_dir,
            passphrase: Zeroizing::new(options.passphrase),
            device_id,
            device_name,
            temp_identity,
            code,
            secret_hash: secret_hash_hex(&secret),
            expires_at_ms,
            endpoints,
            listener,
            expected_agent_id,
            timeouts,
        })
    }

    /// The bare `dev1.<payload>.<secret>` enrollment code (callers may prefix
    /// it with `peergent://device#`).
    pub fn enrollment_code(&self) -> &str {
        &self.code
    }

    /// Expiry timestamp embedded in the signed code payload.
    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }

    /// Advertised TCP endpoint(s) embedded in the enrollment code.
    pub fn endpoints(&self) -> &[EndpointDescriptor] {
        &self.endpoints
    }

    /// Wait for an existing device, run dual human SAS confirmation, receive the
    /// full identity bundle, and atomically initialize this device's fresh data
    /// directory.
    pub async fn wait_for_existing_device<F>(
        self,
        confirm: F,
    ) -> Result<DeviceJoinOutcome, DaemonError>
    where
        F: FnOnce(&DeviceJoinPrompt) -> bool,
    {
        let timeouts = self.timeouts;
        let (mut conn, binding, open_identity, open_device_id, open_device_name) = loop {
            let now = now_ms();
            if now >= self.expires_at_ms {
                return Err(DaemonError::DeviceEnrollmentExpired);
            }
            let remaining = Duration::from_millis(self.expires_at_ms - now);
            let accepted = tokio::select! {
                result = self.listener.accept() => Some(result),
                _ = tokio::time::sleep(remaining) => None,
            };
            let Some(accepted) = accepted else {
                return Err(DaemonError::DeviceEnrollmentExpired);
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
            // Code TTL gates accepting a new attempt. Once a valid open below
            // has been accepted and the human prompt starts, expiry no longer
            // aborts the in-progress session.
            if now_ms() >= self.expires_at_ms {
                conn.close();
                return Err(DaemonError::DeviceEnrollmentExpired);
            }
            if responder_channel_auth(&mut conn, &self.temp_identity, timeouts.accept)
                .await
                .is_err()
            {
                conn.close();
                continue;
            }
            let open = match recv_wire_timeout(&mut conn, timeouts.io).await {
                Ok(WireMessage::DeviceEnrollOpen {
                    secret_b64,
                    identity,
                    device_id,
                    device_name,
                    transcript_sig,
                }) => (secret_b64, identity, device_id, device_name, transcript_sig),
                Ok(_) | Err(_) => {
                    conn.close();
                    continue;
                }
            };
            let (secret_b64, identity, device_id, device_name, transcript_sig) = open;
            if now_ms() >= self.expires_at_ms {
                conn.close();
                return Err(DaemonError::DeviceEnrollmentExpired);
            }
            let Some(secret) = b64url_decode(&secret_b64)
                .ok()
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            else {
                conn.close();
                continue;
            };
            if secret_hash_hex(&secret) != self.secret_hash {
                conn.close();
                continue;
            }
            if identity.validate().is_err()
                || !identity.endpoints.is_empty()
                || identity.agent_id == self.temp_identity.agent_id()
            {
                conn.close();
                continue;
            }
            if validate_device_id(&device_id).is_err()
                || device_id == self.device_id
                || validate_device_name(&device_name).ok().as_deref() != Some(device_name.as_str())
            {
                conn.close();
                continue;
            }
            let channel_ok = match conn.authenticated_peer() {
                AuthenticatedPeer::NoiseHybrid { x25519, ml_kem } => {
                    let Ok(expected_x) = identity.x25519_pub_bytes() else {
                        conn.close();
                        continue;
                    };
                    let Ok(expected_kem) = identity.ml_kem_pub_bytes() else {
                        conn.close();
                        continue;
                    };
                    x25519 == expected_x && *ml_kem == expected_kem
                }
                AuthenticatedPeer::IrohEd25519(_) => false,
            };
            if !channel_ok {
                conn.close();
                continue;
            }
            let binding = conn.channel_binding();
            let Ok(open_bytes) = device_enroll_open_signing_bytes(
                &binding,
                &self.secret_hash,
                &device_id,
                &device_name,
                &identity,
            ) else {
                conn.close();
                continue;
            };
            let Ok(identity_ed) = identity.ed25519_pub_bytes() else {
                conn.close();
                continue;
            };
            let Ok(identity_dsa) = identity.ml_dsa_pub_bytes() else {
                conn.close();
                continue;
            };
            if verify_hybrid_signature(
                &identity_ed,
                &identity_dsa,
                SignatureDomain::DeviceEnroll,
                &open_bytes,
                &transcript_sig,
            )
            .is_err()
            {
                conn.close();
                continue;
            }
            if identity.agent_id != self.expected_agent_id {
                best_effort_send(
                    &mut conn,
                    WireMessage::Error {
                        message: "existing agent identity does not match the expected agent_id"
                            .to_string(),
                    },
                )
                .await;
                conn.close();
                continue;
            }
            break (conn, binding, identity, device_id, device_name);
        };

        let sas = derive_sas(&binding);
        let prompt = DeviceJoinPrompt {
            sas: sas.clone(),
            agent_id: open_identity.agent_id.clone(),
            display_name: open_identity.display_name.clone(),
            key_generation: open_identity.key_generation,
            ml_dsa_fingerprint: ml_dsa_fingerprint(&open_identity.ml_dsa_pub),
            existing_device_id: open_device_id.clone(),
            existing_device_name: open_device_name.clone(),
        };
        if !confirm(&prompt) {
            best_effort_send(
                &mut conn,
                WireMessage::Error {
                    message: "SAS rejected by new device".to_string(),
                },
            )
            .await;
            conn.close();
            return Err(DaemonError::SasRejected);
        }
        let confirm_signature = self.temp_identity.sign(
            SignatureDomain::DeviceEnroll,
            &device_enroll_confirm_signing_bytes(&binding, &self.secret_hash),
        );
        send_wire(
            &mut conn,
            &WireMessage::DeviceEnrollConfirm {
                signature: confirm_signature,
            },
        )
        .await?;

        let bundle = match recv_wire_timeout(&mut conn, timeouts.human).await {
            Ok(WireMessage::DeviceEnrollBundle { bundle }) => bundle,
            Ok(WireMessage::Error { message }) => {
                conn.close();
                return Err(DaemonError::DeviceEnrollmentRejected(message));
            }
            Ok(other) => {
                conn.close();
                return Err(DaemonError::Protocol(format!(
                    "expected device_enroll_bundle, got {}",
                    wire_kind(&other)
                )));
            }
            Err(err) => {
                conn.close();
                return Err(err);
            }
        };
        let (imported_identity, imported_display) =
            match Identity::import_secret_bundle(bundle.as_str()) {
                Ok(value) => value,
                Err(err) => {
                    best_effort_send(
                        &mut conn,
                        WireMessage::Error {
                            message: "invalid enrollment bundle".to_string(),
                        },
                    )
                    .await;
                    conn.close();
                    return Err(DaemonError::DeviceEnrollmentRejected(format!(
                        "invalid secret bundle: {err}"
                    )));
                }
            };
        let imported_public = imported_identity.public_identity(&imported_display, Vec::new());
        if imported_public != open_identity || imported_display != open_identity.display_name {
            best_effort_send(
                &mut conn,
                WireMessage::Error {
                    message: "identity bundle mismatch".to_string(),
                },
            )
            .await;
            conn.close();
            return Err(DaemonError::DeviceEnrollmentRejected(
                "secret bundle does not match announced identity".to_string(),
            ));
        }

        let persist_dir = self.data_dir.clone();
        let persist_passphrase = self.passphrase.clone();
        let own_device_id = self.device_id.clone();
        let own_device_name = self.device_name.clone();
        let persist_result = (|| -> Result<(), DaemonError> {
            let _lock = try_lock_identity(&persist_dir)?;
            prepare_fresh_target_locked(&persist_dir)?;
            let now = now_ms();
            let row = stored_identity_row(&imported_identity, &imported_display, now);
            let current_device = StoredDevice {
                device_id: own_device_id.clone(),
                display_name: own_device_name.clone(),
                status: DeviceStatus::Active,
                is_current: true,
                enrolled_at_ms: now,
                revoked_at_ms: None,
            };
            let parent_device = StoredDevice {
                device_id: open_device_id.clone(),
                display_name: open_device_name.clone(),
                status: DeviceStatus::Active,
                is_current: false,
                enrolled_at_ms: now,
                revoked_at_ms: None,
            };
            let keystore = encrypt_keystore(&imported_identity, &persist_passphrase)?;
            let detail = json!({
                "role": "invitee",
                "device_id": current_device.device_id,
                "display_name": current_device.display_name,
                "parent_device_id": parent_device.device_id,
                "agent_id": imported_identity.agent_id(),
                "key_generation": imported_identity.generation(),
                "pq_key_origin": imported_identity.pq_key_origin().as_str(),
                "root_pq_origin": imported_identity.root_pq_origin().as_str(),
            })
            .to_string();
            let _store = persist_fresh_locked(
                &persist_dir,
                &keystore,
                &row,
                &current_device,
                Some(&parent_device),
                imported_identity.agent_id(),
                "device_enrolled",
                &detail,
                now,
            )?;
            Ok(())
        })();
        if let Err(err) = persist_result {
            best_effort_send(
                &mut conn,
                WireMessage::Error {
                    message: "device enrollment persistence failed".to_string(),
                },
            )
            .await;
            conn.close();
            return Err(err);
        }

        let complete_signature = imported_identity.sign(
            SignatureDomain::DeviceEnroll,
            &device_enroll_complete_signing_bytes(&binding, &self.secret_hash, &own_device_id),
        );
        send_wire(
            &mut conn,
            &WireMessage::DeviceEnrollComplete {
                signature: complete_signature,
            },
        )
        .await?;
        match recv_wire_timeout(&mut conn, timeouts.io).await {
            Ok(WireMessage::DeviceEnrollAck {}) => {}
            Ok(WireMessage::Error { message }) => {
                conn.close();
                return Err(DaemonError::DeviceEnrollmentRejected(message));
            }
            Ok(other) => {
                conn.close();
                return Err(DaemonError::Protocol(format!(
                    "expected device_enroll_ack, got {}",
                    wire_kind(&other)
                )));
            }
            Err(err) => {
                conn.close();
                return Err(err);
            }
        }
        Ok(DeviceJoinOutcome {
            sas,
            agent_id: imported_identity.agent_id().to_string(),
            display_name: imported_display,
            key_generation: imported_identity.generation(),
            device_id: own_device_id,
            device_name: own_device_name,
            parent_device_id: open_device_id,
            parent_device_name: open_device_name,
            pq_key_origin: imported_identity.pq_key_origin().as_str().to_string(),
            root_pq_origin: imported_identity.root_pq_origin().as_str().to_string(),
        })
    }
}

impl Daemon {
    /// Enroll this device under an existing device's identity using a one-time
    /// enrollment code and dual human SAS confirmation.
    pub async fn enroll_device<F>(
        &self,
        code: &str,
        confirm: F,
    ) -> Result<DeviceEnrollmentOutcome, DaemonError>
    where
        F: FnOnce(&DeviceEnrollPrompt) -> bool,
    {
        self.enroll_device_with_timeouts(code, confirm, EnrollmentTimeouts::default())
            .await
    }

    pub(crate) async fn enroll_device_with_timeouts<F>(
        &self,
        code: &str,
        confirm: F,
        timeouts: EnrollmentTimeouts,
    ) -> Result<DeviceEnrollmentOutcome, DaemonError>
    where
        F: FnOnce(&DeviceEnrollPrompt) -> bool,
    {
        let decoded = decode_device_enrollment_code(code).map_err(|err| {
            DaemonError::InvalidRequest(format!("invalid enrollment code: {err}"))
        })?;
        let payload = decoded.payload.clone();
        let secret = Zeroizing::new(decoded.secret);
        if now_ms() >= payload.expires_at_ms {
            return Err(DaemonError::DeviceEnrollmentExpired);
        }
        let current_device = self.current_device()?;
        if payload.device_id == current_device.device_id {
            return Err(DaemonError::InvalidRequest(
                "cannot enroll this device itself".to_string(),
            ));
        }
        let temp_ed = payload.device.ed25519_pub_bytes()?;
        let temp_x = payload.device.x25519_pub_bytes()?;
        let temp_dsa = payload.device.ml_dsa_pub_bytes()?;
        let temp_kem = payload.device.ml_kem_pub_bytes()?;
        let own_public = self.public_identity();
        let secret_hash = secret_hash_hex(&secret);

        let mut conn = match self
            .dial_endpoints(
                &payload.endpoints,
                &temp_ed,
                &temp_x,
                &temp_kem,
                &temp_dsa,
                timeouts.dial,
            )
            .await
        {
            Ok(conn) => conn,
            Err(DaemonError::Transport(TransportError::Io(_)))
            | Err(DaemonError::Transport(TransportError::Timeout))
            | Err(DaemonError::Transport(TransportError::Closed))
            | Err(DaemonError::Transport(TransportError::Iroh(_)))
            | Err(DaemonError::Timeout)
            | Err(DaemonError::TransportDisabled) => {
                return Err(DaemonError::DeviceEnrollmentUnavailable);
            }
            Err(err) => return Err(err),
        };
        let binding = conn.channel_binding();
        let open_bytes = device_enroll_open_signing_bytes(
            &binding,
            &secret_hash,
            &current_device.device_id,
            &current_device.display_name,
            &own_public,
        )?;
        let transcript_sig = self
            .inner
            .identity
            .sign(SignatureDomain::DeviceEnroll, &open_bytes);
        send_wire(
            &mut conn,
            &WireMessage::DeviceEnrollOpen {
                secret_b64: b64url_encode(&secret[..]),
                identity: own_public.clone(),
                device_id: current_device.device_id.clone(),
                device_name: current_device.display_name.clone(),
                transcript_sig,
            },
        )
        .await?;

        let confirm_signature = match recv_wire_timeout(&mut conn, timeouts.human).await {
            Ok(WireMessage::DeviceEnrollConfirm { signature }) => signature,
            Ok(WireMessage::Error { message }) => {
                conn.close();
                return Err(DaemonError::DeviceEnrollmentRejected(message));
            }
            Ok(other) => {
                conn.close();
                return Err(DaemonError::Protocol(format!(
                    "expected device_enroll_confirm, got {}",
                    wire_kind(&other)
                )));
            }
            Err(err) => {
                conn.close();
                return Err(err);
            }
        };
        verify_hybrid_signature(
            &temp_ed,
            &temp_dsa,
            SignatureDomain::DeviceEnroll,
            &device_enroll_confirm_signing_bytes(&binding, &secret_hash),
            &confirm_signature,
        )
        .map_err(|_| {
            conn.close();
            DaemonError::Protocol("invalid device enrollment confirmation signature".to_string())
        })?;

        let sas = derive_sas(&binding);
        let prompt = DeviceEnrollPrompt {
            sas: sas.clone(),
            agent_id: self.agent_id().to_string(),
            key_generation: self.key_generation(),
            ml_dsa_fingerprint: ml_dsa_fingerprint(&own_public.ml_dsa_pub),
            new_device_id: payload.device_id.clone(),
            new_device_name: payload.device_name.clone(),
        };
        if !confirm(&prompt) {
            best_effort_send(
                &mut conn,
                WireMessage::Error {
                    message: "SAS rejected by existing device".to_string(),
                },
            )
            .await;
            conn.close();
            return Err(DaemonError::SasRejected);
        }
        let bundle = self
            .inner
            .identity
            .export_secret_bundle(self.display_name())?;
        send_wire(
            &mut conn,
            &WireMessage::DeviceEnrollBundle {
                bundle: WireSecretBundle::new(bundle),
            },
        )
        .await?;

        let complete_signature = match recv_wire_timeout(&mut conn, timeouts.io).await {
            Ok(WireMessage::DeviceEnrollComplete { signature }) => signature,
            Ok(WireMessage::Error { message }) => {
                conn.close();
                return Err(DaemonError::DeviceEnrollmentRejected(message));
            }
            Ok(other) => {
                conn.close();
                return Err(DaemonError::Protocol(format!(
                    "expected device_enroll_complete, got {}",
                    wire_kind(&other)
                )));
            }
            Err(err) => {
                conn.close();
                return Err(err);
            }
        };
        verify_hybrid_signature(
            &self.inner.identity.ed25519_public(),
            &self.inner.identity.ml_dsa_public(),
            SignatureDomain::DeviceEnroll,
            &device_enroll_complete_signing_bytes(&binding, &secret_hash, &payload.device_id),
            &complete_signature,
        )
        .map_err(|_| {
            conn.close();
            DaemonError::Protocol("invalid device enrollment completion signature".to_string())
        })?;

        let now = now_ms();
        let recorded = StoredDevice {
            device_id: payload.device_id.clone(),
            display_name: payload.device_name.clone(),
            status: DeviceStatus::Active,
            is_current: false,
            enrolled_at_ms: now,
            revoked_at_ms: None,
        };
        let detail = json!({
            "role": "host",
            "device_id": recorded.device_id,
            "display_name": recorded.display_name,
            "agent_id": self.agent_id(),
            "key_generation": self.key_generation(),
            "pq_key_origin": self.pq_key_origin(),
            "root_pq_origin": self.root_pq_origin(),
        })
        .to_string();
        let record_result = {
            let mut store = self.lock_store()?;
            store.record_enrolled_device(&recorded, self.agent_id(), &detail, now)
        };
        if let Err(err) = record_result {
            best_effort_send(
                &mut conn,
                WireMessage::Error {
                    message: "device enrollment persistence failed".to_string(),
                },
            )
            .await;
            conn.close();
            return Err(err.into());
        }
        send_wire(&mut conn, &WireMessage::DeviceEnrollAck {}).await?;
        Ok(DeviceEnrollmentOutcome {
            sas,
            agent_id: self.agent_id().to_string(),
            key_generation: self.key_generation(),
            new_device_id: payload.device_id,
            new_device_name: payload.device_name,
            pq_key_origin: self.pq_key_origin().to_string(),
            root_pq_origin: self.root_pq_origin().to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use peergent_crypto::{
        PublicIdentity, b64url_encode, decode_device_enrollment_code,
        device_enroll_complete_signing_bytes, device_enroll_open_signing_bytes, secret_hash_hex,
        verify_hybrid_signature,
    };
    use peergent_transport::{Connection, ExpectedTcpPeer, NoiseStaticKeys, connect_tcp};

    use super::*;
    use crate::wire::{SecretBundleWire, WireMessage, initiator_channel_auth};

    const LOCAL_PASS: &str = "unit-enrollment-local-pass";

    fn fast_timeouts() -> EnrollmentTimeouts {
        EnrollmentTimeouts {
            human: Duration::from_secs(2),
            io: Duration::from_secs(2),
            accept: Duration::from_secs(2),
            dial: Duration::from_secs(5),
        }
    }

    fn options_for(dir: &std::path::Path, expected_agent_id: &str) -> DeviceJoinOptions {
        DeviceJoinOptions {
            data_dir: dir.to_path_buf(),
            passphrase: LOCAL_PASS.to_string(),
            device_name: "New Laptop".to_string(),
            device_id: None,
            listen_addr: "127.0.0.1:0".to_string(),
            advertise: None,
            ttl_ms: 60_000,
            now_ms: now_ms(),
            expected_agent_id: expected_agent_id.to_string(),
        }
    }

    async fn connect_to_host(
        host_code: &str,
        identity: &Identity,
    ) -> (Connection, [u8; 32], String) {
        let decoded = decode_device_enrollment_code(host_code).unwrap();
        let payload = decoded.payload.clone();
        let addr = match &payload.endpoints[0] {
            peergent_core::EndpointDescriptor::Tcp { addr } => addr.clone(),
            other => panic!("unexpected endpoint {other:?}"),
        };
        let temp_x = payload.device.x25519_pub_bytes().unwrap();
        let temp_kem = payload.device.ml_kem_pub_bytes().unwrap();
        let temp_ed = payload.device.ed25519_pub_bytes().unwrap();
        let temp_dsa = payload.device.ml_dsa_pub_bytes().unwrap();
        let keys = NoiseStaticKeys::new(
            &identity.x25519_secret_bytes(),
            &identity.ml_kem_seed_bytes(),
        );
        let expected = ExpectedTcpPeer::new(temp_x, temp_kem);
        let noise = connect_tcp(&addr, &keys, &expected, Duration::from_secs(5))
            .await
            .unwrap();
        let mut conn = Connection::Tcp(noise);
        initiator_channel_auth(&mut conn, &temp_ed, &temp_dsa, Duration::from_secs(5))
            .await
            .unwrap();
        (conn, decoded.secret, payload.device_id)
    }

    #[derive(Clone, Copy)]
    enum RawOpen {
        WrongSecret,
        BadSignature,
        CrossBinding,
    }

    async fn raw_invalid_open(
        host_code: &str,
        identity: &Identity,
        device_id: &str,
        device_name: &str,
        mode: RawOpen,
    ) {
        let (mut conn, secret, _new_device_id) = connect_to_host(host_code, identity).await;
        let binding = conn.channel_binding();
        let public: PublicIdentity = identity.public_identity("Fake Existing", Vec::new());
        let sent_secret = match mode {
            RawOpen::WrongSecret => [0x77u8; 32],
            _ => secret,
        };
        let secret_hash_for_sig = match mode {
            RawOpen::WrongSecret => secret_hash_hex(&sent_secret),
            _ => secret_hash_hex(&secret),
        };
        let bytes = device_enroll_open_signing_bytes(
            &binding,
            &secret_hash_for_sig,
            device_id,
            device_name,
            &public,
        )
        .unwrap();
        let transcript_sig = match mode {
            RawOpen::BadSignature => identity.sign(SignatureDomain::Invite, &bytes),
            RawOpen::CrossBinding => {
                let crossed = device_enroll_open_signing_bytes(
                    &[0xAAu8; 32],
                    &secret_hash_for_sig,
                    device_id,
                    device_name,
                    &public,
                )
                .unwrap();
                identity.sign(SignatureDomain::DeviceEnroll, &crossed)
            }
            RawOpen::WrongSecret => identity.sign(SignatureDomain::DeviceEnroll, &bytes),
        };
        send_wire(
            &mut conn,
            &WireMessage::DeviceEnrollOpen {
                secret_b64: b64url_encode(sent_secret),
                identity: public,
                device_id: device_id.to_string(),
                device_name: device_name.to_string(),
                transcript_sig,
            },
        )
        .await
        .unwrap();
        let reply = recv_wire_timeout(&mut conn, Duration::from_secs(2)).await;
        assert!(
            reply.is_err(),
            "invalid raw open must be closed without a reply: {reply:?}"
        );
    }

    async fn raw_existing_enroll_without_ack(
        host_code: &str,
        identity: &Identity,
        device_id: &str,
        device_name: &str,
    ) -> String {
        let (mut conn, secret, new_device_id) = connect_to_host(host_code, identity).await;
        let binding = conn.channel_binding();
        let secret_hash = secret_hash_hex(&secret);
        let public = identity.public_identity("Raw Existing", Vec::new());
        let open_bytes = device_enroll_open_signing_bytes(
            &binding,
            &secret_hash,
            device_id,
            device_name,
            &public,
        )
        .unwrap();
        let transcript_sig = identity.sign(SignatureDomain::DeviceEnroll, &open_bytes);
        send_wire(
            &mut conn,
            &WireMessage::DeviceEnrollOpen {
                secret_b64: b64url_encode(secret),
                identity: public,
                device_id: device_id.to_string(),
                device_name: device_name.to_string(),
                transcript_sig,
            },
        )
        .await
        .unwrap();
        match recv_wire_timeout(&mut conn, Duration::from_secs(5)).await {
            Ok(WireMessage::DeviceEnrollConfirm { .. }) => {}
            other => panic!("expected device_enroll_confirm, got {other:?}"),
        }
        let bundle = identity.export_secret_bundle("Raw Existing").unwrap();
        send_wire(
            &mut conn,
            &WireMessage::DeviceEnrollBundle {
                bundle: SecretBundleWire::new(bundle),
            },
        )
        .await
        .unwrap();
        match recv_wire_timeout(&mut conn, Duration::from_secs(5)).await {
            Ok(WireMessage::DeviceEnrollComplete { signature }) => {
                verify_hybrid_signature(
                    &identity.ed25519_public(),
                    &identity.ml_dsa_public(),
                    SignatureDomain::DeviceEnroll,
                    &device_enroll_complete_signing_bytes(&binding, &secret_hash, &new_device_id),
                    &signature,
                )
                .unwrap();
            }
            other => panic!("expected device_enroll_complete, got {other:?}"),
        }
        // Deliberately drop without sending device_enroll_ack.
        new_device_id
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn invalid_open_attempts_do_not_burn_code_then_legit_enroll_succeeds() {
        let existing_dir = tempfile::tempdir().unwrap();
        let new_dir = tempfile::tempdir().unwrap();
        let timeouts = fast_timeouts();
        let existing = Daemon::init_with_device_name(
            existing_dir.path(),
            "Alice",
            "Existing",
            "existing-enroll-pass",
        )
        .unwrap();
        let host = DeviceJoinHost::start_with_timeouts(
            options_for(new_dir.path(), existing.agent_id()),
            timeouts,
        )
        .await
        .unwrap();
        let code = host.enrollment_code().to_string();
        let fake = Identity::generate();
        let fake_id = new_device_id();
        let mut host_prompt_agent = None;
        let host_task = host.wait_for_existing_device(|prompt| {
            host_prompt_agent = Some(prompt.agent_id.clone());
            true
        });
        let client_task = async {
            for mode in [
                RawOpen::WrongSecret,
                RawOpen::BadSignature,
                RawOpen::CrossBinding,
            ] {
                raw_invalid_open(&code, &fake, &fake_id, "Fake Device", mode).await;
            }
            existing
                .enroll_device_with_timeouts(&code, |_| true, timeouts)
                .await
        };
        let (host_result, enroll_result) = tokio::join!(host_task, client_task);
        let host_outcome = host_result.unwrap();
        let enroll_outcome = enroll_result.unwrap();
        assert_eq!(host_outcome.agent_id, existing.agent_id());
        assert_eq!(host_prompt_agent.as_deref(), Some(existing.agent_id()));
        assert_eq!(enroll_outcome.new_device_id, host_outcome.device_id);
        let new = Daemon::open(new_dir.path(), LOCAL_PASS).unwrap();
        assert_eq!(new.agent_id(), existing.agent_id());
        assert_eq!(existing.list_devices().unwrap().len(), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn expected_agent_mismatch_rejects_claimant_without_burning_code() {
        let correct_dir = tempfile::tempdir().unwrap();
        let wrong_dir = tempfile::tempdir().unwrap();
        let new_dir = tempfile::tempdir().unwrap();
        let timeouts = fast_timeouts();
        let correct =
            Daemon::init_with_device_name(correct_dir.path(), "Alice", "Correct", "correct-pass")
                .unwrap();
        let wrong =
            Daemon::init_with_device_name(wrong_dir.path(), "Mallory", "Wrong", "wrong-pass")
                .unwrap();
        let options = options_for(new_dir.path(), correct.agent_id());
        let host = DeviceJoinHost::start_with_timeouts(options, timeouts)
            .await
            .unwrap();
        let code = host.enrollment_code().to_string();
        let mut prompts = 0usize;
        let host_task = host.wait_for_existing_device(|prompt| {
            prompts += 1;
            assert_eq!(prompt.agent_id, correct.agent_id());
            true
        });
        let client_task = async {
            let short = EnrollmentTimeouts {
                human: Duration::from_millis(150),
                io: Duration::from_millis(500),
                accept: Duration::from_millis(500),
                dial: Duration::from_secs(5),
            };
            let wrong_result = wrong
                .enroll_device_with_timeouts(&code, |_| panic!("wrong SAS"), short)
                .await;
            match wrong_result {
                Err(DaemonError::DeviceEnrollmentRejected(message)) => {
                    assert!(
                        message.contains("does not match"),
                        "unexpected rejection message: {message}"
                    );
                }
                other => panic!("expected typed identity-mismatch rejection, got {other:?}"),
            }
            assert_eq!(wrong.list_devices().unwrap().len(), 1);
            correct
                .enroll_device_with_timeouts(&code, |_| true, timeouts)
                .await
                .unwrap()
        };
        let (host_result, enroll_outcome) = tokio::join!(host_task, client_task);
        let host_outcome = host_result.unwrap();
        assert_eq!(prompts, 1);
        assert_eq!(host_outcome.agent_id, correct.agent_id());
        assert_eq!(enroll_outcome.new_device_id, host_outcome.device_id);
        assert_eq!(correct.list_devices().unwrap().len(), 2);
        assert_eq!(wrong.list_devices().unwrap().len(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn empty_expected_agent_rejected_and_closed_join_maps_to_unavailable() {
        let dir = tempfile::tempdir().unwrap();
        let timeouts = fast_timeouts();
        let mut options = options_for(dir.path(), "  ");
        options.ttl_ms = 60_000;
        let err = DeviceJoinHost::start_with_timeouts(options, timeouts)
            .await
            .expect_err("empty expected agent must fail");
        assert!(
            matches!(err, DaemonError::InvalidRequest(ref message) if message.contains("expect-agent")),
            "unexpected empty expected-agent error: {err:?}"
        );
        assert!(!dir.path().join("identity.json").exists());

        let existing_dir = tempfile::tempdir().unwrap();
        let existing = Daemon::init_with_device_name(
            existing_dir.path(),
            "Alice",
            "Existing",
            "existing-unavailable-pass",
        )
        .unwrap();
        let join_dir = tempfile::tempdir().unwrap();
        let host = DeviceJoinHost::start_with_timeouts(
            options_for(join_dir.path(), existing.agent_id()),
            timeouts,
        )
        .await
        .unwrap();
        let code = host.enrollment_code().to_string();
        drop(host);
        let err = existing
            .enroll_device_with_timeouts(&code, |_| panic!("must not prompt"), timeouts)
            .await
            .expect_err("closed join must fail");
        assert!(
            matches!(err, DaemonError::DeviceEnrollmentUnavailable),
            "expected typed unavailable error, got {err:?}"
        );
        assert_eq!(existing.list_devices().unwrap().len(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn delayed_confirmation_within_timeout_and_ttl_expiry_during_prompt_succeed() {
        let existing_dir = tempfile::tempdir().unwrap();
        let new_dir = tempfile::tempdir().unwrap();
        // Initialize the existing keystore before starting the host clock so slow
        // debug/CI Argon2 setup cannot consume the invite TTL before the dial.
        let existing = Daemon::init_with_device_name(
            existing_dir.path(),
            "Alice",
            "Existing",
            "existing-timeout-pass",
        )
        .unwrap();
        let timeouts = EnrollmentTimeouts {
            human: Duration::from_secs(7),
            io: Duration::from_secs(3),
            accept: Duration::from_secs(3),
            dial: Duration::from_secs(6),
        };
        let mut options = options_for(new_dir.path(), existing.agent_id());
        options.ttl_ms = 4_000;
        options.now_ms = now_ms();
        let host = DeviceJoinHost::start_with_timeouts(options, timeouts)
            .await
            .unwrap();
        let code = host.enrollment_code().to_string();
        let host_task = host.wait_for_existing_device(|_| {
            // Human confirmation takes longer than the original code TTL but
            // within the human-confirm budget; an already-accepted valid open
            // must not be aborted by TTL expiry.
            std::thread::sleep(Duration::from_millis(4_500));
            true
        });
        let client_task = existing.enroll_device_with_timeouts(&code, |_| true, timeouts);
        let (host_result, enroll_result) = tokio::join!(host_task, client_task);
        let host_outcome = host_result.unwrap();
        let enroll_outcome = enroll_result.unwrap();
        assert_eq!(host_outcome.agent_id, existing.agent_id());
        assert_eq!(host_outcome.device_id, enroll_outcome.new_device_id);
        let opened = Daemon::open(new_dir.path(), LOCAL_PASS).unwrap();
        assert_eq!(opened.agent_id(), existing.agent_id());
        assert_eq!(existing.list_devices().unwrap().len(), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn confirmation_beyond_human_timeout_fails_without_persisting() {
        let existing_dir = tempfile::tempdir().unwrap();
        let new_dir = tempfile::tempdir().unwrap();
        let host_timeouts = EnrollmentTimeouts {
            human: Duration::from_millis(150),
            io: Duration::from_millis(500),
            accept: Duration::from_secs(2),
            dial: Duration::from_secs(5),
        };
        let existing = Daemon::init_with_device_name(
            existing_dir.path(),
            "Alice",
            "Existing",
            "existing-timeout-pass",
        )
        .unwrap();
        let mut options = options_for(new_dir.path(), existing.agent_id());
        options.ttl_ms = 60_000;
        let host = DeviceJoinHost::start_with_timeouts(options, host_timeouts)
            .await
            .unwrap();
        let code = host.enrollment_code().to_string();
        let existing_timeouts = EnrollmentTimeouts {
            human: Duration::from_secs(2),
            io: Duration::from_millis(500),
            accept: Duration::from_secs(2),
            dial: Duration::from_secs(5),
        };
        let existing_path = existing_dir.path().to_path_buf();
        let client_thread = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                existing
                    .enroll_device_with_timeouts(
                        &code,
                        |_| {
                            std::thread::sleep(Duration::from_millis(400));
                            true
                        },
                        existing_timeouts,
                    )
                    .await
            })
        });
        let host_result = host.wait_for_existing_device(|_| true).await;
        let enroll_result = client_thread.join().unwrap();
        assert!(
            matches!(
                host_result,
                Err(DaemonError::Timeout) | Err(DaemonError::Transport(_))
            ),
            "unexpected host result: {host_result:?}"
        );
        assert!(enroll_result.is_err());
        assert!(!new_dir.path().join("identity.json").exists());
        assert!(!new_dir.path().join("identity.json.next").exists());
        let existing = Daemon::open(&existing_path, "existing-timeout-pass").unwrap();
        assert_eq!(existing.list_devices().unwrap().len(), 1);
    }

    #[test]
    fn join_options_debug_redacts_passphrase() {
        let dir = std::path::PathBuf::from("/tmp/redacted-example");
        let options = DeviceJoinOptions {
            data_dir: dir,
            passphrase: "super-secret-local-pass".to_string(),
            device_name: "Laptop".to_string(),
            device_id: None,
            listen_addr: "127.0.0.1:0".to_string(),
            advertise: None,
            ttl_ms: 600_000,
            now_ms: 1,
            expected_agent_id: "prg_aaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        };
        let debug = format!("{options:?}");
        assert!(!debug.contains("super-secret-local-pass"));
        assert!(debug.contains("<redacted>"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ack_loss_after_new_device_persist_returns_error_but_dir_reopens() {
        let new_dir = tempfile::tempdir().unwrap();
        let identity = Identity::generate();
        let raw_device_id = new_device_id();
        let timeouts = EnrollmentTimeouts {
            human: Duration::from_secs(2),
            io: Duration::from_millis(250),
            accept: Duration::from_secs(2),
            dial: Duration::from_secs(5),
        };
        let host = DeviceJoinHost::start_with_timeouts(
            options_for(new_dir.path(), identity.agent_id()),
            timeouts,
        )
        .await
        .unwrap();
        let code = host.enrollment_code().to_string();
        let host_task = host.wait_for_existing_device(|_| true);
        let raw_task = raw_existing_enroll_without_ack(
            &code,
            &identity,
            &raw_device_id,
            "Raw Existing Device",
        );
        let (host_result, new_device_id) = tokio::join!(host_task, raw_task);
        assert!(host_result.is_err(), "missing ack must surface an error");
        // The new device persisted before sending complete; it must reopen as a valid identity.
        let reopened = Daemon::open(new_dir.path(), LOCAL_PASS).unwrap();
        assert_eq!(
            reopened.public_identity(),
            identity.public_identity("Raw Existing", Vec::new())
        );
        let current = reopened.current_device().unwrap();
        assert_eq!(current.device_id, new_device_id);
        let parent = reopened
            .list_devices()
            .unwrap()
            .into_iter()
            .find(|d| d.device_id == raw_device_id)
            .unwrap();
        assert!(!parent.is_current);
        assert_eq!(parent.display_name, "Raw Existing Device");
        assert!(reopened.list_peers().unwrap().is_empty());
    }
}
