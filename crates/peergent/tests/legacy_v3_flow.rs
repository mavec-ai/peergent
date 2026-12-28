use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use argon2::{Algorithm, Argon2, Params, Version as Argon2Version};
use async_trait::async_trait;
use chacha20poly1305::{
    KeyInit as _, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use peergent::{
    Daemon, DaemonError, DaemonOptions, DepositResult, PairingHost, PostboxApi, PostboxError,
    PostboxRecord, StoredEnvelope, StoredRelationship, relationship_key_state,
};
use peergent_core::{
    HybridSignature, MessageEnvelope, MessageKind, Part, Relationship, RelationshipState,
    TrustPreset,
};
use peergent_crypto::{Identity, b64url_encode, encrypt_keystore};
use peergent_store::{NewPostboxOutbox, Store, StoredIdentity};

const PASS: &str = "legacy-flow-passphrase-123";

fn text(body: &str) -> Part {
    Part::Text {
        text: body.to_string(),
    }
}

fn v1_keystore(identity: &Identity, passphrase: &str) -> String {
    let salt = [0x33u8; 16];
    let nonce = [0x44u8; 24];
    let m_cost = 8192u32;
    let t_cost = 1u32;
    let p_cost = 1u32;
    let params = Params::new(m_cost, t_cost, p_cost, Some(32)).unwrap();
    let argon2 = Argon2::new(Algorithm::Argon2id, Argon2Version::V0x13, params);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(passphrase.as_bytes(), &salt, &mut key)
        .unwrap();
    let cipher = XChaCha20Poly1305::new_from_slice(&key).unwrap();
    let payload = serde_json::json!({
        "ed25519_secret_hex": hex::encode(identity.ed25519_secret_bytes().as_slice()),
        "x25519_secret_hex": hex::encode(identity.x25519_secret_bytes().as_slice()),
    });
    let plaintext = serde_json::to_vec(&payload).unwrap();
    let aad = format!("peergent-keystore-v1|argon2id|{m_cost}|{t_cost}|{p_cost}");
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: aad.as_bytes(),
            },
        )
        .unwrap();
    serde_json::to_string(&serde_json::json!({
        "version": 1,
        "kdf": "argon2id",
        "m_cost_kib": m_cost,
        "t_cost": t_cost,
        "p_cost": p_cost,
        "salt": b64url_encode(salt),
        "nonce": b64url_encode(nonce),
        "ciphertext": b64url_encode(ciphertext),
    }))
    .unwrap()
}

fn legacy_envelope_json(id: &str, rel: &str, from: &str, to: &str, body: &str) -> String {
    serde_json::json!({
        "v": 1,
        "id": id,
        "rel": rel,
        "generation": 1,
        "conv": rel,
        "from": from,
        "to": to,
        "ts_ms": 900,
        "kind": "message",
        "parts": [{"type": "text", "text": body}],
        "in_reply_to": null,
        "expires_at_ms": null,
        "sig": "bGVnYWN5LXNpZw"
    })
    .to_string()
}

/// Create a schema-v5 store fixture with one classical identity row, one legacy
/// v2 relationship (empty PQ columns), and one legacy v1 message row.
fn write_v5_store(path: &Path, identity: &Identity, peer: &Identity) {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute_batch(
        "CREATE TABLE identity (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            agent_id TEXT NOT NULL, display_name TEXT NOT NULL,
            ed25519_pub TEXT NOT NULL, x25519_pub TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL
         );
         CREATE TABLE relationships (
            id TEXT PRIMARY KEY, peer_agent_id TEXT NOT NULL,
            peer_display_name TEXT NOT NULL, peer_ed25519_pub TEXT NOT NULL,
            peer_x25519_pub TEXT NOT NULL,
            peer_endpoints_json TEXT NOT NULL DEFAULT '[]',
            preset TEXT NOT NULL, mode TEXT NOT NULL DEFAULT 'mediated',
            state TEXT NOT NULL, space_only INTEGER NOT NULL,
            generation INTEGER NOT NULL, revision INTEGER NOT NULL,
            started_at_ms INTEGER NOT NULL, created_at_ms INTEGER NOT NULL,
            updated_at_ms INTEGER NOT NULL
         );
         CREATE INDEX idx_relationships_peer ON relationships(peer_agent_id);
         CREATE UNIQUE INDEX idx_relationships_one_live_peer
            ON relationships(peer_agent_id)
            WHERE state NOT IN ('revoked', 'expired');
         CREATE TABLE invites (
            id TEXT PRIMARY KEY, secret_hash TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL,
            consumed_at_ms INTEGER
         );
         CREATE TABLE messages (
            id TEXT PRIMARY KEY,
            relationship_id TEXT NOT NULL REFERENCES relationships(id),
            direction TEXT NOT NULL CHECK (direction IN ('inbound', 'outbound')),
            envelope_json TEXT NOT NULL, created_at_ms INTEGER NOT NULL
         );
         CREATE INDEX idx_messages_rel ON messages(relationship_id, created_at_ms);
         CREATE TABLE rules (
            id TEXT PRIMARY KEY,
            relationship_id TEXT NOT NULL REFERENCES relationships(id),
            rule_json TEXT NOT NULL, created_at_ms INTEGER NOT NULL
         );
         CREATE TABLE approvals (
            id TEXT PRIMARY KEY,
            relationship_id TEXT NOT NULL REFERENCES relationships(id),
            status TEXT NOT NULL, created_at_ms INTEGER NOT NULL,
            resolved_at_ms INTEGER, claimed_at_ms INTEGER, claim_id TEXT,
            payload_json TEXT NOT NULL
         );
         CREATE TABLE audit_log (
            seq INTEGER PRIMARY KEY AUTOINCREMENT, ts_ms INTEGER NOT NULL,
            actor TEXT NOT NULL, event TEXT NOT NULL, detail_json TEXT NOT NULL,
            prev_hash TEXT NOT NULL, hash TEXT NOT NULL
         );
         CREATE TABLE postbox_outbox (
            message_id TEXT PRIMARY KEY,
            relationship_id TEXT NOT NULL REFERENCES relationships(id),
            generation INTEGER NOT NULL, routing_id TEXT NOT NULL,
            deposit_id TEXT NOT NULL, expires_at_ms INTEGER NOT NULL,
            record_json TEXT NOT NULL,
            state TEXT NOT NULL CHECK (state IN ('pending','deposited','withdraw_pending')),
            attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at_ms INTEGER NOT NULL,
            last_error TEXT, created_at_ms INTEGER NOT NULL,
            updated_at_ms INTEGER NOT NULL, UNIQUE(routing_id, deposit_id)
         );
         CREATE INDEX idx_postbox_outbox_state_next ON postbox_outbox(state, next_attempt_at_ms);
         CREATE INDEX idx_postbox_outbox_rel ON postbox_outbox(relationship_id, state);",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO identity (id, agent_id, display_name, ed25519_pub, x25519_pub, created_at_ms)
         VALUES (1, ?1, 'Alice', ?2, ?3, 10)",
        rusqlite::params![
            identity.agent_id(),
            b64url_encode(identity.ed25519_public()),
            b64url_encode(identity.x25519_public())
        ],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO relationships (
            id, peer_agent_id, peer_display_name, peer_ed25519_pub, peer_x25519_pub,
            peer_endpoints_json, preset, mode, state, space_only, generation, revision,
            started_at_ms, created_at_ms, updated_at_ms)
         VALUES ('rel-legacy', ?1, 'Bob', ?2, ?3, '[]', 'collaborator', 'mediated',
                 'active', 0, 1, 1, 100, 100, 100)",
        rusqlite::params![
            peer.agent_id(),
            b64url_encode(peer.ed25519_public()),
            b64url_encode(peer.x25519_public())
        ],
    )
    .unwrap();
    let legacy_json = legacy_envelope_json(
        "m-legacy",
        "rel-legacy",
        peer.agent_id(),
        identity.agent_id(),
        "old v2 hello",
    );
    conn.execute(
        "INSERT INTO messages (id, relationship_id, direction, envelope_json, created_at_ms)
         VALUES ('m-legacy', 'rel-legacy', 'inbound', ?1, 900)",
        rusqlite::params![legacy_json],
    )
    .unwrap();
    conn.pragma_update(None, "user_version", 5).unwrap();
}

fn identity_row(identity: &Identity) -> StoredIdentity {
    StoredIdentity {
        agent_id: identity.agent_id().to_string(),
        display_name: "Test".to_string(),
        ed25519_pub: b64url_encode(identity.ed25519_public()),
        x25519_pub: b64url_encode(identity.x25519_public()),
        ml_dsa_pub: b64url_encode(identity.ml_dsa_public()),
        ml_kem_pub: b64url_encode(identity.ml_kem_public()),
        created_at_ms: 10,
        key_generation: identity.generation(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v1_keystore_and_v5_store_migrate_identity_preserve_legacy_history_and_repair() {
    let dir = tempfile::tempdir().unwrap();
    let alice_seed = Identity::generate();
    let bob = Identity::generate();
    let legacy_alice = Identity::from_legacy_secret_bytes(
        &alice_seed.ed25519_secret_bytes(),
        &alice_seed.x25519_secret_bytes(),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("identity.json"),
        v1_keystore(&alice_seed, PASS),
    )
    .unwrap();
    write_v5_store(&dir.path().join("peergent.sqlite"), &alice_seed, &bob);

    let daemon = Daemon::open(dir.path(), PASS).unwrap();
    assert_eq!(daemon.agent_id(), legacy_alice.agent_id());
    // Identity row PQ columns were backfilled with migration-derived keys and
    // audited exactly once.
    {
        let store = Store::open(&dir.path().join("peergent.sqlite")).unwrap();
        let row = store.get_identity().unwrap().unwrap();
        assert_eq!(row.ml_dsa_pub, b64url_encode(legacy_alice.ml_dsa_public()));
        assert_eq!(row.ml_kem_pub, b64url_encode(legacy_alice.ml_kem_public()));
        let migrations = store
            .list_audit()
            .unwrap()
            .into_iter()
            .filter(|entry| entry.event == "identity_pq_migrated")
            .count();
        assert_eq!(migrations, 1);
    }

    // Legacy relationship is readable/display-only with legacy_v2 state.
    let legacy_peer = daemon.peer(bob.agent_id()).unwrap();
    assert!(legacy_peer.is_legacy_v2());
    assert_eq!(relationship_key_state(&legacy_peer), "legacy_v2");
    let messages = daemon.messages(bob.agent_id()).unwrap();
    assert_eq!(messages.len(), 1);
    assert!(messages[0].envelope.is_legacy_v2());
    let StoredEnvelope::LegacyV1(legacy) = &messages[0].envelope else {
        panic!("expected legacy stored envelope");
    };
    assert_eq!(legacy.id, "m-legacy");
    assert_eq!(legacy.parts, vec![text("old v2 hello")]);

    // All active cryptographic/transport operations fail closed with re-pair error.
    let err = daemon
        .submit_draft(bob.agent_id(), vec![text("hello")], "req", 5_000)
        .await
        .unwrap_err();
    assert!(matches!(err, DaemonError::LegacyRelationship), "{err:?}");

    // Reopen: migration is idempotent (no duplicate audit) and legacy data stays.
    drop(daemon);
    let daemon = Daemon::open(dir.path(), PASS).unwrap();
    {
        let store = Store::open(&dir.path().join("peergent.sqlite")).unwrap();
        let migrations = store
            .list_audit()
            .unwrap()
            .into_iter()
            .filter(|entry| entry.event == "identity_pq_migrated")
            .count();
        assert_eq!(migrations, 1);
    }

    // Re-pair with a fresh v3 Bob identity (same classical keys/agent_id, new PQ keys).
    let bob_v3_identity = Identity::from_secret_material(
        &bob.ed25519_secret_bytes(),
        &bob.x25519_secret_bytes(),
        &[0x51u8; 32],
        &[0x52u8; 64],
    )
    .unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    std::fs::write(
        dir_b.path().join("identity.json"),
        encrypt_keystore(&bob_v3_identity, PASS).unwrap(),
    )
    .unwrap();
    {
        let mut store = Store::open(&dir_b.path().join("peergent.sqlite")).unwrap();
        store.set_identity(&identity_row(&bob_v3_identity)).unwrap();
    }
    let bob_daemon = Daemon::open(dir_b.path(), PASS).unwrap();
    let bob_listener = bob_daemon.secure_listener("127.0.0.1:0").await.unwrap();
    let bob_addr = bob_listener.tcp_local_addr().unwrap().to_string();

    let host = PairingHost::start(
        &daemon,
        "127.0.0.1:0",
        "Alice",
        60_000,
        peergent::util::now_ms(),
        false,
    )
    .await
    .unwrap();
    let code = host.invite_code().to_string();
    let prompt_seen = Arc::new(std::sync::Mutex::new(None));
    let prompt_cb = prompt_seen.clone();
    let (host_res, join_res) = tokio::join!(
        host.wait_for_peer(move |prompt| {
            *prompt_cb.lock().unwrap() = Some(prompt.clone());
            true
        }),
        bob_daemon.join_invite(&code, &bob_addr, |_| true)
    );
    let host_rel = host_res.unwrap();
    let join_rel = join_res.unwrap();
    assert_eq!(host_rel.relationship.id, join_rel.relationship.id);
    let prompt = prompt_seen.lock().unwrap().clone().unwrap();
    let replacement = prompt.replacement.expect("host replacement preview");
    assert_eq!(replacement.old_rel_id, "rel-legacy");
    assert_eq!(replacement.new_rel_id, host_rel.relationship.id);
    assert!(replacement.pq_keys_changed);

    let peers = daemon.list_peers().unwrap();
    let old = peers
        .iter()
        .find(|peer| peer.relationship.id == "rel-legacy")
        .unwrap();
    assert_eq!(old.relationship.state, RelationshipState::Revoked);
    let active = peers
        .iter()
        .find(|peer| peer.relationship.id == host_rel.relationship.id)
        .unwrap();
    assert_eq!(active.relationship.state, RelationshipState::Active);
    assert_eq!(relationship_key_state(active), "v3");
    assert_eq!(
        active.peer_ml_dsa_pub,
        b64url_encode(bob_v3_identity.ml_dsa_public())
    );
    assert_eq!(
        active.peer_ml_kem_pub,
        b64url_encode(bob_v3_identity.ml_kem_public())
    );
    let superseded = daemon
        .audit_events()
        .unwrap()
        .into_iter()
        .filter(|entry| entry.event == "relationship_superseded")
        .collect::<Vec<_>>();
    assert_eq!(superseded.len(), 1);
    let detail: serde_json::Value = serde_json::from_str(&superseded[0].detail_json).unwrap();
    assert_eq!(detail["old_rel_id"], "rel-legacy");
    assert_eq!(detail["pq_keys_changed"], true);
}

#[test]
fn identity_pq_columns_partial_or_mismatched_fail_closed_as_identity_mismatch() {
    let identity = Identity::generate();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("identity.json"),
        encrypt_keystore(&identity, PASS).unwrap(),
    )
    .unwrap();
    {
        let mut store = Store::open(&dir.path().join("peergent.sqlite")).unwrap();
        store.set_identity(&identity_row(&identity)).unwrap();
    }
    // Sanity: opens cleanly while PQ columns match keystore-derived identity.
    drop(Daemon::open(dir.path(), PASS).unwrap());

    let conn = rusqlite::Connection::open(dir.path().join("peergent.sqlite")).unwrap();
    conn.execute("UPDATE identity SET ml_kem_pub = '' WHERE id = 1", [])
        .unwrap();
    drop(conn);
    assert!(matches!(
        Daemon::open(dir.path(), PASS),
        Err(DaemonError::IdentityMismatch)
    ));

    let conn = rusqlite::Connection::open(dir.path().join("peergent.sqlite")).unwrap();
    conn.execute(
        "UPDATE identity SET ml_dsa_pub = 'bogus', ml_kem_pub = 'bogus' WHERE id = 1",
        [],
    )
    .unwrap();
    drop(conn);
    assert!(matches!(
        Daemon::open(dir.path(), PASS),
        Err(DaemonError::IdentityMismatch)
    ));
}

struct RecordingPostbox {
    deposits: AtomicUsize,
    acks: AtomicUsize,
    fetches: AtomicUsize,
    fail_ack: bool,
}

#[async_trait]
impl PostboxApi for RecordingPostbox {
    async fn deposit(&self, _record: &PostboxRecord) -> Result<DepositResult, PostboxError> {
        self.deposits.fetch_add(1, Ordering::SeqCst);
        Ok(DepositResult { duplicate: false })
    }

    async fn fetch(&self, _routing_ids: &[String]) -> Result<Vec<PostboxRecord>, PostboxError> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        Ok(Vec::new())
    }

    async fn ack(&self, _routing_id: &str, _deposit_ids: &[String]) -> Result<u64, PostboxError> {
        self.acks.fetch_add(1, Ordering::SeqCst);
        if self.fail_ack {
            Err(PostboxError::Io)
        } else {
            Ok(1)
        }
    }
}

fn active_relationship(id: &str, peer: &Identity, with_pq: bool) -> StoredRelationship {
    let mut rel = Relationship::new(id, peer.agent_id(), "Peer", TrustPreset::Collaborator, 100);
    rel.transition(RelationshipState::Accepted, 100).unwrap();
    rel.transition(RelationshipState::Connecting, 100).unwrap();
    rel.transition(RelationshipState::Active, 100).unwrap();
    StoredRelationship {
        relationship: rel,
        peer_ed25519_pub: b64url_encode(peer.ed25519_public()),
        peer_x25519_pub: b64url_encode(peer.x25519_public()),
        peer_ml_dsa_pub: if with_pq {
            b64url_encode(peer.ml_dsa_public())
        } else {
            String::new()
        },
        peer_ml_kem_pub: String::new(),
        peer_endpoints: Vec::new(),
        peer_key_generation: 0,
        peer_root_ed25519_pub: String::new(),
        peer_root_x25519_pub: String::new(),
        peer_root_ml_dsa_pub: String::new(),
    }
}

fn outbox_item(id: &str, rel: &str, from: &str, to: &str) -> NewPostboxOutbox {
    let mut envelope = MessageEnvelope::new(
        rel,
        1,
        rel,
        from,
        to,
        1_000,
        MessageKind::Message,
        vec![text("queued before upgrade")],
    );
    envelope.id = id.to_string();
    envelope.sig = HybridSignature::default();
    NewPostboxOutbox {
        message_id: id.to_string(),
        relationship_id: rel.to_string(),
        generation: 1,
        routing_id: format!("route-{id}"),
        deposit_id: format!("deposit-{id}"),
        expires_at_ms: 100_000,
        record_json: "{}".to_string(),
        envelope,
        next_attempt_at_ms: 1_000,
        created_at_ms: 1_000,
    }
}

#[tokio::test]
async fn postbox_drain_cancels_legacy_and_corrupt_pending_rows_and_fetch_skips_them() {
    let dir = tempfile::tempdir().unwrap();
    let options = DaemonOptions::tcp_only().with_postbox(Arc::new(RecordingPostbox {
        deposits: AtomicUsize::new(0),
        acks: AtomicUsize::new(0),
        fetches: AtomicUsize::new(0),
        fail_ack: false,
    }));
    let daemon = Daemon::init_with_options(dir.path(), "Alice", PASS, options).unwrap();
    let alice_id = daemon.agent_id().to_string();
    drop(daemon);

    let legacy_peer = Identity::generate();
    let corrupt_peer = Identity::generate();
    {
        let mut store = Store::open(&dir.path().join("peergent.sqlite")).unwrap();
        // Legacy row: both PQ columns empty.
        let legacy_rel = active_relationship("rel-legacy", &legacy_peer, false);
        assert!(legacy_rel.is_legacy_v2());
        store.upsert_relationship(&legacy_rel).unwrap();
        // Corrupt row: ML-DSA present, ML-KEM empty (partial pins).
        let corrupt_rel = active_relationship("rel-corrupt", &corrupt_peer, true);
        store.upsert_relationship(&corrupt_rel).unwrap();

        for (id, rel, to) in [
            ("leg-pending", "rel-legacy", legacy_peer.agent_id()),
            ("leg-deposited", "rel-legacy", legacy_peer.agent_id()),
            ("corrupt-pending", "rel-corrupt", corrupt_peer.agent_id()),
        ] {
            let item = outbox_item(id, rel, &alice_id, to);
            let outcome = store.commit_queued_postbox(&item, 2_000).unwrap();
            assert!(matches!(
                outcome,
                peergent_store::PostboxCommitOutcome::Committed { .. }
            ));
        }
        assert!(
            store
                .mark_postbox_deposited("leg-deposited", "deposit-leg-deposited", 2_100)
                .unwrap()
        );
    }

    let fake = Arc::new(RecordingPostbox {
        deposits: AtomicUsize::new(0),
        acks: AtomicUsize::new(0),
        fetches: AtomicUsize::new(0),
        fail_ack: false,
    });
    let options = DaemonOptions::tcp_only().with_postbox(fake.clone());
    let daemon = Daemon::open_with_options(dir.path(), PASS, options).unwrap();

    // Fetch skips legacy rows and reports corrupt rows without any network fetch.
    let fetch = daemon.fetch_postbox(3_000).await.unwrap();
    assert_eq!(fetch.legacy_skipped, 1);
    assert_eq!(fetch.fetch_failed, 1);
    assert_eq!(fetch.relationships, 0);
    assert_eq!(fake.fetches.load(Ordering::SeqCst), 0);

    // Drain: pending legacy row deleted locally; deposited legacy row withdrawn
    // via relay ack; pending corrupt row deleted locally with corrupt reason.
    let drain = daemon.drain_postbox_outbox(3_000).await.unwrap();
    assert_eq!(drain.deposited, 0);
    assert_eq!(drain.cancelled, 3);
    assert_eq!(drain.withdrawn, 1);
    assert_eq!(fake.deposits.load(Ordering::SeqCst), 0);
    assert_eq!(fake.acks.load(Ordering::SeqCst), 1);
    {
        let store = Store::open(&dir.path().join("peergent.sqlite")).unwrap();
        assert!(store.get_postbox_outbox("leg-pending").unwrap().is_none());
        assert!(store.get_postbox_outbox("leg-deposited").unwrap().is_none());
        assert!(
            store
                .get_postbox_outbox("corrupt-pending")
                .unwrap()
                .is_none()
        );
        let cancels: Vec<(String, String)> = store
            .list_audit()
            .unwrap()
            .into_iter()
            .filter(|entry| entry.event == "postbox_outbox_cancelled")
            .map(|entry| {
                let detail: serde_json::Value = serde_json::from_str(&entry.detail_json).unwrap();
                (
                    detail["message_id"].as_str().unwrap().to_string(),
                    detail["reason"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        assert!(cancels.contains(&("leg-pending".to_string(), "legacy_relationship".to_string())));
        assert!(cancels.contains(&(
            "leg-deposited".to_string(),
            "legacy_relationship".to_string()
        )));
        assert!(cancels.contains(&(
            "corrupt-pending".to_string(),
            "corrupt_peer_keys".to_string()
        )));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_invite_and_bare_v2_wire_frames_are_rejected_without_state_change() {
    use peergent_transport::{Connection, ExpectedTcpPeer, NoiseStaticKeys, connect_tcp};

    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::init(dir.path(), "Alice", PASS).unwrap();

    // Old `prg1` invite rejected with the explicit protocol-v2 re-pair error.
    let err = daemon
        .join_invite("prg1.AAAA.BBBB", "127.0.0.1:19997", |_| true)
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("protocol v2 invites are rejected; create a new v3 invite"),
        "unexpected invite error: {err}"
    );

    // A v3 transport peer sending a bare legacy v2 application frame (no v:3
    // wrapper) is rejected before channel auth/state change.
    let listener = daemon.secure_listener("127.0.0.1:0").await.unwrap();
    let addr = listener.tcp_local_addr().unwrap();
    let peer = Identity::generate();
    let peer_keys = NoiseStaticKeys::new(&peer.x25519_secret_bytes(), &peer.ml_kem_seed_bytes());
    let daemon_public = daemon.public_identity();
    let expected_daemon = ExpectedTcpPeer::new(
        daemon_public.x25519_pub_bytes().unwrap(),
        daemon_public.ml_kem_pub_bytes().unwrap(),
    );
    let accept = tokio::spawn({
        let daemon = daemon.clone();
        async move {
            daemon
                .accept_inbound(&listener, Duration::from_secs(5))
                .await
        }
    });
    let noise = connect_tcp(addr, &peer_keys, &expected_daemon, Duration::from_secs(3))
        .await
        .unwrap();
    let mut conn = Connection::Tcp(noise);
    conn.send_json(&serde_json::json!({
        "type": "envelope",
        "envelope": {
            "v": 1,
            "id": "m-v2",
            "rel": "rel-old",
            "generation": 1,
            "conv": "rel-old",
            "from": peer.agent_id(),
            "to": daemon.agent_id(),
            "ts_ms": 1000,
            "kind": "message",
            "parts": [{"type": "text", "text": "legacy"}],
            "sig": "bGVnYWN5"
        }
    }))
    .await
    .unwrap();
    let err = accept.await.unwrap().unwrap_err();
    assert!(
        matches!(&err, DaemonError::Protocol(msg) if msg.contains("missing wire protocol version")),
        "unexpected error for bare v2 frame: {err:?}"
    );
    // No state change: no message ingested and no rejection audit written for
    // an unauthenticated pre-channel-auth frame.
    assert!(
        daemon
            .audit_events()
            .unwrap()
            .iter()
            .all(|entry| entry.event != "message_received")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_inbound_from_legacy_relationship_is_rejected_with_audit_reason() {
    use peergent::wire::{WireMessage, parse_wire_frame, serialize_wire_frame};
    use peergent_crypto::{SignatureDomain, channel_auth_responder_bytes, verify_hybrid_signature};
    use peergent_transport::{Connection, ExpectedTcpPeer, NoiseStaticKeys, connect_tcp};

    let dir = tempfile::tempdir().unwrap();
    let alice = Identity::generate();
    let bob = Identity::generate();
    std::fs::write(
        dir.path().join("identity.json"),
        encrypt_keystore(&alice, PASS).unwrap(),
    )
    .unwrap();
    {
        let mut store = Store::open(&dir.path().join("peergent.sqlite")).unwrap();
        store.set_identity(&identity_row(&alice)).unwrap();
        let legacy_rel = active_relationship("rel-legacy", &bob, false);
        store.upsert_relationship(&legacy_rel).unwrap();
    }
    let daemon = Daemon::open(dir.path(), PASS).unwrap();
    let listener = daemon.secure_listener("127.0.0.1:0").await.unwrap();
    let addr = listener.tcp_local_addr().unwrap();

    let bob_keys = NoiseStaticKeys::new(&bob.x25519_secret_bytes(), &bob.ml_kem_seed_bytes());
    let expected_alice = ExpectedTcpPeer::new(alice.x25519_public(), alice.ml_kem_public());
    let accept = tokio::spawn({
        let daemon = daemon.clone();
        async move {
            daemon
                .accept_inbound(&listener, Duration::from_secs(5))
                .await
        }
    });
    let noise = connect_tcp(addr, &bob_keys, &expected_alice, Duration::from_secs(3))
        .await
        .unwrap();
    let mut conn = Connection::Tcp(noise);
    conn.send_bytes(&serialize_wire_frame(&WireMessage::ChannelHello {}).unwrap())
        .await
        .unwrap();
    let reply = parse_wire_frame(&conn.recv_bytes().await.unwrap()).unwrap();
    let WireMessage::ChannelAuth { signature } = reply else {
        panic!("expected channel_auth, got {reply:?}");
    };
    let transcript = channel_auth_responder_bytes(&conn.channel_binding());
    verify_hybrid_signature(
        &alice.ed25519_public(),
        &alice.ml_dsa_public(),
        SignatureDomain::ChannelAuth,
        &transcript,
        &signature,
    )
    .unwrap();
    let mut envelope = MessageEnvelope::new(
        "rel-legacy",
        1,
        "rel-legacy",
        bob.agent_id(),
        alice.agent_id(),
        2_000,
        MessageKind::Message,
        vec![text("should be rejected")],
    );
    envelope.sig = bob.sign(
        SignatureDomain::Envelope,
        &envelope.signing_bytes().unwrap(),
    );
    conn.send_bytes(
        &serialize_wire_frame(&WireMessage::Envelope {
            envelope: envelope.clone(),
        })
        .unwrap(),
    )
    .await
    .unwrap();
    let reply = parse_wire_frame(&conn.recv_bytes().await.unwrap()).unwrap();
    assert!(matches!(reply, WireMessage::Error { .. }), "got {reply:?}");

    let err = accept.await.unwrap().unwrap_err();
    assert!(matches!(err, DaemonError::LegacyRelationship), "{err:?}");
    let rejected = daemon
        .audit_events()
        .unwrap()
        .into_iter()
        .filter(|entry| entry.event == "inbound_rejected")
        .collect::<Vec<_>>();
    assert_eq!(rejected.len(), 1);
    let detail: serde_json::Value = serde_json::from_str(&rejected[0].detail_json).unwrap();
    assert_eq!(detail["reason"], "legacy_relationship");
    assert!(daemon.messages(bob.agent_id()).unwrap().is_empty());
}
