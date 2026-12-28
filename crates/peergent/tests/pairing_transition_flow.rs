//! Pairing root-pin, rotation-generation, prompt-summary, and stale-peer tests.

use std::time::Duration;

use peergent::{Daemon, DaemonError, DaemonOptions, PairingHost, PairingPrompt, TransportError};
use peergent_crypto::{b64url_encode, ml_dsa_fingerprint};
use peergent_store::StoredRelationship;
const PASS: &str = "pairing-lifecycle-passphrase";
const BACKUP_PASS: &str = "pairing-backup-passphrase";

async fn pair(
    host_daemon: &Daemon,
    join_daemon: &Daemon,
) -> (
    StoredRelationship,
    StoredRelationship,
    PairingPrompt,
    PairingPrompt,
) {
    let host = PairingHost::start(
        host_daemon,
        "127.0.0.1:0",
        host_daemon.display_name(),
        60_000,
        peergent::util::now_ms(),
        false,
    )
    .await
    .unwrap();
    let code = host.invite_code().to_string();
    let mut host_prompt = None;
    let mut join_prompt = None;
    let (host_result, join_result) = tokio::join!(
        host.wait_for_peer(|prompt| {
            host_prompt = Some(prompt.clone());
            true
        }),
        join_daemon.join_invite(&code, "127.0.0.1:7100", |prompt| {
            join_prompt = Some(prompt.clone());
            true
        })
    );
    (
        host_result.unwrap(),
        join_result.unwrap(),
        host_prompt.unwrap(),
        join_prompt.unwrap(),
    )
}

fn assert_no_replacement(prompt: &PairingPrompt) {
    assert!(
        prompt.replacement.is_none(),
        "unexpected replacement prompt: {:?}",
        prompt.replacement
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fresh_pairing_pins_gen0_roots_and_shows_peer_summary() {
    let a_dir = tempfile::tempdir().unwrap();
    let b_dir = tempfile::tempdir().unwrap();
    let a = Daemon::init_with_device_name(a_dir.path(), "Alice", "A Laptop", PASS).unwrap();
    let b = Daemon::init_with_device_name(b_dir.path(), "Bob", "B Laptop", PASS).unwrap();
    let a_pub = a.public_identity();
    let b_pub = b.public_identity();
    let (on_a, on_b, host_prompt, join_prompt) = pair(&a, &b).await;

    assert_eq!(host_prompt.peer.agent_id, b_pub.agent_id);
    assert_eq!(host_prompt.peer.display_name, "Bob");
    assert_eq!(host_prompt.peer.key_generation, 0);
    assert_eq!(
        host_prompt.peer.ml_dsa_fingerprint,
        ml_dsa_fingerprint(&b_pub.ml_dsa_pub)
    );
    assert_eq!(join_prompt.peer.agent_id, a_pub.agent_id);
    assert_eq!(join_prompt.peer.display_name, "Alice");
    assert_eq!(join_prompt.peer.key_generation, 0);
    assert_eq!(
        join_prompt.peer.ml_dsa_fingerprint,
        ml_dsa_fingerprint(&a_pub.ml_dsa_pub)
    );
    assert_no_replacement(&host_prompt);
    assert_no_replacement(&join_prompt);

    assert_eq!(on_a.peer_key_generation, 0);
    assert_eq!(on_b.peer_key_generation, 0);
    assert_eq!(on_a.peer_root_ed25519_pub, b_pub.ed25519_pub);
    assert_eq!(on_a.peer_root_x25519_pub, b_pub.x25519_pub);
    assert_eq!(on_a.peer_root_ml_dsa_pub, b_pub.ml_dsa_pub);
    assert_eq!(on_b.peer_root_ed25519_pub, a_pub.ed25519_pub);
    assert_eq!(on_b.peer_root_x25519_pub, a_pub.x25519_pub);
    assert_eq!(on_b.peer_root_ml_dsa_pub, a_pub.ml_dsa_pub);
    assert_eq!(on_a.peer_ed25519_pub, b_pub.ed25519_pub);
    assert_eq!(on_b.peer_ed25519_pub, a_pub.ed25519_pub);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotation_replacement_warns_then_updates_pins_and_audit_fields() {
    let a_dir = tempfile::tempdir().unwrap();
    let b_dir = tempfile::tempdir().unwrap();
    let a = Daemon::init_with_device_name(a_dir.path(), "Alice", "A Laptop", PASS).unwrap();
    let b = Daemon::init_with_device_name(b_dir.path(), "Bob", "B Laptop", PASS).unwrap();
    let (_, old_on_b, _, _) = pair(&a, &b).await;
    let old_fingerprint = ml_dsa_fingerprint(&old_on_b.peer_ml_dsa_pub);
    let a0_pub = a.public_identity();

    let (a1, rotation) = a.rotate_identity(PASS, 2_000).unwrap();
    assert_eq!(rotation.new_generation, 1);
    let a1_pub = a1.public_identity();
    let new_fingerprint = ml_dsa_fingerprint(&a1_pub.ml_dsa_pub);
    assert_ne!(old_fingerprint, new_fingerprint);
    // A's local link to B was revoked by rotation; B's link to A is still live at gen0.
    assert_eq!(
        b.peer(a1.agent_id()).unwrap().relationship.id,
        old_on_b.relationship.id
    );

    // B rejects at the SAS prompt: old live relationship remains active/unchanged.
    let host = PairingHost::start(
        &b,
        "127.0.0.1:0",
        "Bob",
        60_000,
        peergent::util::now_ms(),
        false,
    )
    .await
    .unwrap();
    let code = host.invite_code().to_string();
    let mut rejected_prompt: Option<PairingPrompt> = None;
    let (host_result, join_result) = tokio::join!(
        host.wait_for_peer(|prompt| {
            rejected_prompt = Some(prompt.clone());
            false
        }),
        a1.join_invite(&code, "127.0.0.1:7101", |_| true)
    );
    assert!(matches!(host_result, Err(DaemonError::SasRejected)));
    assert!(join_result.is_err());
    let rejected = rejected_prompt.unwrap();
    let replacement = rejected.replacement.as_ref().unwrap();
    assert_eq!(replacement.old_rel_id, old_on_b.relationship.id);
    assert_eq!(replacement.old_key_generation, 0);
    assert_eq!(replacement.new_key_generation, 1);
    assert!(replacement.keys_rotated);
    assert!(replacement.pq_keys_changed);
    assert_eq!(replacement.old_ml_dsa_fingerprint, old_fingerprint);
    assert_eq!(replacement.new_ml_dsa_fingerprint, new_fingerprint);
    let still_old = b.peer(a1.agent_id()).unwrap();
    assert_eq!(still_old.relationship.id, old_on_b.relationship.id);
    assert_eq!(still_old.relationship.state.as_str(), "active");
    assert_eq!(still_old.peer_key_generation, 0);
    assert_eq!(still_old.peer_ed25519_pub, a0_pub.ed25519_pub);

    // Successful re-pair with explicit SAS confirmation.
    let (new_on_b, new_on_a, host_prompt, join_prompt) = pair(&b, &a1).await;
    let host_replacement = host_prompt.replacement.as_ref().unwrap();
    assert_eq!(host_replacement.old_rel_id, old_on_b.relationship.id);
    assert_eq!(host_replacement.old_key_generation, 0);
    assert_eq!(host_replacement.new_key_generation, 1);
    assert!(host_replacement.keys_rotated);
    assert!(host_replacement.pq_keys_changed);
    assert_eq!(host_replacement.old_ml_dsa_fingerprint, old_fingerprint);
    assert_eq!(host_replacement.new_ml_dsa_fingerprint, new_fingerprint);
    assert_eq!(host_prompt.peer.agent_id, a1_pub.agent_id);
    assert_eq!(host_prompt.peer.key_generation, 1);
    assert_eq!(host_prompt.peer.ml_dsa_fingerprint, new_fingerprint);
    assert_no_replacement(&join_prompt);
    assert_eq!(join_prompt.peer.agent_id, b.public_identity().agent_id);
    assert_eq!(join_prompt.peer.key_generation, 0);

    assert_eq!(new_on_b.peer_key_generation, 1);
    assert_eq!(new_on_b.peer_ed25519_pub, a1_pub.ed25519_pub);
    assert_eq!(
        new_on_b.peer_root_ed25519_pub,
        old_on_b.peer_root_ed25519_pub
    );
    assert_eq!(new_on_b.peer_root_x25519_pub, old_on_b.peer_root_x25519_pub);
    assert_eq!(new_on_b.peer_root_ml_dsa_pub, old_on_b.peer_root_ml_dsa_pub);
    assert_eq!(new_on_a.peer_key_generation, 0);
    assert_eq!(
        new_on_a.peer_root_ed25519_pub,
        b.public_identity().ed25519_pub
    );

    let superseded: Vec<serde_json::Value> = b
        .audit_events()
        .unwrap()
        .into_iter()
        .filter(|entry| entry.event == "relationship_superseded")
        .map(|entry| serde_json::from_str(&entry.detail_json).unwrap())
        .collect();
    let last = superseded.last().unwrap();
    assert_eq!(last["old_rel_id"], old_on_b.relationship.id);
    assert_eq!(last["new_rel_id"], new_on_b.relationship.id);
    assert_eq!(last["old_key_generation"], 0);
    assert_eq!(last["new_key_generation"], 1);
    assert_eq!(last["keys_rotated"], true);
    assert_eq!(last["pq_keys_changed"], true);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn same_generation_identical_replacement_is_allowed_and_unrotated() {
    let a_dir = tempfile::tempdir().unwrap();
    let b_dir = tempfile::tempdir().unwrap();
    let a = Daemon::init_with_device_name(a_dir.path(), "Alice", "A Laptop", PASS).unwrap();
    let b = Daemon::init_with_device_name(b_dir.path(), "Bob", "B Laptop", PASS).unwrap();
    let (_, on_b_first, _, _) = pair(&a, &b).await;
    let (on_b_second, on_a_second, host_prompt, join_prompt) = pair(&b, &a).await;
    let host_replacement = host_prompt.replacement.as_ref().unwrap();
    assert_eq!(host_replacement.old_rel_id, on_b_first.relationship.id);
    assert_eq!(host_replacement.new_rel_id, on_b_second.relationship.id);
    assert_eq!(host_replacement.old_key_generation, 0);
    assert_eq!(host_replacement.new_key_generation, 0);
    assert!(!host_replacement.keys_rotated);
    assert!(!host_replacement.pq_keys_changed);
    let join_replacement = join_prompt.replacement.as_ref().unwrap();
    assert_eq!(join_replacement.old_key_generation, 0);
    assert_eq!(join_replacement.new_key_generation, 0);
    assert!(!join_replacement.keys_rotated);
    assert!(!join_replacement.pq_keys_changed);
    assert_eq!(on_b_second.peer_key_generation, 0);
    assert_eq!(on_a_second.peer_key_generation, 0);
    let superseded = b
        .audit_events()
        .unwrap()
        .into_iter()
        .filter(|entry| entry.event == "relationship_superseded")
        .map(|entry| serde_json::from_str::<serde_json::Value>(&entry.detail_json).unwrap())
        .next_back()
        .unwrap();
    assert_eq!(superseded["old_key_generation"], 0);
    assert_eq!(superseded["new_key_generation"], 0);
    assert_eq!(superseded["keys_rotated"], false);
    assert_eq!(superseded["pq_keys_changed"], false);
}

async fn restore_stale_backup(
    backup: &str,
    passphrase: &str,
    label: &str,
) -> (tempfile::TempDir, Daemon) {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::restore_from_backup(
        dir.path(),
        passphrase,
        backup,
        BACKUP_PASS,
        label,
        DaemonOptions::default(),
    )
    .unwrap();
    (dir, daemon)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_invitees_are_rejected_before_dialing_and_old_backup_reaches_new_peers_only() {
    let a_dir = tempfile::tempdir().unwrap();
    let b_dir = tempfile::tempdir().unwrap();
    let a0 = Daemon::init_with_device_name(a_dir.path(), "Alice", "A Laptop", PASS).unwrap();
    let b = Daemon::init_with_device_name(b_dir.path(), "Bob", "B Laptop", PASS).unwrap();
    pair(&a0, &b).await;
    let backup = a0
        .create_backup_with_passphrase(BACKUP_PASS, 1_000)
        .unwrap();
    let (a1, _) = a0.rotate_identity(PASS, 2_000).unwrap();
    // B is now pinned at legitimate generation 1 for Alice.
    let (on_b_pinned, _, _, _) = pair(&b, &a1).await;
    assert_eq!(on_b_pinned.peer_key_generation, 1);
    let pinned_rel_id = on_b_pinned.relationship.id.clone();

    // Rollback: old gen0 backup restored as-is.
    let (_dir0, stale0) = restore_stale_backup(&backup, "stale-pass-0", "Old Alice").await;
    // Same-gen swap: competing gen1' (same root, different operational keys).
    let (_dir1, stale0_for_1) = restore_stale_backup(&backup, "stale-pass-1", "Old Alice").await;
    let (stale1, _) = stale0_for_1.rotate_identity("stale-pass-1", 3_000).unwrap();
    // Skipped generation: competing gen2' from the stale snapshot.
    let (_dir2, stale0_for_2) = restore_stale_backup(&backup, "stale-pass-2", "Old Alice").await;
    let (stale1_for_2, _) = stale0_for_2.rotate_identity("stale-pass-2", 3_000).unwrap();
    let (stale2, _) = stale1_for_2.rotate_identity("stale-pass-2", 4_000).unwrap();

    for (label, stale, needle) in [
        ("rollback gen0", &stale0, "rollback"),
        ("same-generation swap", &stale1, "same-generation"),
        ("skipped generation", &stale2, "generation"),
    ] {
        let host = PairingHost::start(
            stale,
            "127.0.0.1:0",
            "Alice",
            60_000,
            peergent::util::now_ms(),
            false,
        )
        .await
        .unwrap();
        let code = host.invite_code().to_string();
        let result = b
            .join_invite(&code, "127.0.0.1:7200", |_| {
                panic!("SAS must not run for {label}")
            })
            .await;
        match result {
            Err(DaemonError::Protocol(message)) => {
                assert!(
                    message.to_lowercase().contains(needle),
                    "{label}: expected {needle} in error, got {message}"
                );
            }
            other => panic!("{label}: expected protocol rejection, got {other:?}"),
        }
        // The stale host must have observed no TCP connection attempt at all.
        let accepted = host
            .listener()
            .accept_timeout(Duration::from_millis(300))
            .await;
        assert!(
            matches!(accepted, Err(TransportError::Timeout)),
            "{label}: invitee dialed before rejecting: {accepted:?}"
        );
        // B's pinned relationship remains intact and active.
        let peer = b.peer(a1.agent_id()).unwrap();
        assert_eq!(peer.relationship.id, pinned_rel_id);
        assert_eq!(peer.relationship.state.as_str(), "active");
        assert_eq!(peer.peer_key_generation, 1);
    }

    // Old snapshot is root-equivalent for a brand-new peer: normal SAS pairing succeeds.
    let d_dir = tempfile::tempdir().unwrap();
    let d = Daemon::init_with_device_name(d_dir.path(), "Dana", "D Laptop", PASS).unwrap();
    let (on_stale0, on_d, host_prompt, _) = pair(&stale0, &d).await;
    assert_eq!(on_d.peer_key_generation, 0);
    assert_eq!(
        on_d.peer_root_ed25519_pub,
        b64url_encode(stale0.public_identity().root_public_keys().unwrap().ed25519)
    );
    assert_eq!(on_stale0.peer_key_generation, 0);
    assert_eq!(host_prompt.peer.display_name, "Dana");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn newer_revoked_row_does_not_bypass_baseline_checks_or_hide_replacement_warning() {
    let a_dir = tempfile::tempdir().unwrap();
    let b_dir = tempfile::tempdir().unwrap();
    let a = Daemon::init_with_device_name(a_dir.path(), "Alice", "A Laptop", PASS).unwrap();
    let b = Daemon::init_with_device_name(b_dir.path(), "Bob", "B Laptop", PASS).unwrap();
    pair(&a, &b).await;

    // B revokes its link at a caller-supplied future timestamp (clock skew/manual time).
    // A still has a live relationship; B re-pairs at real time, so B's historical revoked
    // row has a newer updated_at_ms than the newly live row.
    let future = peergent::util::now_ms().saturating_add(86_400_000);
    b.revoke(a.agent_id(), future).unwrap();
    let (on_b_live0, _, _, _) = pair(&b, &a).await;
    assert_eq!(on_b_live0.relationship.state.as_str(), "active");

    let backup = a.create_backup_with_passphrase(BACKUP_PASS, 1_000).unwrap();
    let (a1, _) = a.rotate_identity(PASS, 2_000).unwrap();

    // B's host transition/preview must use its live gen0 row (not the newer revoked one).
    let (on_b1, _, host_prompt, _) = pair(&b, &a1).await;
    assert_eq!(on_b1.peer_key_generation, 1);
    let replacement = host_prompt
        .replacement
        .as_ref()
        .expect("live baseline must still produce a replacement warning");
    assert_eq!(replacement.old_rel_id, on_b_live0.relationship.id);
    assert_eq!(replacement.old_key_generation, 0);
    assert_eq!(replacement.new_key_generation, 1);
    assert!(replacement.keys_rotated);

    // Stale/competing identities from the old backup are still rejected using the live gen1 baseline.
    let c0_dir = tempfile::tempdir().unwrap();
    let c0 = Daemon::restore_from_backup(
        c0_dir.path(),
        "stale-pass-0",
        &backup,
        BACKUP_PASS,
        "Old Alice",
        DaemonOptions::default(),
    )
    .unwrap();
    let host = PairingHost::start(
        &c0,
        "127.0.0.1:0",
        "Alice",
        60_000,
        peergent::util::now_ms(),
        false,
    )
    .await
    .unwrap();
    let code = host.invite_code().to_string();
    let rollback = b
        .join_invite(&code, "127.0.0.1:7300", |_| panic!("SAS must not run"))
        .await;
    assert!(
        matches!(&rollback, Err(DaemonError::Protocol(message)) if message.contains("rollback")),
        "expected rollback rejection, got {rollback:?}"
    );
    assert!(matches!(
        host.listener()
            .accept_timeout(Duration::from_millis(250))
            .await,
        Err(TransportError::Timeout)
    ));

    let c1_dir = tempfile::tempdir().unwrap();
    let c0_for_swap = Daemon::restore_from_backup(
        c1_dir.path(),
        "stale-pass-1",
        &backup,
        BACKUP_PASS,
        "Old Alice",
        DaemonOptions::default(),
    )
    .unwrap();
    let (c1, _) = c0_for_swap.rotate_identity("stale-pass-1", 3_000).unwrap();
    let host = PairingHost::start(
        &c1,
        "127.0.0.1:0",
        "Alice",
        60_000,
        peergent::util::now_ms(),
        false,
    )
    .await
    .unwrap();
    let code = host.invite_code().to_string();
    let swap = b
        .join_invite(&code, "127.0.0.1:7301", |_| panic!("SAS must not run"))
        .await;
    assert!(
        matches!(&swap, Err(DaemonError::Protocol(message)) if message.contains("same-generation")),
        "expected same-generation rejection, got {swap:?}"
    );
    assert!(matches!(
        host.listener()
            .accept_timeout(Duration::from_millis(250))
            .await,
        Err(TransportError::Timeout)
    ));
}
