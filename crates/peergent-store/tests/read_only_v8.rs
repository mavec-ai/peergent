use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::time::{Duration, SystemTime};

use peergent_core::{
    Approval, ApprovalStatus, Capability, Draft, EndpointDescriptor, Part, Relationship,
    RelationshipState, TrustPreset, draft_hash,
};
use peergent_store::{Store, StoreError, StoredRelationship};
use rusqlite::Connection;

fn stored_relationship(id: &str, peer: &str, active: bool) -> StoredRelationship {
    let mut relationship = Relationship::new(id, peer, "Peer", TrustPreset::Collaborator, 100);
    if active {
        relationship
            .transition(RelationshipState::Accepted, 100)
            .unwrap();
        relationship
            .transition(RelationshipState::Connecting, 100)
            .unwrap();
        relationship
            .transition(RelationshipState::Active, 100)
            .unwrap();
    }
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

fn sample_approval(id: &str, rel: &str, peer: &str) -> Approval {
    let draft = Draft::new(
        vec![Part::Text {
            text: "Thursday works".to_string(),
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

fn seed(store: &mut Store) {
    store
        .upsert_relationship(&stored_relationship("rel-1", "prg_bob", true))
        .unwrap();
    store
        .create_approval(&sample_approval("appr-1", "rel-1", "prg_bob"))
        .unwrap();
    store.append_audit("alice", "init", "{}", 100).unwrap();
}

fn stat_snapshot(path: &std::path::Path) -> (u64, u32, SystemTime) {
    let meta = fs::metadata(path).unwrap();
    (meta.len(), meta.mode(), meta.modified().unwrap())
}

#[test]
fn missing_path_errors_and_creates_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("missing.sqlite");
    let err = match Store::open_read_only(&path) {
        Ok(_) => panic!("missing store must error"),
        Err(err) => err,
    };
    assert!(matches!(err, StoreError::Io(_) | StoreError::Sqlite(_)));
    assert!(!path.exists());
    assert!(!dir.path().join("missing.sqlite.locks").exists());
    assert!(!dir.path().join("missing.sqlite-wal").exists());
    assert!(!dir.path().join("missing.sqlite-shm").exists());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn rejects_symlink_and_non_file() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real.sqlite");
    {
        let mut store = Store::open(&real).unwrap();
        seed(&mut store);
    }
    let link = dir.path().join("link.sqlite");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(Store::open_read_only(&link).is_err());
    let subdir = dir.path().join("adir");
    fs::create_dir(&subdir).unwrap();
    assert!(Store::open_read_only(&subdir).is_err());
    assert!(!dir.path().join("link.sqlite.locks").exists());
}

#[test]
fn reads_while_writer_holds_wal_without_touching_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("peergent.sqlite");
    let mut writer = Store::open(&path).unwrap();
    seed(&mut writer);
    let wal = dir.path().join("peergent.sqlite-wal");
    let shm = dir.path().join("peergent.sqlite-shm");
    assert!(wal.exists() && shm.exists());

    // Give the filesystem clock time to distinguish a rewrite.
    std::thread::sleep(Duration::from_millis(20));
    let main_before = stat_snapshot(&path);
    let wal_before = stat_snapshot(&wal);
    let shm_before = stat_snapshot(&shm);
    let audit_before = writer.list_audit().unwrap().len();

    let reader = Store::open_read_only(&path).unwrap();
    assert_eq!(
        reader
            .list_approvals(Some(ApprovalStatus::Pending))
            .unwrap()
            .len(),
        1
    );
    assert_eq!(reader.list_relationships().unwrap().len(), 1);
    assert_eq!(
        reader
            .get_relationship_by_agent("prg_bob")
            .unwrap()
            .unwrap()
            .relationship
            .id,
        "rel-1"
    );
    assert_eq!(reader.list_audit().unwrap().len(), audit_before);
    drop(reader);

    assert_eq!(stat_snapshot(&path), main_before);
    assert_eq!(stat_snapshot(&wal), wal_before);
    assert_eq!(stat_snapshot(&shm), shm_before);
    assert_eq!(writer.list_audit().unwrap().len(), audit_before);
    assert!(!dir.path().join("peergent.sqlite.locks").exists());
    // Writer is still usable after the read-only open.
    writer.append_audit("alice", "post", "{}", 200).unwrap();
    assert_eq!(writer.list_audit().unwrap().len(), audit_before + 1);
}

#[test]
fn hot_wal_fallback_only_creates_sqlite_sidecars() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("peergent.sqlite");
    {
        let mut writer = Store::open(&path).unwrap();
        seed(&mut writer);
    }
    // Last connection closed: WAL header remains but sidecars are removed.
    assert!(!dir.path().join("peergent.sqlite-wal").exists());
    assert!(!dir.path().join("peergent.sqlite-shm").exists());
    std::thread::sleep(Duration::from_millis(20));
    let main_before = stat_snapshot(&path);
    let bytes_before = fs::read(&path).unwrap();

    let reader = Store::open_read_only(&path).unwrap();
    assert_eq!(reader.list_audit().unwrap().len(), 1);
    assert_eq!(
        reader
            .list_approvals(Some(ApprovalStatus::Pending))
            .unwrap()
            .len(),
        1
    );
    drop(reader);

    // Main database file must never be rewritten by a hook read.
    assert_eq!(fs::read(&path).unwrap(), bytes_before);
    assert_eq!(stat_snapshot(&path), main_before);
    // Only SQLite's own read-side WAL/SHM sidecars may appear.
    let mut names: Vec<String> = fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    for name in &names {
        assert!(
            matches!(
                name.as_str(),
                "peergent.sqlite" | "peergent.sqlite-wal" | "peergent.sqlite-shm"
            ),
            "unexpected file created by read-only open: {name}"
        );
    }
    assert!(!dir.path().join("peergent.sqlite.locks").exists());
}

#[test]
fn schema_version_mismatch_and_corrupt_and_denied() {
    let dir = tempfile::tempdir().unwrap();

    let old = dir.path().join("old.sqlite");
    {
        let mut store = Store::open(&old).unwrap();
        seed(&mut store);
    }
    {
        let conn = Connection::open(&old).unwrap();
        conn.pragma_update(None, "user_version", 7).unwrap();
    }
    let err = match Store::open_read_only(&old) {
        Ok(_) => panic!("older schema must be rejected"),
        Err(err) => err,
    };
    assert!(
        matches!(&err, StoreError::Corrupt(message) if message.contains("unsupported schema version 7")),
        "unexpected error: {err}"
    );
    let conn = Connection::open(&old).unwrap();
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, 7, "read-only open must never migrate");
    drop(conn);

    let garbage = dir.path().join("garbage.sqlite");
    fs::write(&garbage, b"not a sqlite database at all").unwrap();
    let before = fs::read(&garbage).unwrap();
    assert!(Store::open_read_only(&garbage).is_err());
    assert_eq!(fs::read(&garbage).unwrap(), before);

    let denied = dir.path().join("denied.sqlite");
    {
        let mut store = Store::open(&denied).unwrap();
        seed(&mut store);
    }
    fs::set_permissions(&denied, fs::Permissions::from_mode(0o000)).unwrap();
    // Root ignores file modes; only assert when the OS actually enforces them.
    if fs::File::open(&denied).is_err() {
        assert!(Store::open_read_only(&denied).is_err());
    }
    fs::set_permissions(&denied, fs::Permissions::from_mode(0o600)).unwrap();
}
