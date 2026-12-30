use std::os::unix::fs::PermissionsExt;

use peergent_store::Store;

#[test]
fn truncated_or_corrupt_sqlite_files_fail_closed_on_both_opens() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("peergent.sqlite");
    {
        let mut store = Store::open(&path).unwrap();
        store.append_audit("alice", "init", "{}", 1).unwrap();
        store.append_audit("alice", "note", "{}", 2).unwrap();
    }
    let valid = std::fs::read(&path).unwrap();
    // Truncated database header/body.
    let truncated = dir.path().join("truncated.sqlite");
    std::fs::write(&truncated, &valid[..valid.len().min(256)]).unwrap();
    assert!(Store::open(&truncated).is_err());
    assert!(Store::open_read_only(&truncated).is_err());
    // Middle truncation.
    let mid = dir.path().join("mid.sqlite");
    std::fs::write(&mid, &valid[..valid.len() / 2]).unwrap();
    assert!(Store::open(&mid).is_err());
    assert!(Store::open_read_only(&mid).is_err());
    // Garbage file.
    let garbage = dir.path().join("garbage.sqlite");
    std::fs::write(&garbage, b"not-a-sqlite-database").unwrap();
    assert!(Store::open(&garbage).is_err());
    assert!(Store::open_read_only(&garbage).is_err());
    // Original remains readable and audit chain verifies after reopen.
    let reopened = Store::open_read_only(&path).unwrap();
    assert_eq!(reopened.verify_audit_chain().unwrap(), 2);
}

#[test]
fn unwritable_parent_directory_fails_closed_for_new_store() {
    let dir = tempfile::tempdir().unwrap();
    let ro = dir.path().join("ro");
    std::fs::create_dir(&ro).unwrap();
    std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o500)).unwrap();
    // Root bypasses chmod permissions; skip rather than claim coverage.
    if std::fs::write(ro.join(".probe"), b"x").is_ok() {
        let _ = std::fs::remove_file(ro.join(".probe"));
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o700)).unwrap();
        return;
    }
    let result = Store::open(&ro.join("peergent.sqlite"));
    std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(result.is_err(), "read-only parent must not create a store");
    let leftovers: Vec<_> = std::fs::read_dir(&ro).unwrap().collect();
    assert!(leftovers.is_empty(), "failed open left files behind");
}

#[test]
fn future_schema_version_is_rejected_by_both_opens_without_modification() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("peergent.sqlite");
    {
        let mut store = Store::open(&path).unwrap();
        store.append_audit("alice", "init", "{}", 1).unwrap();
    }
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch("PRAGMA user_version = 99;").unwrap();
    drop(conn);
    let before = std::fs::read(&path).unwrap();
    assert!(Store::open(&path).is_err());
    assert!(Store::open_read_only(&path).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), before);
}
