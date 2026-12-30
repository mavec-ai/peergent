#[test]
fn bundled_sqlite_is_patched_minimum_version() {
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    let version: String = conn
        .query_row("SELECT sqlite_version()", [], |row| row.get(0))
        .unwrap();
    let parts: Vec<u32> = version
        .split('.')
        .take(3)
        .map(|part| part.parse().unwrap())
        .collect();
    assert_eq!(parts.len(), 3, "unexpected sqlite version {version}");
    assert!(
        (parts[0], parts[1], parts[2]) >= (3, 54, 0),
        "bundled SQLite {version} is older than patched 3.54.0 (RUSTSEC-2026-0459)"
    );
}
