use std::os::unix::fs::PermissionsExt;

use peergent_connector::{
    CALENDAR_HTTP_KIND, CatalogState, catalog_state, link_account, list_accounts, read_catalog,
    revoke_account, sync_catalog, vault_path,
};

const PASS: &str = "chaos-vault-passphrase-123";

fn setup() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let connectors = dir.path().join("connectors");
    std::fs::create_dir_all(&connectors).unwrap();
    std::fs::set_permissions(&connectors, std::fs::Permissions::from_mode(0o700)).unwrap();
    let pass_file = connectors.join("passphrase");
    std::fs::write(&pass_file, format!("{PASS}\n")).unwrap();
    std::fs::set_permissions(&pass_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let vault = vault_path(dir.path());
    link_account(
        &vault,
        PASS,
        CALENDAR_HTTP_KIND,
        "Work",
        "https://calendar.example.com/freebusy",
        "secret-token-CHAOS-1",
        10,
    )
    .unwrap();
    (dir, vault, pass_file)
}

#[test]
fn truncated_and_corrupt_vault_catalog_fail_closed_without_partial_catalog() {
    let (_dir, vault, _pass) = setup();
    let connectors = vault.parent().unwrap().to_path_buf();
    let catalog = connectors.join("catalog.json");
    let original_vault = std::fs::read(&vault).unwrap();
    let original_catalog = std::fs::read(&catalog).unwrap();

    // Truncated vault => decrypt/read fail closed, catalog reports stale/corrupt.
    std::fs::write(&vault, &original_vault[..original_vault.len() / 2]).unwrap();
    std::fs::set_permissions(&vault, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(list_accounts(&vault, PASS).is_err());
    assert!(read_catalog(&vault).is_err());
    let (state, accounts) = catalog_state(&vault);
    assert!(
        matches!(state, CatalogState::Stale | CatalogState::Corrupt),
        "{state:?} {accounts}"
    );
    assert!(sync_catalog(&vault, PASS).is_err());
    // A failed sync must not leave the catalog looking fresh.
    assert_eq!(std::fs::read(&catalog).unwrap(), original_catalog);

    // Restore vault, then corrupt catalog JSON => CatalogCorrupt; sync repairs.
    std::fs::write(&vault, &original_vault).unwrap();
    std::fs::set_permissions(&vault, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&catalog, b"{not json").unwrap();
    std::fs::set_permissions(&catalog, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(read_catalog(&vault).is_err());
    assert_eq!(catalog_state(&vault).0, CatalogState::Corrupt);
    let repaired = sync_catalog(&vault, PASS).unwrap();
    assert_eq!(repaired.len(), 1);
    assert_eq!(read_catalog(&vault).unwrap().len(), 1);

    // Truncated catalog -> stale/missing style closed error, repaired by sync.
    let catalog_bytes = std::fs::read(&catalog).unwrap();
    std::fs::write(&catalog, &catalog_bytes[..catalog_bytes.len() / 2]).unwrap();
    std::fs::set_permissions(&catalog, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(read_catalog(&vault).is_err());
    assert_eq!(sync_catalog(&vault, PASS).unwrap().len(), 1);
}

#[test]
fn unwritable_connectors_dir_fails_closed_without_temp_or_secret_leak() {
    if rustix::process::getuid().as_raw() == 0 {
        return; // root bypasses chmod permissions
    }
    let (dir, vault, _pass) = setup();
    let connectors = vault.parent().unwrap().to_path_buf();
    let catalog = connectors.join("catalog.json");
    let before_vault = std::fs::read(&vault).unwrap();
    let before_catalog = std::fs::read(&catalog).unwrap();
    std::fs::set_permissions(&connectors, std::fs::Permissions::from_mode(0o500)).unwrap();
    let link_result = link_account(
        &vault,
        PASS,
        CALENDAR_HTTP_KIND,
        "Second",
        "https://calendar.example.org/fb",
        "secret-token-CHAOS-2",
        20,
    );
    let revoke_result = revoke_account(
        &vault,
        PASS,
        read_catalog(&vault)
            .ok()
            .and_then(|a| a.first().cloned())
            .map(|a| a.account_handle)
            .unwrap_or_else(|| "acct_00000000000000000000000000000000".to_string())
            .as_str(),
    );
    std::fs::set_permissions(&connectors, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        link_result.is_err(),
        "read-only connectors dir must fail closed"
    );
    assert!(
        revoke_result.is_err(),
        "read-only connectors dir must fail closed"
    );
    // Existing vault/catalog stay intact and no plaintext/tmp files remain.
    assert_eq!(std::fs::read(&vault).unwrap(), before_vault);
    assert_eq!(std::fs::read(&catalog).unwrap(), before_catalog);
    let leftovers: Vec<String> = std::fs::read_dir(&connectors)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().to_string())
        .filter(|name| name.starts_with(".tmp-"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
    for entry in std::fs::read_dir(&connectors).unwrap().flatten() {
        if entry.path().is_file() {
            let bytes = std::fs::read(entry.path()).unwrap();
            let text = String::from_utf8_lossy(&bytes);
            assert!(!text.contains("secret-token-CHAOS-2"));
        }
    }
    // Sanity: after restoring permissions the same vault still decrypts.
    assert_eq!(list_accounts(&vault, PASS).unwrap().len(), 1);
    let _ = dir;
}
