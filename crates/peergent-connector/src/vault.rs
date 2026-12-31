//! Encrypted connector vault, passphrase file parsing, and metadata catalog.
//!
//! Vault is the sole authority; catalog.json carries the vault ciphertext hash
//! and is regenerated after every vault mutation. Secrets never leave this
//! module except as zeroized strings handed to the worker calendar backends
//! (`calendar_http` and `calendar_caldav`).

use std::{
    fmt,
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use peergent_core::{
    CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ, MAX_CONNECTOR_ACCOUNTS, MAX_CONNECTOR_ENDPOINT_LEN,
    MAX_CONNECTOR_LABEL_CHARS, new_account_handle, validate_connector_label,
    validate_connector_secret,
};
use peergent_crypto::{CryptoError, open_secret, seal_secret};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    egress::validate_endpoint_url,
    error::{ConnectorError, ConnectorErrorCode, ConnectorResult},
    stop::{
        ConnectorSwitchState, StopExclusive, StopGate, connector_dir_for_vault, link_blocked,
        read_switch_state, write_atomic_strict,
    },
};

#[cfg(test)]
#[derive(Clone, Copy)]
pub(crate) enum LinkTestPhase {
    PreSealDone,
    WithinGate,
    BeforeStateWrite,
}

#[cfg(test)]
type LinkTestHook = Box<dyn Fn(LinkTestPhase, &Path)>;

#[cfg(test)]
thread_local! {
    static LINK_TEST_HOOK: std::cell::RefCell<Option<LinkTestHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn call_link_test_hook(phase: LinkTestPhase, vault_path: &Path) {
    LINK_TEST_HOOK.with(|hook| {
        if let Some(callback) = hook.borrow().as_ref() {
            callback(phase, vault_path);
        }
    });
}

#[cfg(test)]
fn set_link_test_hook(hook: Option<LinkTestHook>) {
    LINK_TEST_HOOK.with(|slot| *slot.borrow_mut() = hook);
}

pub const VAULT_DIR_NAME: &str = "connectors";
pub const VAULT_FILE_NAME: &str = "vault.v1";
pub const CATALOG_FILE_NAME: &str = "catalog.json";
pub const PASSPHRASE_FILE_NAME: &str = "passphrase";
pub const LOCK_FILE_NAME: &str = "connectors.lock";
pub const VAULT_DOMAIN: &str = "peergent-connector-vault-v1";
pub const VAULT_VERSION: u8 = 1;
pub const CATALOG_VERSION: u8 = 1;
pub const CALENDAR_HTTP_KIND: &str = "calendar_http";
pub const CALENDAR_CALDAV_KIND: &str = "calendar_caldav";
const MAX_BASIC_USERNAME_BYTES: usize = 256;
pub const MAX_VAULT_FILE_BYTES: usize = 64 * 1024;
pub const MAX_VAULT_PLAINTEXT_BYTES: usize = 48 * 1024;
pub const MAX_CATALOG_FILE_BYTES: usize = 32 * 1024;
pub const MAX_PASSPHRASE_FILE_BYTES: usize = 1026;
pub const MIN_PASSPHRASE_BYTES: usize = 12;
pub const MAX_PASSPHRASE_BYTES: usize = 1024;
const LOCK_DEADLINE: Duration = Duration::from_secs(5);

/// Calendar connector kinds accepted by the vault, catalog, and daemon.
pub fn is_supported_calendar_kind(kind: &str) -> bool {
    matches!(kind, CALENDAR_HTTP_KIND | CALENDAR_CALDAV_KIND)
}

/// Split and validate a `calendar_caldav` secret (`username:password`) at the
/// first colon. All failures map to `InvalidAction` without echoing the secret.
pub fn split_basic_credential(secret: &str) -> ConnectorResult<(&str, &str)> {
    validate_connector_secret(secret)
        .map_err(|_| ConnectorError::new(ConnectorErrorCode::InvalidAction))?;
    let Some((username, password)) = secret.split_once(':') else {
        return Err(ConnectorError::new(ConnectorErrorCode::InvalidAction));
    };
    if username.is_empty() || username.len() > MAX_BASIC_USERNAME_BYTES || password.is_empty() {
        return Err(ConnectorError::new(ConnectorErrorCode::InvalidAction));
    }
    Ok((username, password))
}

/// Validate a connector secret for a known kind. Failures map to `InvalidAction`
/// without echoing the secret.
pub fn validate_calendar_secret(kind: &str, secret: &str) -> ConnectorResult<()> {
    match kind {
        CALENDAR_HTTP_KIND => validate_connector_secret(secret)
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::InvalidAction)),
        CALENDAR_CALDAV_KIND => split_basic_credential(secret).map(|_| ()),
        _ => Err(ConnectorError::new(ConnectorErrorCode::InvalidAction)),
    }
}

pub fn connector_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(VAULT_DIR_NAME)
}

pub fn vault_path(data_dir: &Path) -> PathBuf {
    connector_dir(data_dir).join(VAULT_FILE_NAME)
}

pub fn catalog_path_for_vault(vault_path: &Path) -> PathBuf {
    vault_path
        .parent()
        .map(|parent| parent.join(CATALOG_FILE_NAME))
        .unwrap_or_else(|| PathBuf::from(CATALOG_FILE_NAME))
}

pub fn default_passphrase_path(data_dir: &Path) -> PathBuf {
    connector_dir(data_dir).join(PASSPHRASE_FILE_NAME)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountMetadata {
    pub account_handle: String,
    pub kind: String,
    pub label: String,
    pub endpoint_host: String,
    pub scopes: Vec<String>,
    pub created_at_ms: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultAccount {
    pub account_handle: String,
    pub kind: String,
    pub label: String,
    pub endpoint_url: String,
    pub secret: String,
    pub scopes: Vec<String>,
    pub created_at_ms: u64,
    pub revision: u32,
}

impl fmt::Debug for VaultAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultAccount")
            .field("account_handle", &self.account_handle)
            .field("kind", &self.kind)
            .field("label", &self.label)
            .field("endpoint_host", &endpoint_host_of(&self.endpoint_url))
            .field("scopes", &self.scopes)
            .field("created_at_ms", &self.created_at_ms)
            .field("revision", &self.revision)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl Drop for VaultAccount {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VaultPlaintext {
    version: u8,
    accounts: Vec<VaultAccount>,
}

impl Drop for VaultPlaintext {
    fn drop(&mut self) {
        for account in &mut self.accounts {
            account.secret.zeroize();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CatalogFile {
    version: u8,
    vault_sha256: String,
    accounts: Vec<AccountMetadata>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogState {
    Ok,
    Missing,
    Stale,
    Corrupt,
}

impl CatalogState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Missing => "missing",
            Self::Stale => "stale",
            Self::Corrupt => "corrupt",
        }
    }
}

fn endpoint_host_of(endpoint_url: &str) -> String {
    url::Url::parse(endpoint_url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_string))
        .unwrap_or_default()
}

fn account_metadata(account: &VaultAccount) -> AccountMetadata {
    AccountMetadata {
        account_handle: account.account_handle.clone(),
        kind: account.kind.clone(),
        label: account.label.clone(),
        endpoint_host: endpoint_host_of(&account.endpoint_url),
        scopes: account.scopes.clone(),
        created_at_ms: account.created_at_ms,
    }
}

/// Read and strictly validate a 0600 passphrase file. Content is never logged.
pub fn read_passphrase_file(path: &Path) -> ConnectorResult<Zeroizing<String>> {
    #[cfg(not(unix))]
    {
        let _ = path;
        return Err(ConnectorError::new(ConnectorErrorCode::VaultKeyUnavailable));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mut file = open_nofollow(path)
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::VaultKeyUnavailable))?;
        let meta = file
            .metadata()
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::VaultKeyUnavailable))?;
        if !meta.file_type().is_file() || meta.mode() & 0o077 != 0 {
            return Err(ConnectorError::new(ConnectorErrorCode::VaultKeyUnavailable));
        }
        if meta.uid() != rustix::process::getuid().as_raw() {
            return Err(ConnectorError::new(ConnectorErrorCode::VaultKeyUnavailable));
        }
        let mut bytes = Zeroizing::new(Vec::new());
        let mut limited = (&mut file).take((MAX_PASSPHRASE_FILE_BYTES + 1) as u64);
        limited
            .read_to_end(&mut bytes)
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::VaultKeyUnavailable))?;
        if bytes.len() > MAX_PASSPHRASE_FILE_BYTES {
            return Err(ConnectorError::new(ConnectorErrorCode::VaultKeyUnavailable));
        }
        if bytes.ends_with(b"\r\n") {
            let new_len = bytes.len() - 2;
            bytes.truncate(new_len);
        } else if bytes.ends_with(b"\n") {
            let new_len = bytes.len() - 1;
            bytes.truncate(new_len);
        }
        if bytes.len() < MIN_PASSPHRASE_BYTES || bytes.len() > MAX_PASSPHRASE_BYTES {
            return Err(ConnectorError::new(ConnectorErrorCode::VaultKeyUnavailable));
        }
        if bytes.iter().any(|b| *b < 0x20 || *b == 0x7f) {
            return Err(ConnectorError::new(ConnectorErrorCode::VaultKeyUnavailable));
        }
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::VaultKeyUnavailable))?;
        Ok(Zeroizing::new(text.to_string()))
    }
}

fn ensure_unix_private_dir(dir: &Path) -> ConnectorResult<()> {
    #[cfg(not(unix))]
    {
        let _ = dir;
        return Err(ConnectorError::new(ConnectorErrorCode::VaultCorrupt));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        if let Ok(meta) = std::fs::symlink_metadata(dir) {
            if !meta.file_type().is_dir()
                || meta.uid() != rustix::process::getuid().as_raw()
                || meta.permissions().mode() & 0o077 != 0
            {
                return Err(ConnectorError::new(ConnectorErrorCode::VaultCorrupt));
            }
            return Ok(());
        }
        if let Some(parent) = dir.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|_| ConnectorError::new(ConnectorErrorCode::VaultCorrupt))?;
        }
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::VaultCorrupt))?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::VaultCorrupt))?;
        Ok(())
    }
}

fn random_suffix() -> String {
    use rand::{RngCore, rngs::OsRng};
    let mut bytes = [0u8; 8];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

#[cfg(unix)]
pub(crate) fn open_nofollow(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    // O_NONBLOCK prevents a FIFO/special-file swap from blocking open() before
    // fstat() can reject it; regular-file reads are unaffected.
    let flags = (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
}

fn read_private_file(
    path: &Path,
    max_len: usize,
    missing: ConnectorErrorCode,
) -> ConnectorResult<Vec<u8>> {
    #[cfg(not(unix))]
    {
        let _ = (path, max_len, missing);
        return Err(ConnectorError::new(ConnectorErrorCode::Internal));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mut file = match open_nofollow(path) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(ConnectorError::new(missing));
            }
            Err(_) => return Err(ConnectorError::new(ConnectorErrorCode::VaultCorrupt)),
        };
        let meta = file
            .metadata()
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::VaultCorrupt))?;
        if !meta.file_type().is_file()
            || meta.uid() != rustix::process::getuid().as_raw()
            || meta.mode() & 0o077 != 0
        {
            return Err(ConnectorError::new(ConnectorErrorCode::VaultCorrupt));
        }
        let mut bytes = Vec::new();
        let mut limited = (&mut file).take((max_len + 1) as u64);
        limited
            .read_to_end(&mut bytes)
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::VaultCorrupt))?;
        if bytes.len() > max_len {
            return Err(ConnectorError::new(ConnectorErrorCode::VaultCorrupt));
        }
        Ok(bytes)
    }
}

fn write_private_atomic(path: &Path, bytes: &[u8], max_len: usize) -> ConnectorResult<()> {
    #[cfg(not(unix))]
    {
        let _ = (path, bytes, max_len);
        return Err(ConnectorError::new(ConnectorErrorCode::Internal));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        if bytes.is_empty() || bytes.len() > max_len {
            return Err(ConnectorError::new(ConnectorErrorCode::VaultCorrupt));
        }
        let parent = path
            .parent()
            .ok_or_else(|| ConnectorError::new(ConnectorErrorCode::VaultCorrupt))?;
        ensure_unix_private_dir(parent)?;
        let tmp = parent.join(format!(
            ".tmp-{}-{}-{}",
            std::process::id(),
            random_suffix(),
            path.file_name().and_then(|n| n.to_str()).unwrap_or("file")
        ));
        let result = (|| -> ConnectorResult<()> {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(|_| ConnectorError::new(ConnectorErrorCode::VaultCorrupt))?;
            file.write_all(bytes)
                .map_err(|_| ConnectorError::new(ConnectorErrorCode::VaultCorrupt))?;
            file.sync_all()
                .map_err(|_| ConnectorError::new(ConnectorErrorCode::VaultCorrupt))?;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
                .map_err(|_| ConnectorError::new(ConnectorErrorCode::VaultCorrupt))?;
            std::fs::rename(&tmp, path)
                .map_err(|_| ConnectorError::new(ConnectorErrorCode::VaultCorrupt))?;
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result
    }
}

struct ConnectorLock {
    _file: File,
}

fn acquire_lock(vault_path: &Path) -> ConnectorResult<ConnectorLock> {
    #[cfg(not(unix))]
    {
        let _ = vault_path;
        return Err(ConnectorError::new(ConnectorErrorCode::Internal));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let dir = vault_path
            .parent()
            .ok_or_else(|| ConnectorError::new(ConnectorErrorCode::VaultCorrupt))?;
        ensure_unix_private_dir(dir)?;
        let lock_path = dir.join(LOCK_FILE_NAME);
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::VaultCorrupt))?;
        let started = Instant::now();
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(ConnectorLock { _file: file }),
                Err(std::fs::TryLockError::WouldBlock) => {
                    if started.elapsed() >= LOCK_DEADLINE {
                        return Err(ConnectorError::new(ConnectorErrorCode::Timeout));
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(std::fs::TryLockError::Error(_)) => {
                    return Err(ConnectorError::new(ConnectorErrorCode::VaultCorrupt));
                }
            }
        }
    }
}

pub(crate) fn parse_vault(bytes: &[u8], passphrase: &str) -> ConnectorResult<VaultPlaintext> {
    let envelope = std::str::from_utf8(bytes)
        .map_err(|_| ConnectorError::new(ConnectorErrorCode::VaultCorrupt))?;
    let plaintext = open_secret(
        passphrase,
        VAULT_DOMAIN,
        envelope,
        MAX_VAULT_PLAINTEXT_BYTES,
    )
    .map_err(|err| match err {
        CryptoError::DecryptionFailed => ConnectorError::new(ConnectorErrorCode::VaultLocked),
        _ => ConnectorError::new(ConnectorErrorCode::VaultCorrupt),
    })?;
    let text = std::str::from_utf8(&plaintext)
        .map_err(|_| ConnectorError::new(ConnectorErrorCode::VaultCorrupt))?;
    let vault: VaultPlaintext = serde_json::from_str(text)
        .map_err(|_| ConnectorError::new(ConnectorErrorCode::VaultCorrupt))?;
    validate_vault(&vault)?;
    Ok(vault)
}

fn validate_vault(vault: &VaultPlaintext) -> ConnectorResult<()> {
    if vault.version != VAULT_VERSION || vault.accounts.len() > MAX_CONNECTOR_ACCOUNTS {
        return Err(ConnectorError::new(ConnectorErrorCode::VaultCorrupt));
    }
    let mut seen = std::collections::HashSet::new();
    for account in &vault.accounts {
        if !is_supported_calendar_kind(&account.kind)
            || validate_calendar_secret(&account.kind, &account.secret).is_err()
            || !peergent_core::is_valid_account_handle(&account.account_handle)
            || !seen.insert(account.account_handle.as_str())
            || validate_connector_label(&account.label).is_err()
            || account.scopes != vec![CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ.to_string()]
            || account.endpoint_url.len() > MAX_CONNECTOR_ENDPOINT_LEN
            || account.revision == 0
            || validate_endpoint_url(&account.endpoint_url).is_err()
        {
            return Err(ConnectorError::new(ConnectorErrorCode::VaultCorrupt));
        }
    }
    Ok(())
}

pub(crate) fn read_vault_file_bytes(vault_path: &Path) -> ConnectorResult<Vec<u8>> {
    read_private_file(
        vault_path,
        MAX_VAULT_FILE_BYTES,
        ConnectorErrorCode::VaultMissing,
    )
}

fn load_vault_locked(vault_path: &Path, passphrase: &str) -> ConnectorResult<VaultPlaintext> {
    let bytes = read_private_file(
        vault_path,
        MAX_VAULT_FILE_BYTES,
        ConnectorErrorCode::VaultMissing,
    )?;
    parse_vault(&bytes, passphrase)
}

fn serialize_and_seal_vault(vault: &VaultPlaintext, passphrase: &str) -> ConnectorResult<String> {
    validate_vault(vault)?;
    let plaintext = Zeroizing::new(
        serde_json::to_vec(vault)
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::VaultCorrupt))?,
    );
    seal_secret(
        passphrase,
        VAULT_DOMAIN,
        &plaintext,
        MAX_VAULT_PLAINTEXT_BYTES,
    )
    .map_err(|_| ConnectorError::new(ConnectorErrorCode::VaultCorrupt))
}

fn build_catalog_bytes_for_sealed(
    vault: &VaultPlaintext,
    sealed_vault_bytes: &[u8],
) -> ConnectorResult<Vec<u8>> {
    if sealed_vault_bytes.is_empty() || sealed_vault_bytes.len() > MAX_VAULT_FILE_BYTES {
        return Err(ConnectorError::new(ConnectorErrorCode::VaultCorrupt));
    }
    let catalog = CatalogFile {
        version: CATALOG_VERSION,
        vault_sha256: sha256_hex(sealed_vault_bytes),
        accounts: vault.accounts.iter().map(account_metadata).collect(),
    };
    let bytes = serde_json::to_vec(&catalog)
        .map_err(|_| ConnectorError::new(ConnectorErrorCode::CatalogCorrupt))?;
    if bytes.is_empty() || bytes.len() > MAX_CATALOG_FILE_BYTES {
        return Err(ConnectorError::new(ConnectorErrorCode::CatalogCorrupt));
    }
    Ok(bytes)
}

fn write_catalog_for_vault(vault_path: &Path, vault: &VaultPlaintext) -> ConnectorResult<()> {
    let vault_bytes = read_private_file(
        vault_path,
        MAX_VAULT_FILE_BYTES,
        ConnectorErrorCode::VaultMissing,
    )?;
    let catalog = CatalogFile {
        version: CATALOG_VERSION,
        vault_sha256: sha256_hex(&vault_bytes),
        accounts: vault.accounts.iter().map(account_metadata).collect(),
    };
    let bytes = serde_json::to_vec(&catalog)
        .map_err(|_| ConnectorError::new(ConnectorErrorCode::CatalogCorrupt))?;
    write_private_atomic(
        &catalog_path_for_vault(vault_path),
        &bytes,
        MAX_CATALOG_FILE_BYTES,
    )
}

/// Link a new `calendar_http` or `calendar_caldav` account into the vault
/// (vault written first, then catalog). Returns metadata only; the secret never
/// leaves the vault/CLI.
pub fn link_account(
    vault_path: &Path,
    passphrase: &str,
    kind: &str,
    label: &str,
    endpoint_url: &str,
    secret: &str,
    now_ms: u64,
) -> ConnectorResult<AccountMetadata> {
    if !is_supported_calendar_kind(kind) {
        return Err(ConnectorError::new(ConnectorErrorCode::InvalidAction));
    }
    let label = label.trim();
    validate_connector_label(label)
        .map_err(|_| ConnectorError::new(ConnectorErrorCode::Internal))?;
    let target = validate_endpoint_url(endpoint_url)?;
    validate_calendar_secret(kind, secret)
        .map_err(|_| ConnectorError::new(ConnectorErrorCode::Internal))?;
    let initial_state = read_switch_state(vault_path);
    if link_blocked(vault_path, &initial_state) {
        return Err(ConnectorError::new(ConnectorErrorCode::ActionUnavailable));
    }
    // Lock order invariant: connectors.lock is acquired before any stop gate
    // and no stop gate is held across vault decrypt/seal (Argon2id KDF).
    let _lock = acquire_lock(vault_path)?;
    let state = read_switch_state(vault_path);
    if link_blocked(vault_path, &state) {
        return Err(ConnectorError::new(ConnectorErrorCode::ActionUnavailable));
    }
    let mut vault = match load_vault_locked(vault_path, passphrase) {
        Ok(vault) => vault,
        Err(err) if err.code() == ConnectorErrorCode::VaultMissing => VaultPlaintext {
            version: VAULT_VERSION,
            accounts: Vec::new(),
        },
        Err(err) => return Err(err),
    };
    if vault.accounts.len() >= MAX_CONNECTOR_ACCOUNTS {
        return Err(ConnectorError::new(ConnectorErrorCode::RateLimited));
    }
    let account = VaultAccount {
        account_handle: new_account_handle(),
        kind: kind.to_string(),
        label: label.to_string(),
        endpoint_url: target.canonical_url,
        secret: secret.to_string(),
        scopes: vec![CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ.to_string()],
        created_at_ms: now_ms,
        revision: 1,
    };
    let metadata = account_metadata(&account);
    vault.accounts.push(account);
    let sealed = serialize_and_seal_vault(&vault, passphrase)?;
    if sealed.is_empty() || sealed.len() > MAX_VAULT_FILE_BYTES {
        return Err(ConnectorError::new(ConnectorErrorCode::VaultCorrupt));
    }
    let catalog_bytes = build_catalog_bytes_for_sealed(&vault, sealed.as_bytes())?;
    #[cfg(test)]
    call_link_test_hook(LinkTestPhase::PreSealDone, vault_path);
    let parent = connector_dir_for_vault(vault_path);
    let catalog_path = catalog_path_for_vault(vault_path);
    match state {
        ConnectorSwitchState::Uninitialized => {
            // Fresh auto-init path: take the exclusive transition guard only
            // for the pre-sealed raw writes + Enabled state write (no KDF).
            let (exclusive, _repair) = StopExclusive::lock_for_transition(vault_path)?;
            exclusive.verify_path(vault_path)?;
            match exclusive.read_state(vault_path) {
                ConnectorSwitchState::Uninitialized => {
                    match std::fs::symlink_metadata(vault_path) {
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                        _ => {
                            return Err(ConnectorError::new(ConnectorErrorCode::ActionUnavailable));
                        }
                    }
                    #[cfg(test)]
                    call_link_test_hook(LinkTestPhase::WithinGate, vault_path);
                    write_atomic_strict(&parent, vault_path, sealed.as_bytes())?;
                    write_atomic_strict(&parent, &catalog_path, &catalog_bytes)?;
                    #[cfg(test)]
                    call_link_test_hook(LinkTestPhase::BeforeStateWrite, vault_path);
                    exclusive.init_enabled_if_uninitialized(vault_path, now_ms)?;
                }
                ConnectorSwitchState::Enabled { .. } => {
                    // A concurrent human enable won while link was sealing.
                    // Write the pre-sealed bytes without touching state/gen/nonce.
                    match std::fs::symlink_metadata(vault_path) {
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                        _ => {
                            return Err(ConnectorError::new(ConnectorErrorCode::ActionUnavailable));
                        }
                    }
                    #[cfg(test)]
                    call_link_test_hook(LinkTestPhase::WithinGate, vault_path);
                    write_atomic_strict(&parent, vault_path, sealed.as_bytes())?;
                    write_atomic_strict(&parent, &catalog_path, &catalog_bytes)?;
                }
                ConnectorSwitchState::Disabled { .. } | ConnectorSwitchState::Corrupt => {
                    return Err(ConnectorError::new(ConnectorErrorCode::ActionUnavailable));
                }
            }
        }
        ConnectorSwitchState::Enabled { .. } => {
            // Enabled path (vault present or absent): shared gate only for the
            // pre-sealed raw writes; state/gen/nonce untouched.
            let gate = StopGate::try_shared(vault_path)?;
            gate.verify_path(vault_path)?;
            if !matches!(
                read_switch_state(vault_path),
                ConnectorSwitchState::Enabled { .. }
            ) {
                return Err(ConnectorError::new(ConnectorErrorCode::ActionUnavailable));
            }
            #[cfg(test)]
            call_link_test_hook(LinkTestPhase::WithinGate, vault_path);
            write_atomic_strict(&parent, vault_path, sealed.as_bytes())?;
            write_atomic_strict(&parent, &catalog_path, &catalog_bytes)?;
            drop(gate);
        }
        ConnectorSwitchState::Disabled { .. } | ConnectorSwitchState::Corrupt => {
            return Err(ConnectorError::new(ConnectorErrorCode::ActionUnavailable));
        }
    }
    Ok(metadata)
}

/// Decrypt/list metadata (CLI/human; worker does not need catalog).
pub fn list_accounts(vault_path: &Path, passphrase: &str) -> ConnectorResult<Vec<AccountMetadata>> {
    let vault = load_vault_locked(vault_path, passphrase)?;
    Ok(vault.accounts.iter().map(account_metadata).collect())
}

/// Read fresh catalog metadata without the passphrase. Both vault and catalog
/// absent => empty list; mismatch/missing/corrupt fail closed.
pub fn read_catalog(vault_path: &Path) -> ConnectorResult<Vec<AccountMetadata>> {
    let catalog_path = catalog_path_for_vault(vault_path);
    let catalog_bytes = match read_private_file(
        &catalog_path,
        MAX_CATALOG_FILE_BYTES,
        ConnectorErrorCode::CatalogMissing,
    ) {
        Ok(bytes) => bytes,
        Err(err) if err.code() == ConnectorErrorCode::CatalogMissing => {
            return match std::fs::symlink_metadata(vault_path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
                Ok(_) => Err(ConnectorError::new(ConnectorErrorCode::CatalogMissing)),
                Err(_) => Err(ConnectorError::new(ConnectorErrorCode::CatalogStale)),
            };
        }
        Err(err) if err.code() == ConnectorErrorCode::VaultCorrupt => {
            return Err(ConnectorError::new(ConnectorErrorCode::CatalogCorrupt));
        }
        Err(err) => return Err(err),
    };
    let catalog: CatalogFile = serde_json::from_slice(&catalog_bytes)
        .map_err(|_| ConnectorError::new(ConnectorErrorCode::CatalogCorrupt))?;
    if catalog.version != CATALOG_VERSION {
        return Err(ConnectorError::new(ConnectorErrorCode::CatalogCorrupt));
    }
    let vault_bytes = match read_private_file(
        vault_path,
        MAX_VAULT_FILE_BYTES,
        ConnectorErrorCode::VaultMissing,
    ) {
        Ok(bytes) => bytes,
        Err(err) if err.code() == ConnectorErrorCode::VaultMissing => {
            return Err(ConnectorError::new(ConnectorErrorCode::CatalogStale));
        }
        Err(_) => return Err(ConnectorError::new(ConnectorErrorCode::CatalogCorrupt)),
    };
    if sha256_hex(&vault_bytes) != catalog.vault_sha256 {
        return Err(ConnectorError::new(ConnectorErrorCode::CatalogStale));
    }
    validate_catalog_accounts(&catalog.accounts)?;
    Ok(catalog.accounts)
}

fn validate_catalog_accounts(accounts: &[AccountMetadata]) -> ConnectorResult<()> {
    if accounts.len() > MAX_CONNECTOR_ACCOUNTS {
        return Err(ConnectorError::new(ConnectorErrorCode::CatalogCorrupt));
    }
    let mut seen = std::collections::HashSet::new();
    for account in accounts {
        if !is_supported_calendar_kind(&account.kind)
            || !peergent_core::is_valid_account_handle(&account.account_handle)
            || !seen.insert(account.account_handle.as_str())
            || account.label.is_empty()
            || account.label.chars().count() > MAX_CONNECTOR_LABEL_CHARS
            || account.endpoint_host.is_empty()
            || account.scopes != vec![CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ.to_string()]
        {
            return Err(ConnectorError::new(ConnectorErrorCode::CatalogCorrupt));
        }
    }
    Ok(())
}

/// Metadata-only catalog state (closed; never raw errors).
pub fn catalog_state(vault_path: &Path) -> (CatalogState, usize) {
    match read_catalog(vault_path) {
        Ok(accounts) => (CatalogState::Ok, accounts.len()),
        Err(err) => {
            let state = match err.code() {
                ConnectorErrorCode::CatalogMissing => CatalogState::Missing,
                ConnectorErrorCode::CatalogStale => CatalogState::Stale,
                _ => CatalogState::Corrupt,
            };
            (state, 0)
        }
    }
}

/// Rebuild catalog from the unlocked vault under the edit lock.
pub fn sync_catalog(vault_path: &Path, passphrase: &str) -> ConnectorResult<Vec<AccountMetadata>> {
    let _lock = acquire_lock(vault_path)?;
    let vault = load_vault_locked(vault_path, passphrase)?;
    write_catalog_for_vault(vault_path, &vault)?;
    Ok(vault.accounts.iter().map(account_metadata).collect())
}

/// Remove an account from the vault; absent vault/account returns Ok(false).
/// Rewrites catalog from the remaining vault when present.
pub fn revoke_account(
    vault_path: &Path,
    passphrase: &str,
    account_handle: &str,
) -> ConnectorResult<bool> {
    if !peergent_core::is_valid_account_handle(account_handle) {
        return Err(ConnectorError::new(ConnectorErrorCode::AccountNotFound));
    }
    let _lock = acquire_lock(vault_path)?;
    let mut vault = match load_vault_locked(vault_path, passphrase) {
        Ok(vault) => vault,
        Err(err) if err.code() == ConnectorErrorCode::VaultMissing => {
            // Crash-window orphan catalog: without a vault no account can be
            // current; remove any stale private catalog file.
            let _ = std::fs::remove_file(catalog_path_for_vault(vault_path));
            return Ok(false);
        }
        Err(err) => return Err(err),
    };
    let before = vault.accounts.len();
    vault
        .accounts
        .retain(|account| account.account_handle != account_handle);
    if vault.accounts.len() == before {
        // Repair a stale/missing catalog even when the account is already gone
        // (e.g. retry after a crash between vault and catalog writes).
        write_catalog_for_vault(vault_path, &vault)?;
        return Ok(false);
    }
    let sealed = serialize_and_seal_vault(&vault, passphrase)?;
    write_private_atomic(vault_path, sealed.as_bytes(), MAX_VAULT_FILE_BYTES)?;
    write_catalog_for_vault(vault_path, &vault)?;
    Ok(true)
}

/// Worker-side unlocked account lookup (never serialized to the daemon).
pub(crate) fn find_account<'a>(
    vault: &'a VaultPlaintext,
    account_handle: &str,
) -> Option<&'a VaultAccount> {
    vault
        .accounts
        .iter()
        .find(|account| account.account_handle == account_handle)
}

pub(crate) fn vault_account_count(vault: &VaultPlaintext) -> usize {
    vault.accounts.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_account(kind: &str, secret: &str) -> VaultAccount {
        VaultAccount {
            account_handle: peergent_core::new_account_handle(),
            kind: kind.to_string(),
            label: "Test".to_string(),
            endpoint_url: "https://calendar.example.com/freebusy".to_string(),
            secret: secret.to_string(),
            scopes: vec![CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ.to_string()],
            created_at_ms: 1,
            revision: 1,
        }
    }

    fn metadata(kind: &str) -> AccountMetadata {
        let account = valid_account(kind, "secret-token");
        account_metadata(&account)
    }

    #[test]
    fn supported_and_unknown_calendar_kinds() {
        assert!(is_supported_calendar_kind(CALENDAR_HTTP_KIND));
        assert!(is_supported_calendar_kind(CALENDAR_CALDAV_KIND));
        assert!(!is_supported_calendar_kind("caldav"));
        assert!(!is_supported_calendar_kind("calendar_google"));
        assert!(!is_supported_calendar_kind(""));
    }

    #[test]
    fn split_basic_credential_accepts_first_colon_and_visible_ascii() {
        assert_eq!(
            split_basic_credential("alice:app-pass").unwrap(),
            ("alice", "app-pass")
        );
        assert_eq!(
            split_basic_credential("alice:p:a:s:s").unwrap(),
            ("alice", "p:a:s:s")
        );
        assert_eq!(
            split_basic_credential("a+b@example.com:p+a/s=s@word").unwrap(),
            ("a+b@example.com", "p+a/s=s@word")
        );
        let long_user = "u".repeat(256);
        let secret = format!("{long_user}:pw");
        assert_eq!(
            split_basic_credential(&secret).unwrap(),
            (long_user.as_str(), "pw")
        );
    }

    #[test]
    fn split_basic_credential_rejects_malformed_shapes_without_leaking() {
        let long_user = format!("{}:pw", "u".repeat(257));
        let too_long = format!("{}:pw", "x".repeat(4094));
        let bad_cases = [
            ("", "empty-canary"),
            ("no-colon-canary", "no-colon-canary"),
            (":pass-canary", ":pass-canary"),
            ("user-canary:", "user-canary:"),
            (long_user.as_str(), "uuuuuuuuuuuuuuuu"),
            (too_long.as_str(), "xxxxxxxxxxxxxxxx"),
            ("bad space-canary:pw", "bad space-canary"),
            ("bad\ttab:pw", "bad\ttab"),
            ("bad\x7fdel:pw", "bad\x7fdel"),
            ("bad\u{7f}:pw", "bad\u{7f}"),
            ("usér:pw", "usér"),
            ("user:pass word", "pass word"),
        ];
        for (secret, canary) in bad_cases {
            if secret.is_empty() {
                // Empty is covered by validate_connector_secret; guard against
                // substring checks accidentally matching the empty canary.
                let err = split_basic_credential(secret).unwrap_err();
                assert_eq!(err.code(), ConnectorErrorCode::InvalidAction);
                continue;
            }
            let err = split_basic_credential(secret).unwrap_err();
            assert_eq!(err.code(), ConnectorErrorCode::InvalidAction, "{secret:?}");
            let rendered = format!("{err} {err:?}");
            assert!(
                !rendered.contains(canary),
                "leaked {canary:?} in {rendered:?}"
            );
            assert!(!rendered.contains("pw"), "leaked password in {rendered:?}");
        }
    }

    #[test]
    fn validate_calendar_secret_maps_known_and_unknown_kinds_to_invalid_action() {
        assert!(validate_calendar_secret(CALENDAR_HTTP_KIND, "secret-token-123").is_ok());
        assert!(validate_calendar_secret(CALENDAR_CALDAV_KIND, "alice:app-pass").is_ok());
        for (kind, secret, canary) in [
            (CALENDAR_HTTP_KIND, "bad token", "bad token"),
            (CALENDAR_HTTP_KIND, "", "empty"),
            (CALENDAR_CALDAV_KIND, "no-colon-canary", "no-colon-canary"),
            (CALENDAR_CALDAV_KIND, ":pass-canary", "pass-canary"),
            (CALENDAR_CALDAV_KIND, "user-canary:", "user-canary"),
            ("unknown-kind", "unknown-canary", "unknown-canary"),
        ] {
            let err = validate_calendar_secret(kind, secret).unwrap_err();
            assert_eq!(err.code(), ConnectorErrorCode::InvalidAction, "{kind}");
            let rendered = format!("{err} {err:?}");
            assert!(!rendered.contains(canary));
        }
    }

    #[test]
    fn validate_vault_accepts_mixed_supported_kinds_and_rejects_bad_accounts() {
        let http = valid_account(CALENDAR_HTTP_KIND, "secret-token-123");
        let caldav = valid_account(CALENDAR_CALDAV_KIND, "alice:app-pass");
        let mixed = VaultPlaintext {
            version: VAULT_VERSION,
            accounts: vec![http, caldav],
        };
        assert!(validate_vault(&mixed).is_ok());

        for bad in [
            valid_account("unknown_kind", "secret-token-123"),
            valid_account(CALENDAR_CALDAV_KIND, "missing-colon"),
            valid_account(CALENDAR_CALDAV_KIND, ":no-user"),
            valid_account(CALENDAR_CALDAV_KIND, "no-pass:"),
            valid_account(CALENDAR_CALDAV_KIND, &format!("{}:pw", "u".repeat(257))),
            valid_account(CALENDAR_CALDAV_KIND, "bad space:pass"),
        ] {
            let vault = VaultPlaintext {
                version: VAULT_VERSION,
                accounts: vec![bad],
            };
            let err = validate_vault(&vault).unwrap_err();
            assert_eq!(err.code(), ConnectorErrorCode::VaultCorrupt);
        }
    }

    #[test]
    fn validate_catalog_accepts_both_kinds_and_rejects_unknown() {
        assert!(
            validate_catalog_accounts(&[
                metadata(CALENDAR_HTTP_KIND),
                metadata(CALENDAR_CALDAV_KIND)
            ])
            .is_ok()
        );
        let err = validate_catalog_accounts(&[metadata("caldav")]).unwrap_err();
        assert_eq!(err.code(), ConnectorErrorCode::CatalogCorrupt);
    }
    #[test]
    fn link_pre_seal_runs_without_stop_gate_and_fresh_init_holds_exclusive() {
        use crate::stop::{
            ConnectorSwitchState, StopExclusive, StopGate, read_switch_state, switch_state_path,
        };
        use std::cell::RefCell;
        use std::rc::Rc;

        let dir = tempfile::tempdir().unwrap();
        let connectors = dir.path().join("connectors");
        std::fs::create_dir(&connectors).unwrap();
        std::fs::set_permissions(
            &connectors,
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        let vault = vault_path(dir.path());
        let phases = Rc::new(RefCell::new(Vec::new()));
        let phases_hook = Rc::clone(&phases);
        set_link_test_hook(Some(Box::new(move |phase, vault_path| {
            phases_hook.borrow_mut().push(match phase {
                LinkTestPhase::PreSealDone => "pre-seal-done",
                LinkTestPhase::WithinGate => "within-gate",
                LinkTestPhase::BeforeStateWrite => "before-state-write",
            });
            match phase {
                LinkTestPhase::PreSealDone => {
                    assert!(matches!(
                        read_switch_state(vault_path),
                        ConnectorSwitchState::Uninitialized
                    ));
                    // No stop lock is held while Argon2id sealing ran: an
                    // exclusive transition guard can still be acquired.
                    let (exclusive, _) = StopExclusive::lock_for_transition(vault_path).unwrap();
                    drop(exclusive);
                }
                LinkTestPhase::WithinGate => {
                    assert!(matches!(
                        read_switch_state(vault_path),
                        ConnectorSwitchState::Uninitialized
                    ));
                    // Fresh link holds StopExclusive across its raw writes:
                    // a concurrent shared gate is rejected.
                    assert!(StopGate::try_shared(vault_path).is_err());
                }
                LinkTestPhase::BeforeStateWrite => {
                    // Force the state write after vault/catalog to fail closed.
                    std::fs::create_dir(switch_state_path(vault_path)).unwrap();
                }
            }
        })));
        let result = link_account(
            &vault,
            "connector vault passphrase 123",
            CALENDAR_HTTP_KIND,
            "Work",
            "https://calendar.example.com/freebusy",
            "secret-token-123",
            100,
        );
        set_link_test_hook(None);
        assert!(result.is_err());
        assert_eq!(
            *phases.borrow(),
            vec!["pre-seal-done", "within-gate", "before-state-write"]
        );
        assert!(vault.exists());
        assert!(catalog_path_for_vault(&vault).exists());
        assert_eq!(read_switch_state(&vault), ConnectorSwitchState::Corrupt);
        // A retry is blocked before decrypt/no new state can be enabled.
        let retry = link_account(
            &vault,
            "connector vault passphrase 123",
            CALENDAR_HTTP_KIND,
            "Work",
            "https://calendar.example.com/freebusy",
            "secret-token-123",
            101,
        );
        assert_eq!(
            retry.unwrap_err().code(),
            ConnectorErrorCode::ActionUnavailable
        );
        assert_eq!(read_actual_account_count_for_test(&vault), 1);
    }

    #[test]
    fn link_concurrent_human_enable_before_gate_keeps_state_and_writes_vault() {
        use crate::stop::{ConnectorSwitchState, read_switch_state, write_switch_state};
        let dir = tempfile::tempdir().unwrap();
        let connectors = dir.path().join("connectors");
        std::fs::create_dir(&connectors).unwrap();
        std::fs::set_permissions(
            &connectors,
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        let vault = vault_path(dir.path());
        let vault_hook = vault.clone();
        set_link_test_hook(Some(Box::new(move |phase, vault_path| {
            if matches!(phase, LinkTestPhase::PreSealDone) {
                assert_eq!(vault_path, vault_hook);
                // Simulate a human enable winning after link's under-lock
                // precheck but before link acquires the stop guard.
                write_switch_state(vault_path, true, 777).unwrap();
            }
        })));
        let meta = link_account(
            &vault,
            "connector vault passphrase 123",
            CALENDAR_HTTP_KIND,
            "Work",
            "https://calendar.example.com/freebusy",
            "secret-token-123",
            100,
        )
        .unwrap();
        set_link_test_hook(None);
        let state = read_switch_state(&vault);
        let ConnectorSwitchState::Enabled { generation, nonce } = &state else {
            panic!("expected enabled, got {state:?}");
        };
        assert_eq!(*generation, 1);
        let parsed = crate::stop::parse_switch_state_bytes(
            &std::fs::read(crate::stop::switch_state_path(&vault)).unwrap(),
        )
        .unwrap();
        assert_eq!(&parsed.nonce, nonce);
        assert_eq!(
            list_accounts(&vault, "connector vault passphrase 123").unwrap(),
            vec![meta]
        );
    }

    #[test]
    fn link_fresh_post_rename_state_fsync_failure_returns_error_with_state_visible() {
        use crate::stop::{ConnectorSwitchState, read_switch_state};
        let dir = tempfile::tempdir().unwrap();
        let connectors = dir.path().join("connectors");
        std::fs::create_dir(&connectors).unwrap();
        std::fs::set_permissions(
            &connectors,
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        let vault = vault_path(dir.path());
        set_link_test_hook(Some(Box::new(|phase, _vault_path| {
            if matches!(phase, LinkTestPhase::BeforeStateWrite) {
                crate::stop::testing_set_post_rename_fsync_failure(true);
            }
        })));
        let result = link_account(
            &vault,
            "connector vault passphrase 123",
            CALENDAR_HTTP_KIND,
            "Work",
            "https://calendar.example.com/freebusy",
            "secret-token-123",
            100,
        );
        set_link_test_hook(None);
        crate::stop::testing_set_post_rename_fsync_failure(false);
        assert!(result.is_err());
        assert!(matches!(
            read_switch_state(&vault),
            ConnectorSwitchState::Enabled { generation: 1, .. }
        ));
        assert_eq!(
            list_accounts(&vault, "connector vault passphrase 123")
                .unwrap()
                .len(),
            1
        );
    }

    fn read_actual_account_count_for_test(vault_path: &Path) -> usize {
        // Vault may be present while state is blocked; inspect ciphertext-free
        // catalog count if readable, else fall back to zero accounts listed.
        read_catalog(vault_path).map(|a| a.len()).unwrap_or(0)
    }
}
