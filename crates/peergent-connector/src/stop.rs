//! Fail-closed global connector emergency-stop state, lock repair, and gates.

use std::{
    fmt,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use serde::Deserialize;

use crate::{
    error::{ConnectorError, ConnectorErrorCode, ConnectorResult},
    vault::open_nofollow,
};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

pub const STOP_STATE_FILE_NAME: &str = "state.v1";
pub const STOP_LOCK_FILE_NAME: &str = "stop.lock";
pub const MAX_STOP_STATE_BYTES: usize = 512;
pub const STOP_LOCK_DEADLINE: Duration = Duration::from_secs(5);
pub const STOP_POLL_INTERVAL: Duration = Duration::from_millis(250);
const LOCK_RETRY_SLEEP: Duration = Duration::from_millis(25);

#[cfg(test)]
static TEST_LOCK_DEADLINE_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(test)]
thread_local! {
    static POST_RENAME_FSYNC_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn set_post_rename_fsync_failure(value: bool) {
    POST_RENAME_FSYNC_FAILURE.with(|cell| cell.set(value));
}

#[cfg(test)]
pub(crate) fn testing_set_post_rename_fsync_failure(value: bool) {
    set_post_rename_fsync_failure(value);
}

fn lock_deadline() -> Duration {
    #[cfg(test)]
    {
        let ms = TEST_LOCK_DEADLINE_MS.load(std::sync::atomic::Ordering::SeqCst);
        if ms > 0 {
            return Duration::from_millis(ms);
        }
    }
    STOP_LOCK_DEADLINE
}

fn fail(code: ConnectorErrorCode) -> ConnectorError {
    ConnectorError::new(code)
}

fn corrupt() -> ConnectorError {
    fail(ConnectorErrorCode::VaultCorrupt)
}

fn unavailable() -> ConnectorError {
    fail(ConnectorErrorCode::ActionUnavailable)
}

#[derive(Clone, PartialEq, Eq)]
pub enum ConnectorSwitchState {
    Enabled { generation: u64, nonce: String },
    Disabled { generation: u64, nonce: String },
    Uninitialized,
    Corrupt,
}

impl fmt::Debug for ConnectorSwitchState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Enabled { generation, .. } => f
                .debug_struct("Enabled")
                .field("generation", generation)
                .field("nonce", &"<redacted>")
                .finish(),
            Self::Disabled { generation, .. } => f
                .debug_struct("Disabled")
                .field("generation", generation)
                .field("nonce", &"<redacted>")
                .finish(),
            Self::Uninitialized => f.write_str("Uninitialized"),
            Self::Corrupt => f.write_str("Corrupt"),
        }
    }
}

impl ConnectorSwitchState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Enabled { .. } => "enabled",
            Self::Disabled { .. } => "disabled",
            Self::Uninitialized => "uninitialized",
            Self::Corrupt => "corrupt",
        }
    }

    pub fn is_enabled(&self) -> bool {
        matches!(self, Self::Enabled { .. })
    }

    pub fn is_blocked(&self, configured: bool) -> bool {
        match self {
            Self::Disabled { .. } | Self::Corrupt => true,
            Self::Uninitialized => configured,
            Self::Enabled { .. } => false,
        }
    }

    pub fn generation(&self) -> Option<u64> {
        match self {
            Self::Enabled { generation, .. } | Self::Disabled { generation, .. } => {
                Some(*generation)
            }
            Self::Uninitialized | Self::Corrupt => None,
        }
    }

    pub fn nonce(&self) -> Option<&str> {
        match self {
            Self::Enabled { nonce, .. } | Self::Disabled { nonce, .. } => Some(nonce),
            Self::Uninitialized | Self::Corrupt => None,
        }
    }
}

pub struct ParsedSwitchState {
    pub enabled: bool,
    pub generation: u64,
    pub nonce: String,
    pub changed_at_ms: u64,
}

impl fmt::Debug for ParsedSwitchState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedSwitchState")
            .field("enabled", &self.enabled)
            .field("generation", &self.generation)
            .field("nonce", &"<redacted>")
            .field("changed_at_ms", &self.changed_at_ms)
            .finish()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSwitchState {
    version: u8,
    enabled: bool,
    generation: u64,
    nonce: String,
    changed_at_ms: u64,
}

fn valid_nonce(nonce: &str) -> bool {
    nonce.len() == 64
        && nonce
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

// The fixed public contract uses a closed unit error; callers only distinguish
// valid vs Corrupt and never receive parsed bytes on failure.
#[allow(clippy::result_unit_err)]
pub fn parse_switch_state_bytes(bytes: &[u8]) -> Result<ParsedSwitchState, ()> {
    if bytes.is_empty() || bytes.len() > MAX_STOP_STATE_BYTES {
        return Err(());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ())?;
    let raw: RawSwitchState = serde_json::from_str(text).map_err(|_| ())?;
    if raw.version != 1 || raw.generation == 0 || raw.changed_at_ms == 0 || !valid_nonce(&raw.nonce)
    {
        return Err(());
    }
    Ok(ParsedSwitchState {
        enabled: raw.enabled,
        generation: raw.generation,
        nonce: raw.nonce,
        changed_at_ms: raw.changed_at_ms,
    })
}

pub fn connector_dir_for_vault(vault_path: &Path) -> PathBuf {
    vault_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn switch_state_path(vault_path: &Path) -> PathBuf {
    connector_dir_for_vault(vault_path).join(STOP_STATE_FILE_NAME)
}

pub fn lock_path_for_vault(vault_path: &Path) -> PathBuf {
    connector_dir_for_vault(vault_path).join(STOP_LOCK_FILE_NAME)
}

/// Existing path or non-NotFound stat error counts as present (fail closed).
pub fn connector_path_present(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(err) => err.kind() != std::io::ErrorKind::NotFound,
    }
}

pub fn connector_presence_configured(
    vault_path: &Path,
    passphrase_file: &Path,
    force: bool,
) -> bool {
    force || connector_path_present(vault_path) || connector_path_present(passphrase_file)
}

/// Distinct from generic blocked policy: passphrase presence/env override does
/// not count as vault presence for link decisions.
pub fn link_blocked(vault_path: &Path, state: &ConnectorSwitchState) -> bool {
    match state {
        ConnectorSwitchState::Disabled { .. } | ConnectorSwitchState::Corrupt => true,
        ConnectorSwitchState::Enabled { .. } => false,
        ConnectorSwitchState::Uninitialized => match fs::symlink_metadata(vault_path) {
            Ok(_) => true,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => true,
        },
    }
}

#[cfg(unix)]
fn is_owner(meta: &fs::Metadata) -> bool {
    meta.uid() == rustix::process::getuid().as_raw()
}

#[cfg(unix)]
fn validate_reader_parent(vault_path: &Path) -> Result<bool, ()> {
    let parent = connector_dir_for_vault(vault_path);
    let meta = match fs::symlink_metadata(&parent) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(()),
    };
    if !meta.file_type().is_dir() || !is_owner(&meta) || meta.permissions().mode() & 0o022 != 0 {
        return Err(());
    }
    if let Some(ancestor) = parent.parent()
        && !ancestor.as_os_str().is_empty()
    {
        match fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                if !meta.file_type().is_dir()
                    || !is_owner(&meta)
                    || meta.permissions().mode() & 0o022 != 0
                {
                    return Err(());
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(()),
        }
    }
    Ok(true)
}

#[cfg(unix)]
fn read_state_file_bytes(state_path: &Path) -> Result<Option<Vec<u8>>, ()> {
    let mut file = match open_nofollow(state_path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    };
    let meta = file.metadata().map_err(|_| ())?;
    if !meta.file_type().is_file()
        || !is_owner(&meta)
        || meta.permissions().mode() & 0o077 != 0
        || meta.len() > MAX_STOP_STATE_BYTES as u64
    {
        return Err(());
    }
    let mut bytes = Vec::new();
    let mut limited = (&mut file).take((MAX_STOP_STATE_BYTES + 1) as u64);
    limited.read_to_end(&mut bytes).map_err(|_| ())?;
    if bytes.len() > MAX_STOP_STATE_BYTES {
        return Err(());
    }
    Ok(Some(bytes))
}

#[cfg(unix)]
fn lock_health_ok(lock_path: &Path) -> bool {
    let Ok(file) = open_nofollow(lock_path) else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    let mode = meta.permissions().mode();
    meta.file_type().is_file() && is_owner(&meta) && mode & 0o077 == 0 && mode & 0o400 != 0
}

pub fn read_switch_state(vault_path: &Path) -> ConnectorSwitchState {
    #[cfg(not(unix))]
    {
        let _ = vault_path;
        return ConnectorSwitchState::Corrupt;
    }
    #[cfg(unix)]
    {
        let parent_exists = match validate_reader_parent(vault_path) {
            Ok(value) => value,
            Err(()) => return ConnectorSwitchState::Corrupt,
        };
        if !parent_exists {
            return ConnectorSwitchState::Uninitialized;
        }
        let state_path = switch_state_path(vault_path);
        let bytes = match read_state_file_bytes(&state_path) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return ConnectorSwitchState::Uninitialized,
            Err(()) => return ConnectorSwitchState::Corrupt,
        };
        let Ok(parsed) = parse_switch_state_bytes(&bytes) else {
            return ConnectorSwitchState::Corrupt;
        };
        if !lock_health_ok(&lock_path_for_vault(vault_path)) {
            return ConnectorSwitchState::Corrupt;
        }
        if parsed.enabled {
            ConnectorSwitchState::Enabled {
                generation: parsed.generation,
                nonce: parsed.nonce,
            }
        } else {
            ConnectorSwitchState::Disabled {
                generation: parsed.generation,
                nonce: parsed.nonce,
            }
        }
    }
}

#[cfg(unix)]
fn open_lock_fd(path: &Path, write: bool) -> std::io::Result<File> {
    let flags = (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32;
    OpenOptions::new()
        .read(true)
        .write(write)
        .custom_flags(flags)
        .open(path)
}

fn random_nonce() -> String {
    use rand::{RngCore, rngs::OsRng};
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn random_suffix() -> String {
    use rand::{RngCore, rngs::OsRng};
    let mut bytes = [0u8; 8];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Strict atomic temp+fsync+rename+dir-fsync writer. Pre-rename failures leave
/// the destination intact; a post-rename directory fsync failure returns an
/// error while the new destination may already be visible.
pub(crate) fn write_atomic_strict(parent: &Path, dest: &Path, bytes: &[u8]) -> ConnectorResult<()> {
    #[cfg(not(unix))]
    {
        let _ = (parent, dest, bytes);
        return Err(fail(ConnectorErrorCode::Internal));
    }
    #[cfg(unix)]
    {
        let name = dest.file_name().and_then(|n| n.to_str()).unwrap_or("file");
        let tmp = parent.join(format!(
            ".tmp-{}-{}-{name}",
            std::process::id(),
            random_suffix()
        ));
        let result = (|| -> ConnectorResult<()> {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(|_| corrupt())?;
            file.write_all(bytes).map_err(|_| corrupt())?;
            file.sync_all().map_err(|_| corrupt())?;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).map_err(|_| corrupt())?;
            drop(file);
            fs::rename(&tmp, dest).map_err(|_| corrupt())?;
            #[cfg(test)]
            if POST_RENAME_FSYNC_FAILURE.with(|cell| cell.get()) {
                return Err(corrupt());
            }
            let dir = File::open(parent).map_err(|_| corrupt())?;
            dir.sync_all().map_err(|_| corrupt())?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }
}

#[cfg(unix)]
fn ensure_transition_dir(vault_path: &Path) -> ConnectorResult<(PathBuf, bool)> {
    let dir = connector_dir_for_vault(vault_path);
    match fs::symlink_metadata(&dir) {
        Ok(meta) => {
            if !meta.file_type().is_dir()
                || !is_owner(&meta)
                || meta.permissions().mode() & 0o022 != 0
            {
                return Err(corrupt());
            }
            if meta.permissions().mode() & 0o777 != 0o700 {
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                    .map_err(|_| corrupt())?;
                Ok((dir, true))
            } else {
                Ok((dir, false))
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .map_err(|_| corrupt())?;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(|_| corrupt())?;
            Ok((dir, false))
        }
        Err(_) => Err(corrupt()),
    }
}

#[cfg(unix)]
fn create_lock_file(path: &Path) -> ConnectorResult<File> {
    let file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
        .map_err(|_| corrupt())?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|_| corrupt())?;
    Ok(file)
}

#[cfg(unix)]
fn metadata_mode(meta: &fs::Metadata) -> u32 {
    meta.permissions().mode() & 0o7777
}

pub struct StopGate {
    _file: File,
    dev: u64,
    ino: u64,
}

impl StopGate {
    pub fn try_shared(vault_path: &Path) -> ConnectorResult<Self> {
        #[cfg(not(unix))]
        {
            let _ = vault_path;
            return Err(unavailable());
        }
        #[cfg(unix)]
        {
            let lock_path = lock_path_for_vault(vault_path);
            let file = open_lock_fd(&lock_path, false).map_err(|_| unavailable())?;
            let meta = file.metadata().map_err(|_| unavailable())?;
            let mode = metadata_mode(&meta);
            if !meta.file_type().is_file()
                || !is_owner(&meta)
                || mode & 0o077 != 0
                || mode & 0o400 == 0
            {
                return Err(unavailable());
            }
            match file.try_lock_shared() {
                Ok(()) => {}
                Err(std::fs::TryLockError::WouldBlock) | Err(std::fs::TryLockError::Error(_)) => {
                    return Err(unavailable());
                }
            }
            let meta = file.metadata().map_err(|_| unavailable())?;
            Ok(Self {
                dev: meta.dev(),
                ino: meta.ino(),
                _file: file,
            })
        }
    }

    pub fn verify_path(&self, vault_path: &Path) -> ConnectorResult<()> {
        #[cfg(not(unix))]
        {
            let _ = vault_path;
            return Err(unavailable());
        }
        #[cfg(unix)]
        {
            let lock_path = lock_path_for_vault(vault_path);
            let file = open_lock_fd(&lock_path, false).map_err(|_| unavailable())?;
            let meta = file.metadata().map_err(|_| unavailable())?;
            let mode = metadata_mode(&meta);
            if !meta.file_type().is_file()
                || !is_owner(&meta)
                || mode & 0o077 != 0
                || mode & 0o400 == 0
                || meta.dev() != self.dev
                || meta.ino() != self.ino
            {
                return Err(unavailable());
            }
            Ok(())
        }
    }

    /// Lock file identity `(dev, ino)` held by this shared gate; lets callers
    /// detect replacement across a short unlocked backend/network step.
    pub fn identity(&self) -> (u64, u64) {
        (self.dev, self.ino)
    }
}

impl fmt::Debug for StopGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StopGate")
            .field("dev", &self.dev)
            .field("ino", &self.ino)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockRepair {
    pub dir_tightened: bool,
    pub lock_repaired: bool,
    pub lock_created: bool,
}

pub struct StopExclusive {
    _file: File,
    dev: u64,
    ino: u64,
}

impl fmt::Debug for StopExclusive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StopExclusive")
            .field("dev", &self.dev)
            .field("ino", &self.ino)
            .finish_non_exhaustive()
    }
}

impl StopExclusive {
    pub fn lock_for_transition(vault_path: &Path) -> ConnectorResult<(Self, LockRepair)> {
        #[cfg(not(unix))]
        {
            let _ = vault_path;
            return Err(fail(ConnectorErrorCode::Internal));
        }
        #[cfg(unix)]
        {
            let (dir, dir_tightened) = ensure_transition_dir(vault_path)?;
            let lock_path = dir.join(STOP_LOCK_FILE_NAME);
            let mut lock_created = false;
            let mut lock_repaired = false;
            let file = match fs::symlink_metadata(&lock_path) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    lock_created = true;
                    create_lock_file(&lock_path)?
                }
                Err(_) => return Err(corrupt()),
                Ok(meta) if meta.file_type().is_symlink() => {
                    if !is_owner(&meta) {
                        return Err(corrupt());
                    }
                    fs::remove_file(&lock_path).map_err(|_| corrupt())?;
                    lock_repaired = true;
                    create_lock_file(&lock_path)?
                }
                Ok(meta) if meta.file_type().is_file() => {
                    if !is_owner(&meta) {
                        return Err(corrupt());
                    }
                    let mode = metadata_mode(&meta);
                    let was_valid = mode & 0o077 == 0 && mode & 0o400 != 0;
                    if mode & 0o777 != 0o600 {
                        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600))
                            .map_err(|_| corrupt())?;
                    }
                    lock_repaired = !was_valid;
                    let file = open_lock_fd(&lock_path, true).map_err(|_| corrupt())?;
                    let current = fs::symlink_metadata(&lock_path).map_err(|_| corrupt())?;
                    let fd_meta = file.metadata().map_err(|_| corrupt())?;
                    if !current.file_type().is_file()
                        || current.dev() != meta.dev()
                        || current.ino() != meta.ino()
                        || fd_meta.dev() != meta.dev()
                        || fd_meta.ino() != meta.ino()
                    {
                        return Err(corrupt());
                    }
                    file
                }
                Ok(_) => return Err(corrupt()),
            };
            let deadline = lock_deadline();
            let started = Instant::now();
            loop {
                match file.try_lock() {
                    Ok(()) => break,
                    Err(std::fs::TryLockError::WouldBlock) => {
                        let elapsed = started.elapsed();
                        if elapsed >= deadline {
                            return Err(fail(ConnectorErrorCode::Timeout));
                        }
                        let remaining = deadline - elapsed;
                        std::thread::sleep(LOCK_RETRY_SLEEP.min(remaining));
                    }
                    Err(std::fs::TryLockError::Error(_)) => {
                        return Err(fail(ConnectorErrorCode::Internal));
                    }
                }
            }
            let meta = file.metadata().map_err(|_| corrupt())?;
            let repair = LockRepair {
                dir_tightened,
                lock_repaired,
                lock_created,
            };
            Ok((
                Self {
                    dev: meta.dev(),
                    ino: meta.ino(),
                    _file: file,
                },
                repair,
            ))
        }
    }

    pub fn verify_path(&self, vault_path: &Path) -> ConnectorResult<()> {
        #[cfg(not(unix))]
        {
            let _ = vault_path;
            return Err(unavailable());
        }
        #[cfg(unix)]
        {
            let lock_path = lock_path_for_vault(vault_path);
            let file = open_lock_fd(&lock_path, false).map_err(|_| unavailable())?;
            let meta = file.metadata().map_err(|_| unavailable())?;
            let mode = metadata_mode(&meta);
            if !meta.file_type().is_file()
                || !is_owner(&meta)
                || mode & 0o077 != 0
                || mode & 0o400 == 0
                || meta.dev() != self.dev
                || meta.ino() != self.ino
            {
                return Err(unavailable());
            }
            Ok(())
        }
    }

    pub fn read_state(&self, vault_path: &Path) -> ConnectorSwitchState {
        if self.verify_path(vault_path).is_err() {
            return ConnectorSwitchState::Corrupt;
        }
        read_switch_state(vault_path)
    }

    pub fn write_state(
        &self,
        vault_path: &Path,
        enabled: bool,
        now_ms: u64,
    ) -> ConnectorResult<()> {
        #[cfg(not(unix))]
        {
            let _ = (vault_path, enabled, now_ms);
            return Err(fail(ConnectorErrorCode::Internal));
        }
        #[cfg(unix)]
        {
            self.verify_path(vault_path)?;
            let parent = connector_dir_for_vault(vault_path);
            let state_path = parent.join(STOP_STATE_FILE_NAME);
            let old_generation = inspect_state_destination(&state_path)?;
            let generation = match old_generation {
                Some(old) => old
                    .checked_add(1)
                    .ok_or_else(|| fail(ConnectorErrorCode::Internal))?,
                None => 1,
            };
            let nonce = random_nonce();
            let changed_at_ms = now_ms.max(1);
            let json = format!(
                "{{\"version\":1,\"enabled\":{enabled},\"generation\":{generation},\"nonce\":\"{nonce}\",\"changed_at_ms\":{changed_at_ms}}}"
            );
            if json.len() > MAX_STOP_STATE_BYTES {
                return Err(fail(ConnectorErrorCode::Internal));
            }
            write_atomic_strict(&parent, &state_path, json.as_bytes())
        }
    }

    pub fn init_enabled_if_uninitialized(
        &self,
        vault_path: &Path,
        now_ms: u64,
    ) -> ConnectorResult<()> {
        self.verify_path(vault_path)?;
        match self.read_state(vault_path) {
            ConnectorSwitchState::Uninitialized => self.write_state(vault_path, true, now_ms),
            ConnectorSwitchState::Enabled { .. } => Ok(()),
            ConnectorSwitchState::Disabled { .. } | ConnectorSwitchState::Corrupt => {
                Err(unavailable())
            }
        }
    }
}

#[cfg(unix)]
fn inspect_state_destination(state_path: &Path) -> ConnectorResult<Option<u64>> {
    match fs::symlink_metadata(state_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(corrupt()),
        Ok(meta) if meta.file_type().is_symlink() => {
            if is_owner(&meta) {
                Ok(None)
            } else {
                Err(corrupt())
            }
        }
        Ok(meta) if meta.file_type().is_file() => {
            if !is_owner(&meta) {
                return Err(corrupt());
            }
            let generation = read_old_generation(state_path);
            Ok(generation)
        }
        Ok(_) => Err(corrupt()),
    }
}

#[cfg(unix)]
fn read_old_generation(state_path: &Path) -> Option<u64> {
    let Ok(mut file) = open_nofollow(state_path) else {
        return None;
    };
    let Ok(meta) = file.metadata() else {
        return None;
    };
    if !meta.file_type().is_file() || !is_owner(&meta) || meta.len() > MAX_STOP_STATE_BYTES as u64 {
        return None;
    }
    let mut bytes = Vec::new();
    let mut limited = (&mut file).take((MAX_STOP_STATE_BYTES + 1) as u64);
    if limited.read_to_end(&mut bytes).is_err() || bytes.len() > MAX_STOP_STATE_BYTES {
        return None;
    }
    parse_switch_state_bytes(&bytes).ok().map(|p| p.generation)
}

pub fn write_switch_state(vault_path: &Path, enabled: bool, now_ms: u64) -> ConnectorResult<()> {
    let (exclusive, _repair) = StopExclusive::lock_for_transition(vault_path)?;
    exclusive.write_state(vault_path, enabled, now_ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ConnectorErrorCode;
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::Mutex;
    use std::sync::atomic::Ordering;
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant};
    use tempfile::{TempDir, tempdir};

    fn vault_in(dir: &TempDir) -> PathBuf {
        dir.path().join("connectors").join("vault.v1")
    }

    fn euid() -> u32 {
        rustix::process::getuid().as_raw()
    }

    fn mode_of(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
    }

    fn ino_of(path: &Path) -> u64 {
        fs::symlink_metadata(path).unwrap().ino()
    }

    fn set_mode(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn nonce_a() -> String {
        "a".repeat(64)
    }

    fn nonce_b() -> String {
        "b".repeat(64)
    }

    fn state_json(enabled: bool, generation: u64, nonce: &str, changed_at_ms: u64) -> String {
        format!(
            "{{\"version\":1,\"enabled\":{enabled},\"generation\":{generation},\"nonce\":\"{nonce}\",\"changed_at_ms\":{changed_at_ms}}}"
        )
    }

    fn write_state_raw(vault: &Path, text: &str) {
        let state = switch_state_path(vault);
        fs::write(&state, text).unwrap();
        set_mode(&state, 0o600);
    }

    fn write_lock_raw(vault: &Path, mode: u32) {
        let lock = lock_path_for_vault(vault);
        fs::write(&lock, b"").unwrap();
        set_mode(&lock, mode);
    }

    fn seed_valid(vault: &Path, enabled: bool, generation: u64, nonce: &str) {
        let dir = connector_dir_for_vault(vault);
        fs::create_dir_all(&dir).unwrap();
        set_mode(&dir, 0o700);
        write_state_raw(vault, &state_json(enabled, generation, nonce, 1));
        write_lock_raw(vault, 0o600);
    }

    fn make_fifo(path: &Path) {
        let status = Command::new("mkfifo").arg(path).status().expect("mkfifo");
        assert!(status.success(), "mkfifo failed");
    }

    fn try_chown_other(path: &Path) -> bool {
        // Wrong-owner fixtures require privilege to chown to another uid.
        if euid() != 0 {
            return false;
        }
        std::os::unix::fs::chown(path, Some(12345), Some(12345)).is_ok()
    }

    fn set_deadline_ms(ms: u64) -> DeadlineGuard {
        TEST_LOCK_DEADLINE_MS.store(ms, Ordering::SeqCst);
        DeadlineGuard
    }

    static TEST_DEADLINE_MUTEX: Mutex<()> = Mutex::new(());
    struct DeadlineGuard;
    impl Drop for DeadlineGuard {
        fn drop(&mut self) {
            TEST_LOCK_DEADLINE_MS.store(0, Ordering::SeqCst);
        }
    }

    struct FsyncFailGuard;
    impl Drop for FsyncFailGuard {
        fn drop(&mut self) {
            set_post_rename_fsync_failure(false);
        }
    }

    #[test]
    fn parse_valid_enabled_and_disabled() {
        let enabled =
            parse_switch_state_bytes(state_json(true, 3, &nonce_a(), 1767225600000).as_bytes())
                .unwrap();
        assert!(enabled.enabled);
        assert_eq!(enabled.generation, 3);
        assert_eq!(enabled.nonce, nonce_a());
        assert_eq!(enabled.changed_at_ms, 1767225600000);
        let disabled =
            parse_switch_state_bytes(state_json(false, 1, &nonce_b(), 1).as_bytes()).unwrap();
        assert!(!disabled.enabled);
        assert_eq!(disabled.generation, 1);
    }

    #[test]
    fn parse_rejects_malformed_and_redacts_nonce() {
        let good = state_json(true, 1, &nonce_a(), 1);
        let cases = vec![
            String::new(),
            "not json".to_string(),
            format!("{{\"version\":2,\"enabled\":true,\"generation\":1,\"nonce\":\"{}\",\"changed_at_ms\":1}}", nonce_a()),
            format!("{{\"version\":1,\"enabled\":true,\"generation\":0,\"nonce\":\"{}\",\"changed_at_ms\":1}}", nonce_a()),
            format!("{{\"version\":1,\"enabled\":true,\"generation\":1,\"nonce\":\"{}\",\"changed_at_ms\":0}}", nonce_a()),
            format!("{{\"version\":1,\"enabled\":true,\"generation\":1,\"nonce\":\"{}\",\"changed_at_ms\":1,\"extra\":1}}", nonce_a()),
            "{\"version\":1,\"enabled\":true,\"generation\":1,\"changed_at_ms\":1}".to_string(),
            state_json(true, 1, &"A".repeat(64), 1),
            state_json(true, 1, &"a".repeat(63), 1),
            state_json(true, 1, &"a".repeat(65), 1),
            format!("{{\"version\":1,\"version\":1,\"enabled\":true,\"generation\":1,\"nonce\":\"{}\",\"changed_at_ms\":1}}", nonce_a()),
            format!("{good}x"),
            format!("{{{}}}", "x".repeat(512)),
            "{\"version\":1,\"enabled\":\"yes\",\"generation\":1,\"nonce\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"changed_at_ms\":1}".to_string(),
        ];
        for case in &cases[..cases.len() - 2] {
            assert!(
                parse_switch_state_bytes(case.as_bytes()).is_err(),
                "accepted {case}"
            );
        }
        assert!(parse_switch_state_bytes(&[0xff, 0xfe]).is_err());
        assert!(parse_switch_state_bytes(&vec![b' '; MAX_STOP_STATE_BYTES + 1]).is_err());
        assert!(parse_switch_state_bytes(&vec![b'x'; 512]).is_err());
        // Debug for both public payload types never leaks the nonce.
        let parsed = parse_switch_state_bytes(good.as_bytes()).unwrap();
        assert!(!format!("{parsed:?}").contains(&nonce_a()));
        let state = ConnectorSwitchState::Enabled {
            generation: 1,
            nonce: nonce_a(),
        };
        assert!(!format!("{state:?}").contains(&nonce_a()));
    }

    #[test]
    fn parse_random_bodies_no_panic() {
        let mut seed = 0x1234_5678_9abc_def0u64;
        for _ in 0..512 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let len = (seed as usize) % (MAX_STOP_STATE_BYTES + 32);
            let mut body = Vec::with_capacity(len);
            let mut x = seed;
            for _ in 0..len {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
                body.push((x >> 32) as u8);
            }
            let _ = parse_switch_state_bytes(&body);
        }
    }

    #[test]
    fn read_missing_dir_and_state_is_uninitialized_without_creating() {
        let dir = tempdir().unwrap();
        let vault = vault_in(&dir);
        assert_eq!(
            read_switch_state(&vault),
            ConnectorSwitchState::Uninitialized
        );
        assert!(!connector_dir_for_vault(&vault).exists());

        fs::create_dir_all(connector_dir_for_vault(&vault)).unwrap();
        set_mode(&connector_dir_for_vault(&vault), 0o700);
        assert_eq!(
            read_switch_state(&vault),
            ConnectorSwitchState::Uninitialized
        );
        assert!(!switch_state_path(&vault).exists());
    }

    #[test]
    fn read_parent_and_ancestor_policy() {
        let dir = tempdir().unwrap();
        let vault = vault_in(&dir);
        seed_valid(&vault, true, 2, &nonce_a());
        let connectors = connector_dir_for_vault(&vault);
        // Reader accepts 0755/0500 owner dirs.
        set_mode(&connectors, 0o755);
        assert_eq!(
            read_switch_state(&vault),
            ConnectorSwitchState::Enabled {
                generation: 2,
                nonce: nonce_a()
            }
        );
        set_mode(&connectors, 0o500);
        assert_eq!(
            read_switch_state(&vault),
            ConnectorSwitchState::Enabled {
                generation: 2,
                nonce: nonce_a()
            }
        );
        set_mode(&connectors, 0o777);
        assert_eq!(read_switch_state(&vault), ConnectorSwitchState::Corrupt);
        set_mode(&connectors, 0o700);
        set_mode(dir.path(), 0o777);
        assert_eq!(read_switch_state(&vault), ConnectorSwitchState::Corrupt);
        set_mode(dir.path(), 0o700);
        // Parent symlink is never accepted.
        fs::rename(&connectors, dir.path().join("real-connectors")).unwrap();
        symlink(dir.path().join("real-connectors"), &connectors).unwrap();
        assert_eq!(read_switch_state(&vault), ConnectorSwitchState::Corrupt);
    }

    #[test]
    fn read_state_file_health_and_lock_health() {
        let dir = tempdir().unwrap();
        let vault = vault_in(&dir);
        seed_valid(&vault, true, 2, &nonce_a());
        let state = switch_state_path(&vault);
        let lock = lock_path_for_vault(&vault);
        // Valid 0600 and 0400 lock both accepted.
        for mode in [0o600, 0o400] {
            set_mode(&lock, mode);
            assert!(matches!(
                read_switch_state(&vault),
                ConnectorSwitchState::Enabled { .. }
            ));
        }
        // Missing/unsafe lock -> Corrupt for Enabled or Disabled.
        for (setup, _cleanup) in [
            ("missing", "rewrite"),
            ("symlink", "rewrite"),
            ("fifo", "rewrite"),
            ("dir", "rewrite"),
            ("0000", "rewrite"),
            ("0200", "rewrite"),
            ("0640", "rewrite"),
        ] {
            let _ = fs::remove_file(&lock);
            let _ = fs::remove_dir_all(&lock);
            match setup {
                "missing" => {}
                "symlink" => {
                    let other = dir.path().join("other");
                    fs::write(&other, b"").unwrap();
                    symlink(&other, &lock).unwrap();
                }
                "fifo" => make_fifo(&lock),
                "dir" => fs::create_dir(&lock).unwrap(),
                "0000" => {
                    fs::write(&lock, b"").unwrap();
                    set_mode(&lock, 0o000);
                }
                "0200" => {
                    fs::write(&lock, b"").unwrap();
                    set_mode(&lock, 0o200);
                }
                "0640" => {
                    fs::write(&lock, b"").unwrap();
                    set_mode(&lock, 0o640);
                }
                _ => unreachable!(),
            }
            assert_eq!(
                read_switch_state(&vault),
                ConnectorSwitchState::Corrupt,
                "lock case {setup}"
            );
            let _ = fs::remove_file(&lock);
            let _ = fs::remove_dir(&lock);
            write_lock_raw(&vault, 0o600);
            assert!(matches!(
                read_switch_state(&vault),
                ConnectorSwitchState::Enabled { .. }
            ));
        }
        // Disabled with missing lock also Corrupt.
        write_state_raw(&vault, &state_json(false, 3, &nonce_b(), 5));
        fs::remove_file(&lock).unwrap();
        assert_eq!(read_switch_state(&vault), ConnectorSwitchState::Corrupt);
        write_lock_raw(&vault, 0o600);
        assert_eq!(
            read_switch_state(&vault),
            ConnectorSwitchState::Disabled {
                generation: 3,
                nonce: nonce_b()
            }
        );
        assert!(!format!("{:?}", read_switch_state(&vault)).contains(&nonce_b()));
        // State symlink/FIFO/dir/bad mode/oversize/invalid -> Corrupt.
        for setup in ["symlink", "fifo", "dir", "mode0640", "oversize", "mode0644"] {
            let _ = fs::remove_file(&state);
            let _ = fs::remove_dir(&state);
            let _ = fs::remove_file(&lock);
            match setup {
                "symlink" => {
                    let other = dir.path().join("state-target");
                    fs::write(&other, state_json(true, 1, &nonce_a(), 1)).unwrap();
                    symlink(&other, &state).unwrap();
                }
                "fifo" => make_fifo(&state),
                "dir" => fs::create_dir(&state).unwrap(),
                "mode0640" => {
                    fs::write(&state, state_json(true, 1, &nonce_a(), 1)).unwrap();
                    set_mode(&state, 0o640);
                }
                "oversize" => {
                    fs::write(&state, state_json(true, 1, &nonce_a(), 1)).unwrap();
                    set_mode(&state, 0o600);
                    let mut f = OpenOptions::new().append(true).open(&state).unwrap();
                    f.write_all(&vec![b' '; MAX_STOP_STATE_BYTES + 1]).unwrap();
                }
                "mode0644" => {
                    fs::write(&state, state_json(true, 1, &nonce_a(), 1)).unwrap();
                    set_mode(&state, 0o644);
                }
                _ => unreachable!(),
            }
            write_lock_raw(&vault, 0o600);
            assert_eq!(
                read_switch_state(&vault),
                ConnectorSwitchState::Corrupt,
                "state case {setup}"
            );
        }
        let _ = fs::remove_file(&lock);
        let _ = fs::remove_dir(&lock);
        let _ = fs::remove_dir(&state);
    }

    #[test]
    fn transition_dir_repair_flags_and_refusals() {
        let dir = tempdir().unwrap();
        let vault = vault_in(&dir);
        let connectors = connector_dir_for_vault(&vault);
        // Missing dir is created 0700.
        let (excl, repair) = StopExclusive::lock_for_transition(&vault).unwrap();
        assert!(repair.lock_created);
        assert!(!repair.lock_repaired);
        assert!(!repair.dir_tightened);
        assert_eq!(mode_of(&connectors), 0o700);
        assert_eq!(mode_of(&lock_path_for_vault(&vault)), 0o600);
        drop(excl);
        // Owner real dir with mode&022==0 tightened to 0700; 0700 unchanged.
        for (mode, tightened) in [(0o755, true), (0o750, true), (0o500, true), (0o700, false)] {
            set_mode(&connectors, mode);
            let (excl, repair) = StopExclusive::lock_for_transition(&vault).unwrap();
            assert_eq!(repair.dir_tightened, tightened, "mode {mode:o}");
            assert!(!repair.lock_created);
            assert_eq!(mode_of(&connectors), 0o700);
            drop(excl);
        }
        // Group/world writable dir refused without chmod.
        set_mode(&connectors, 0o775);
        assert!(StopExclusive::lock_for_transition(&vault).is_err());
        assert_eq!(mode_of(&connectors), 0o775);
        set_mode(&connectors, 0o700);

        // Symlink parent refused.
        let dir2 = tempdir().unwrap();
        let vault2 = vault_in(&dir2);
        let real = dir2.path().join("real");
        fs::create_dir(&real).unwrap();
        set_mode(&real, 0o700);
        symlink(&real, connector_dir_for_vault(&vault2)).unwrap();
        assert!(StopExclusive::lock_for_transition(&vault2).is_err());
        assert!(!lock_path_for_vault(&vault2).exists());
    }

    #[test]
    fn transition_lock_repair_same_inode_and_refusals() {
        let _deadline = TEST_DEADLINE_MUTEX.lock().unwrap();
        let dir = tempdir().unwrap();
        let vault = vault_in(&dir);
        let lock = lock_path_for_vault(&vault);
        let (excl, _) = StopExclusive::lock_for_transition(&vault).unwrap();
        drop(excl);
        for mode in [0o000, 0o200, 0o400, 0o644] {
            set_mode(&lock, mode);
            let ino = ino_of(&lock);
            let (excl, repair) = StopExclusive::lock_for_transition(&vault).unwrap();
            assert_eq!(mode_of(&lock), 0o600, "mode {mode:o}");
            assert_eq!(ino_of(&lock), ino, "inode preserved for {mode:o}");
            assert!(!repair.lock_created);
            assert_eq!(repair.lock_repaired, mode != 0o400, "flag for {mode:o}");
            drop(excl);
        }
        // Owner symlink lock is unlinked and recreated 0600.
        fs::remove_file(&lock).unwrap();
        let target = dir.path().join("lock-target");
        fs::write(&target, b"").unwrap();
        symlink(&target, &lock).unwrap();
        let (excl, repair) = StopExclusive::lock_for_transition(&vault).unwrap();
        assert!(repair.lock_repaired);
        assert!(!repair.lock_created);
        assert!(fs::symlink_metadata(&lock).unwrap().file_type().is_file());
        assert_eq!(mode_of(&lock), 0o600);
        drop(excl);
        // FIFO and directory lock refused; directory untouched.
        fs::remove_file(&lock).unwrap();
        make_fifo(&lock);
        assert!(StopExclusive::lock_for_transition(&vault).is_err());
        assert!(fs::symlink_metadata(&lock).unwrap().file_type().is_fifo());
        fs::remove_file(&lock).unwrap();
        fs::create_dir(&lock).unwrap();
        assert!(StopExclusive::lock_for_transition(&vault).is_err());
        assert!(fs::symlink_metadata(&lock).unwrap().file_type().is_dir());
        fs::remove_dir(&lock).unwrap();
    }

    #[test]
    fn transition_refuses_wrong_owner_lock_and_state() {
        let dir = tempdir().unwrap();
        let vault = vault_in(&dir);
        let (excl, _) = StopExclusive::lock_for_transition(&vault).unwrap();
        drop(excl);
        let lock = lock_path_for_vault(&vault);
        if try_chown_other(&lock) {
            assert!(StopExclusive::lock_for_transition(&vault).is_err());
        }
        let _ = fs::remove_file(&lock);
        let (excl, _) = StopExclusive::lock_for_transition(&vault).unwrap();
        excl.write_state(&vault, true, 10).unwrap();
        drop(excl);
        let state = switch_state_path(&vault);
        if try_chown_other(&state) {
            let (excl, _) = StopExclusive::lock_for_transition(&vault).unwrap();
            assert!(excl.write_state(&vault, false, 20).is_err());
        }
    }

    #[test]
    fn write_state_generation_nonce_now_and_overflow() {
        let dir = tempdir().unwrap();
        let vault = vault_in(&dir);
        let (excl, _) = StopExclusive::lock_for_transition(&vault).unwrap();
        // Fresh write: generation 1, now 0 -> 1, fresh nonce lowercase hex 64.
        excl.write_state(&vault, true, 0).unwrap();
        let first =
            parse_switch_state_bytes(&fs::read(switch_state_path(&vault)).unwrap()).unwrap();
        assert_eq!(first.generation, 1);
        assert_eq!(first.changed_at_ms, 1);
        assert_eq!(first.nonce.len(), 64);
        assert!(
            first
                .nonce
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert_eq!(
            read_switch_state(&vault),
            ConnectorSwitchState::Enabled {
                generation: 1,
                nonce: first.nonce.clone()
            }
        );
        // Increment and fresh nonce.
        excl.write_state(&vault, false, 50).unwrap();
        let second =
            parse_switch_state_bytes(&fs::read(switch_state_path(&vault)).unwrap()).unwrap();
        assert_eq!(second.generation, 2);
        assert_eq!(second.changed_at_ms, 50);
        assert!(!second.enabled);
        assert_ne!(first.nonce, second.nonce);
        assert_eq!(mode_of(&switch_state_path(&vault)), 0o600);
        // Overflow leaves old state intact.
        write_state_raw(&vault, &state_json(true, u64::MAX, &nonce_a(), 7));
        let before = fs::read(switch_state_path(&vault)).unwrap();
        assert!(excl.write_state(&vault, false, 99).is_err());
        assert_eq!(fs::read(switch_state_path(&vault)).unwrap(), before);
        // Corrupt/missing state restarts at generation 1.
        write_state_raw(&vault, "garbage");
        excl.write_state(&vault, true, 100).unwrap();
        let third =
            parse_switch_state_bytes(&fs::read(switch_state_path(&vault)).unwrap()).unwrap();
        assert_eq!(third.generation, 1);
        fs::remove_file(switch_state_path(&vault)).unwrap();
        excl.write_state(&vault, false, 101).unwrap();
        let fourth =
            parse_switch_state_bytes(&fs::read(switch_state_path(&vault)).unwrap()).unwrap();
        assert_eq!(fourth.generation, 1);
        drop(excl);
    }

    #[test]
    fn write_state_replaces_owner_corrupt_regular_and_symlink_but_refuses_dir_special() {
        let dir = tempdir().unwrap();
        let vault = vault_in(&dir);
        let (excl, _) = StopExclusive::lock_for_transition(&vault).unwrap();
        let state = switch_state_path(&vault);
        // Corrupt regular state owner 0644 replaced atomically 0600.
        fs::write(&state, "bad").unwrap();
        set_mode(&state, 0o644);
        excl.write_state(&vault, true, 1).unwrap();
        assert!(fs::symlink_metadata(&state).unwrap().file_type().is_file());
        assert_eq!(mode_of(&state), 0o600);
        assert!(matches!(
            read_switch_state(&vault),
            ConnectorSwitchState::Enabled { generation: 1, .. }
        ));
        // Owner symlink state replaced by regular file (target untouched).
        let target = dir.path().join("state-target");
        fs::write(&target, "target").unwrap();
        fs::remove_file(&state).unwrap();
        symlink(&target, &state).unwrap();
        excl.write_state(&vault, false, 2).unwrap();
        assert!(fs::symlink_metadata(&state).unwrap().file_type().is_file());
        assert_eq!(fs::read_to_string(&target).unwrap(), "target");
        assert!(matches!(
            read_switch_state(&vault),
            ConnectorSwitchState::Disabled { generation: 1, .. }
        ));
        // Directory destination refused and temp cleanup.
        fs::remove_file(&state).unwrap();
        fs::create_dir(&state).unwrap();
        assert!(excl.write_state(&vault, true, 3).is_err());
        assert!(fs::symlink_metadata(&state).unwrap().file_type().is_dir());
        let leftovers: Vec<_> = fs::read_dir(connector_dir_for_vault(&vault))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "temp files leaked: {leftovers:?}");
        fs::remove_dir(&state).unwrap();
        make_fifo(&state);
        assert!(excl.write_state(&vault, true, 4).is_err());
        assert!(fs::symlink_metadata(&state).unwrap().file_type().is_fifo());
        fs::remove_file(&state).unwrap();
        drop(excl);
    }

    #[test]
    fn write_state_post_rename_fsync_failure_reports_but_state_visible() {
        let dir = tempdir().unwrap();
        let vault = vault_in(&dir);
        let (excl, _) = StopExclusive::lock_for_transition(&vault).unwrap();
        excl.write_state(&vault, true, 1).unwrap();
        let _guard = FsyncFailGuard;
        set_post_rename_fsync_failure(true);
        assert!(excl.write_state(&vault, false, 2).is_err());
        let parsed =
            parse_switch_state_bytes(&fs::read(switch_state_path(&vault)).unwrap()).unwrap();
        assert!(!parsed.enabled);
        assert_eq!(parsed.generation, 2);
        drop(excl);
    }

    #[test]
    fn init_enabled_if_uninitialized_policy() {
        let dir = tempdir().unwrap();
        let vault = vault_in(&dir);
        let (excl, _) = StopExclusive::lock_for_transition(&vault).unwrap();
        excl.init_enabled_if_uninitialized(&vault, 5).unwrap();
        let parsed =
            parse_switch_state_bytes(&fs::read(switch_state_path(&vault)).unwrap()).unwrap();
        assert!(parsed.enabled);
        assert_eq!(parsed.generation, 1);
        // Enabled unchanged (no generation bump).
        excl.init_enabled_if_uninitialized(&vault, 6).unwrap();
        let again =
            parse_switch_state_bytes(&fs::read(switch_state_path(&vault)).unwrap()).unwrap();
        assert_eq!(again.generation, 1);
        assert_eq!(again.nonce, parsed.nonce);
        // Disabled -> ActionUnavailable.
        write_state_raw(&vault, &state_json(false, 4, &nonce_b(), 9));
        let err = excl.init_enabled_if_uninitialized(&vault, 7).unwrap_err();
        assert_eq!(err.code(), ConnectorErrorCode::ActionUnavailable);
        drop(excl);
    }

    #[test]
    fn write_switch_state_convenience_locks_internally() {
        let dir = tempdir().unwrap();
        let vault = vault_in(&dir);
        write_switch_state(&vault, true, 10).unwrap();
        assert!(matches!(
            read_switch_state(&vault),
            ConnectorSwitchState::Enabled { generation: 1, .. }
        ));
        write_switch_state(&vault, false, 20).unwrap();
        assert!(matches!(
            read_switch_state(&vault),
            ConnectorSwitchState::Disabled { generation: 2, .. }
        ));
    }

    #[test]
    fn gate_shared_and_exclusive_contention_and_verify_path() {
        let dir = tempdir().unwrap();
        let vault = vault_in(&dir);
        seed_valid(&vault, true, 1, &nonce_a());
        let lock = lock_path_for_vault(&vault);
        // Shared gate succeeds on free lock; second shared succeeds; gate verify works.
        let gate = StopGate::try_shared(&vault).unwrap();
        gate.verify_path(&vault).unwrap();
        let gate2 = StopGate::try_shared(&vault).unwrap();
        // Shared gate held -> nonblocking shared succeeds (compatible), exclusive waits.
        // Exclusive held -> shared fails ActionUnavailable.
        drop(gate2);
        drop(gate);
        let (excl, _) = StopExclusive::lock_for_transition(&vault).unwrap();
        let err = StopGate::try_shared(&vault).unwrap_err();
        assert_eq!(err.code(), ConnectorErrorCode::ActionUnavailable);
        drop(excl);
        // Shared held on another thread: shared try_shared succeeds; exclusive waits and succeeds after release.
        let vault_for_thread = vault.clone();
        let (held_tx, held_rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            let gate = StopGate::try_shared(&vault_for_thread).unwrap();
            held_tx.send(()).unwrap();
            thread::sleep(Duration::from_millis(120));
            drop(gate);
        });
        held_rx.recv().unwrap();
        let started = Instant::now();
        let (excl, _) = StopExclusive::lock_for_transition(&vault).unwrap();
        assert!(started.elapsed() >= Duration::from_millis(60));
        drop(excl);
        handle.join().unwrap();
        // Exclusive timeout bounded by test override.
        let _deadline_guard = TEST_DEADLINE_MUTEX.lock().unwrap();
        let _deadline = set_deadline_ms(80);
        let vault_for_thread = vault.clone();
        let (held_tx, held_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let handle = thread::spawn(move || {
            let gate = StopGate::try_shared(&vault_for_thread).unwrap();
            held_tx.send(()).unwrap();
            let _ = release_rx.recv();
            drop(gate);
        });
        held_rx.recv().unwrap();
        let err = StopExclusive::lock_for_transition(&vault).unwrap_err();
        assert_eq!(err.code(), ConnectorErrorCode::Timeout);
        release_tx.send(()).unwrap();
        handle.join().unwrap();
        // verify_path fails after delete or replace while gate held.
        let gate = StopGate::try_shared(&vault).unwrap();
        let state_path = switch_state_path(&vault);
        let content = fs::read(&state_path).unwrap();
        let tmp = dir.path().join("new-lock");
        fs::write(&tmp, b"").unwrap();
        set_mode(&tmp, 0o600);
        fs::rename(&tmp, &lock).unwrap();
        assert_eq!(
            gate.verify_path(&vault).unwrap_err().code(),
            ConnectorErrorCode::ActionUnavailable
        );
        drop(gate);
        // Lock delete also fails verify.
        let (excl, _) = StopExclusive::lock_for_transition(&vault).unwrap();
        fs::remove_file(&lock).unwrap();
        assert_eq!(
            excl.verify_path(&vault).unwrap_err().code(),
            ConnectorErrorCode::ActionUnavailable
        );
        drop(excl);
        fs::write(&lock, b"").unwrap();
        set_mode(&lock, 0o600);
        // Restore state content (state untouched; read sanity).
        assert_eq!(fs::read(&state_path).unwrap(), content);
    }

    #[test]
    fn nonce_absent_from_errors_and_gates_are_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<StopGate>();
        assert_send_sync::<StopExclusive>();
        let st = ConnectorSwitchState::Enabled {
            generation: 7,
            nonce: "canary".to_string() + &"a".repeat(58),
        };
        let dbg = format!("{st:?}");
        assert!(!dbg.contains("canary"));
        assert_eq!(st.generation(), Some(7));
        assert_eq!(st.nonce().unwrap().len(), 64);
        assert!(st.is_enabled());
        assert!(!st.is_blocked(true));
        assert!(
            ConnectorSwitchState::Disabled {
                generation: 1,
                nonce: nonce_a()
            }
            .is_blocked(false)
        );
        assert!(ConnectorSwitchState::Corrupt.is_blocked(false));
        assert!(ConnectorSwitchState::Uninitialized.is_blocked(true));
        assert!(!ConnectorSwitchState::Uninitialized.is_blocked(false));
    }
}
