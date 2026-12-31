//! Privilege-separated connector worker: owns vault decryption, typed action
//! plan/execute state, and connector egress. No secrets are logged or returned.

use std::{
    collections::HashMap,
    fmt,
    io::Read as _,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use peergent_core::{
    CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ, ConnectorAction, ConnectorActionClass,
};
use peergent_llm::FreeBusySlot;
use peergent_sandbox::policy::constant_time_eq;
use sha2::{Digest, Sha256};

use crate::{
    backend::{CalendarBackend, CalendarBackendRouter},
    error::{ConnectorError, ConnectorErrorCode, ConnectorResult},
    protocol::{
        PROTOCOL_VERSION, Request, Response, WireSlot, read_frame, valid_planned_hash,
        valid_token_format, valid_worker_action_id, write_frame,
    },
    vault::{
        VaultPlaintext, find_account, parse_vault, read_passphrase_file, read_vault_file_bytes,
        vault_account_count,
    },
};

pub const MAX_PENDING_ACTIONS: usize = 32;
pub const PENDING_TTL_MS: u64 = 30_000;
pub const MAX_TOMBSTONES: usize = 64;
pub const TOMBSTONE_TTL_MS: u64 = 300_000;
pub const MAX_CONCURRENT_CONNECTIONS: usize = 4;
pub const WORKER_IO_TIMEOUT: Duration = Duration::from_secs(10);
pub const WORKER_IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);

#[derive(Clone)]
pub struct WorkerConfig {
    pub vault_path: PathBuf,
    pub passphrase_file: PathBuf,
    pub socket_path: PathBuf,
    pub token_file: PathBuf,
    pub run_dir: PathBuf,
}

impl fmt::Debug for WorkerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkerConfig")
            .field("vault_path", &self.vault_path)
            .field("passphrase_file", &self.passphrase_file)
            .field("socket_path", &self.socket_path)
            .field("token_file", &self.token_file)
            .field("run_dir", &self.run_dir)
            .finish()
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn random_hex(n: usize) -> String {
    use rand::{RngCore, rngs::OsRng};
    let mut bytes = vec![0u8; n];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn hash_field(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

fn planned_hash(account_handle: &str, revision: u32, action: &ConnectorAction) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"peergent/connector-worker-action/v1\0");
    hasher.update([PROTOCOL_VERSION]);
    hash_field(&mut hasher, account_handle.as_bytes());
    hasher.update(revision.to_be_bytes());
    hash_field(&mut hasher, action.canonical_hash().as_bytes());
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

struct PendingAction {
    planned_hash: String,
    account_handle: String,
    revision: u32,
    action: ConnectorAction,
    expires_at_ms: u64,
}

#[derive(Default)]
struct PendingState {
    pending: HashMap<String, PendingAction>,
    expired: HashMap<String, u64>,
    tombstones: HashMap<String, u64>,
}

/// Move expired pending actions into a bounded expired-id map (so execute still
/// reports `action_expired` even after another plan pruned the pending map).
fn prune_pending(state: &mut PendingState, now: u64) {
    state.tombstones.retain(|_, until| *until > now);
    state.expired.retain(|_, until| *until > now);
    let expired_ids: Vec<String> = state
        .pending
        .iter()
        .filter(|(_, item)| item.expires_at_ms <= now)
        .map(|(id, _)| id.clone())
        .collect();
    for id in expired_ids {
        state.pending.remove(&id);
        if state.expired.len() >= MAX_TOMBSTONES
            && let Some(oldest) = state
                .expired
                .iter()
                .min_by_key(|(_, until)| **until)
                .map(|(id, _)| id.clone())
        {
            state.expired.remove(&oldest);
        }
        state
            .expired
            .insert(id, now.saturating_add(TOMBSTONE_TTL_MS));
    }
}

struct VaultCache {
    digest: Option<String>,
    passphrase_digest: Option<[u8; 32]>,
    vault: Option<Arc<VaultPlaintext>>,
}

impl VaultCache {
    fn clear(&mut self) {
        self.digest = None;
        self.passphrase_digest = None;
        self.vault = None;
    }
}

struct WorkerState {
    config: WorkerConfig,
    token: String,
    backend: Arc<dyn CalendarBackend>,
    vault: Mutex<VaultCache>,
    pending: Mutex<PendingState>,
}

impl WorkerState {
    fn clear_vault_cache(&self) {
        if let Ok(mut cache) = self.vault.lock() {
            cache.clear();
        }
    }

    /// Return the current unlocked vault. The passphrase file is re-validated
    /// and read on every decrypt/reload; no passphrase is cached between calls.
    /// The decrypted vault cache is keyed by ciphertext digest and a one-way
    /// passphrase-file digest, and is cleared on any passphrase/vault error so
    /// removing/rotating the passphrase file cannot serve stale data.
    fn current_vault(&self) -> ConnectorResult<Arc<VaultPlaintext>> {
        let passphrase = match read_passphrase_file(&self.config.passphrase_file) {
            Ok(value) => value,
            Err(err) => {
                self.clear_vault_cache();
                return Err(err);
            }
        };
        let bytes = match read_vault_file_bytes(&self.config.vault_path) {
            Ok(bytes) => bytes,
            Err(err) => {
                self.clear_vault_cache();
                return Err(err);
            }
        };
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
        let mut passphrase_hasher = Sha256::new();
        passphrase_hasher.update(b"peergent/connector-worker-passphrase/v1\0");
        passphrase_hasher.update(passphrase.as_bytes());
        let passphrase_digest: [u8; 32] = passphrase_hasher.finalize().into();
        let mut cache = self.vault.lock().unwrap();
        if cache.digest.as_deref() == Some(digest.as_str())
            && cache.passphrase_digest == Some(passphrase_digest)
            && let Some(vault) = cache.vault.clone()
        {
            return Ok(vault);
        }
        cache.clear();
        let vault = match parse_vault(&bytes, &passphrase) {
            Ok(vault) => Arc::new(vault),
            Err(err) => {
                cache.clear();
                return Err(err);
            }
        };
        cache.digest = Some(digest);
        cache.passphrase_digest = Some(passphrase_digest);
        cache.vault = Some(vault.clone());
        Ok(vault)
    }

    fn handle_request(&self, request: Request) -> Response {
        let expected = self.token.as_bytes();
        let provided = request.token().as_bytes();
        if !constant_time_eq(expected, provided) {
            return Response::Error {
                code: ConnectorErrorCode::WorkerAuthFailed,
            };
        }
        match self.dispatch(request) {
            Ok(response) => response,
            Err(err) => Response::Error { code: err.code() },
        }
    }

    fn dispatch(&self, request: Request) -> ConnectorResult<Response> {
        match request {
            Request::Ping { .. } => {
                let vault = self.current_vault()?;
                Ok(Response::Pong {
                    version: PROTOCOL_VERSION,
                    accounts: vault_account_count(&vault),
                })
            }
            Request::Plan {
                account_handle,
                action,
                ..
            } => {
                if action.class() != ConnectorActionClass::Read
                    || action.id() != CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ
                {
                    return Err(ConnectorError::new(ConnectorErrorCode::ActionNotAllowed));
                }
                action.validate().map_err(|err| {
                    ConnectorError::new(match err {
                        peergent_core::ConnectorValidationError::InvalidWindow => {
                            ConnectorErrorCode::InvalidWindow
                        }
                        peergent_core::ConnectorValidationError::WindowTooLarge => {
                            ConnectorErrorCode::WindowTooLarge
                        }
                        _ => ConnectorErrorCode::InvalidAction,
                    })
                })?;
                let vault = self.current_vault()?;
                let account = find_account(&vault, &account_handle)
                    .ok_or_else(|| ConnectorError::new(ConnectorErrorCode::AccountNotFound))?;
                let now = now_ms();
                let action_id = format!("act_{}", random_hex(16));
                let planned = planned_hash(&account_handle, account.revision, &action);
                let expires_at_ms = now.saturating_add(PENDING_TTL_MS);
                {
                    let mut state = self.pending.lock().unwrap();
                    prune_pending(&mut state, now);
                    if state.pending.len() >= MAX_PENDING_ACTIONS {
                        return Err(ConnectorError::new(ConnectorErrorCode::RateLimited));
                    }
                    state.pending.insert(
                        action_id.clone(),
                        PendingAction {
                            planned_hash: planned.clone(),
                            account_handle,
                            revision: account.revision,
                            action,
                            expires_at_ms,
                        },
                    );
                }
                Ok(Response::Planned {
                    action_id,
                    planned_hash: planned,
                    expires_at_ms,
                })
            }
            Request::Execute {
                account_handle,
                action_id,
                planned_hash,
                ..
            } => {
                if !valid_worker_action_id(&action_id) || !valid_planned_hash(&planned_hash) {
                    return Err(ConnectorError::new(ConnectorErrorCode::InvalidAction));
                }
                let now = now_ms();
                let pending = {
                    let mut state = self.pending.lock().unwrap();
                    prune_pending(&mut state, now);
                    match state.pending.remove(&action_id) {
                        Some(pending) => pending,
                        None => {
                            return Err(ConnectorError::new(
                                if state.tombstones.contains_key(&action_id) {
                                    ConnectorErrorCode::ReplayDenied
                                } else if state.expired.contains_key(&action_id) {
                                    ConnectorErrorCode::ActionExpired
                                } else {
                                    ConnectorErrorCode::ActionNotFound
                                },
                            ));
                        }
                    }
                };
                // Expired pending actions are removed on lookup and reported as
                // action_expired (plan prunes abandoned expired entries).
                if now >= pending.expires_at_ms {
                    return Err(ConnectorError::new(ConnectorErrorCode::ActionExpired));
                }
                if pending.account_handle != account_handle || pending.planned_hash != planned_hash
                {
                    return Err(ConnectorError::new(ConnectorErrorCode::ActionHashMismatch));
                }
                let vault = self.current_vault()?;
                let account = find_account(&vault, &account_handle)
                    .ok_or_else(|| ConnectorError::new(ConnectorErrorCode::AccountNotFound))?;
                if account.revision != pending.revision {
                    return Err(ConnectorError::new(ConnectorErrorCode::ActionHashMismatch));
                }
                {
                    let mut state = self.pending.lock().unwrap();
                    if state.tombstones.len() >= MAX_TOMBSTONES
                        && let Some(oldest) = state
                            .tombstones
                            .iter()
                            .min_by_key(|(_, expires)| **expires)
                            .map(|(id, _)| id.clone())
                    {
                        state.tombstones.remove(&oldest);
                    }
                    state
                        .tombstones
                        .insert(action_id.clone(), now.saturating_add(TOMBSTONE_TTL_MS));
                }
                let slots = self.backend.query_freebusy(account, &pending.action)?;
                if slots.len() > peergent_core::MAX_FREEBUSY_SLOTS {
                    return Err(ConnectorError::new(ConnectorErrorCode::ProviderBadResponse));
                }
                Ok(Response::Executed {
                    slots: slots
                        .into_iter()
                        .map(|slot: FreeBusySlot| WireSlot {
                            start_ms: slot.start_ms,
                            end_ms: slot.end_ms,
                            busy: slot.busy,
                        })
                        .collect(),
                })
            }
        }
    }
}

fn read_token_file(path: &Path) -> ConnectorResult<String> {
    #[cfg(not(unix))]
    {
        let _ = path;
        return Err(ConnectorError::new(ConnectorErrorCode::WorkerAuthFailed));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mut file = crate::vault::open_nofollow(path)
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::WorkerAuthFailed))?;
        let meta = file
            .metadata()
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::WorkerAuthFailed))?;
        if !meta.file_type().is_file()
            || meta.uid() != rustix::process::getuid().as_raw()
            || meta.mode() & 0o077 != 0
        {
            return Err(ConnectorError::new(ConnectorErrorCode::WorkerAuthFailed));
        }
        let mut bytes = Vec::new();
        file.by_ref()
            .take(128)
            .read_to_end(&mut bytes)
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::WorkerAuthFailed))?;
        if bytes.len() > 65 {
            return Err(ConnectorError::new(ConnectorErrorCode::WorkerAuthFailed));
        }
        if bytes.ends_with(b"\n") {
            bytes.pop();
        }
        let token = std::str::from_utf8(&bytes)
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::WorkerAuthFailed))?
            .to_string();
        if !valid_token_format(&token) {
            return Err(ConnectorError::new(ConnectorErrorCode::WorkerAuthFailed));
        }
        let _ = std::fs::remove_file(path);
        Ok(token)
    }
}

fn validate_run_dir(run_dir: &Path, socket_path: &Path) -> ConnectorResult<()> {
    #[cfg(not(unix))]
    {
        let _ = (run_dir, socket_path);
        return Err(ConnectorError::new(ConnectorErrorCode::Internal));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = std::fs::symlink_metadata(run_dir)
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::Internal))?;
        if !meta.file_type().is_dir()
            || meta.uid() != rustix::process::getuid().as_raw()
            || meta.permissions().mode() & 0o077 != 0
        {
            return Err(ConnectorError::new(ConnectorErrorCode::Internal));
        }
        if socket_path.parent() != Some(run_dir) {
            return Err(ConnectorError::new(ConnectorErrorCode::Internal));
        }
        Ok(())
    }
}

fn cleanup_run_dir(config: &WorkerConfig) {
    let _ = std::fs::remove_file(&config.socket_path);
    let _ = std::fs::remove_file(&config.token_file);
    let _ = std::fs::remove_dir(&config.run_dir);
}

#[cfg(unix)]
fn peer_allowed(stream: &std::os::unix::net::UnixStream) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsFd;
        match rustix::net::sockopt::socket_peercred(stream.as_fd()) {
            Ok(cred) => cred.uid.as_raw() == rustix::process::getuid().as_raw(),
            Err(_) => false,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = stream;
        true
    }
}

fn handle_connection(state: Arc<WorkerState>, mut stream: std::os::unix::net::UnixStream) {
    // Accepted sockets inherit O_NONBLOCK from the nonblocking listener on
    // macOS/BSD; clear it so read timeout (not WouldBlock) governs each frame.
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(WORKER_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(WORKER_IO_TIMEOUT));
    if !peer_allowed(&stream) {
        let _ = write_frame(
            &mut stream,
            &Response::Error {
                code: ConnectorErrorCode::WorkerAuthFailed,
            }
            .to_value(),
        );
        return;
    }
    let response = match read_frame(&mut stream).and_then(Request::from_value) {
        Ok(request) => state.handle_request(request),
        Err(err) => Response::Error { code: err.code() },
    };
    let _ = write_frame(&mut stream, &response.to_value());
}

pub(crate) fn default_backend() -> Arc<CalendarBackendRouter> {
    Arc::new(CalendarBackendRouter::default())
}

/// Run the worker until stdin lifeline EOF, idle timeout, or process kill.
pub fn run_worker(config: WorkerConfig) -> ConnectorResult<()> {
    run_worker_inner(config, default_backend(), None, true)
}

/// Testable worker entry with an injected calendar backend (no stdin lifeline).
pub fn run_worker_with_backend(
    config: WorkerConfig,
    backend: Arc<dyn CalendarBackend>,
) -> ConnectorResult<()> {
    run_worker_inner(config, backend, None, false)
}

/// Testable worker entry with an injected backend and cooperative stop flag.
pub fn run_worker_with_backend_until(
    config: WorkerConfig,
    backend: Arc<dyn CalendarBackend>,
    stop: Arc<AtomicBool>,
) -> ConnectorResult<()> {
    run_worker_inner(config, backend, Some(stop), false)
}

fn run_worker_inner(
    config: WorkerConfig,
    backend: Arc<dyn CalendarBackend>,
    provided_stop: Option<Arc<AtomicBool>>,
    stdin_lifeline: bool,
) -> ConnectorResult<()> {
    #[cfg(not(unix))]
    {
        let _ = (config, backend, provided_stop, stdin_lifeline);
        return Err(ConnectorError::new(ConnectorErrorCode::WorkerUnavailable));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        validate_run_dir(&config.run_dir, &config.socket_path)?;
        let token = read_token_file(&config.token_file)?;
        // Load/validate vault and passphrase at startup (fail fast closed).
        let passphrase = read_passphrase_file(&config.passphrase_file)?;
        let vault_bytes = read_vault_file_bytes(&config.vault_path)?;
        let _ = parse_vault(&vault_bytes, &passphrase)?;
        drop(passphrase);
        let listener = std::os::unix::net::UnixListener::bind(&config.socket_path)
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::WorkerUnavailable))?;
        std::fs::set_permissions(&config.socket_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::Internal))?;
        listener
            .set_nonblocking(true)
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::Internal))?;
        let state = Arc::new(WorkerState {
            config: config.clone(),
            token,
            backend,
            vault: Mutex::new(VaultCache {
                digest: None,
                passphrase_digest: None,
                vault: None,
            }),
            pending: Mutex::new(PendingState::default()),
        });
        let stop = provided_stop.unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
        let active = Arc::new(AtomicUsize::new(0));
        if stdin_lifeline {
            let stop = stop.clone();
            let config = config.clone();
            std::thread::spawn(move || {
                let mut stdin = std::io::stdin();
                let mut buf = [0u8; 64];
                loop {
                    match stdin.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
                cleanup_run_dir(&config);
                stop.store(true, Ordering::SeqCst);
                std::process::exit(0);
            });
        }
        let mut last_activity = std::time::Instant::now();
        loop {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            if last_activity.elapsed() >= WORKER_IDLE_TIMEOUT {
                break;
            }
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    last_activity = std::time::Instant::now();
                    if active.load(Ordering::SeqCst) >= MAX_CONCURRENT_CONNECTIONS {
                        let mut stream = stream;
                        let _ = stream.set_write_timeout(Some(WORKER_IO_TIMEOUT));
                        let _ = write_frame(
                            &mut stream,
                            &Response::Error {
                                code: ConnectorErrorCode::RateLimited,
                            }
                            .to_value(),
                        );
                        continue;
                    }
                    active.fetch_add(1, Ordering::SeqCst);
                    let state = state.clone();
                    let active = active.clone();
                    std::thread::spawn(move || {
                        handle_connection(state, stream);
                        active.fetch_sub(1, Ordering::SeqCst);
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(_) => break,
            }
        }
        cleanup_run_dir(&config);
        Ok(())
    }
}

/// Startup closed-code helper for the hidden CLI worker subcommand.
pub fn run_worker_cli(config: WorkerConfig) -> i32 {
    match run_worker(config) {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("{}", err.code_str());
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct PanicBackend;

    impl CalendarBackend for PanicBackend {
        fn query_freebusy(
            &self,
            _account: &crate::vault::VaultAccount,
            _action: &ConnectorAction,
        ) -> ConnectorResult<Vec<FreeBusySlot>> {
            panic!("backend must not be called");
        }
    }

    fn test_state() -> WorkerState {
        WorkerState {
            config: WorkerConfig {
                vault_path: PathBuf::from("/nonexistent/vault.v1"),
                passphrase_file: PathBuf::from("/nonexistent/passphrase"),
                socket_path: PathBuf::from("/nonexistent/s"),
                token_file: PathBuf::from("/nonexistent/t"),
                run_dir: PathBuf::from("/nonexistent"),
            },
            token: "a".repeat(64),
            backend: Arc::new(PanicBackend),
            vault: Mutex::new(VaultCache {
                digest: None,
                passphrase_digest: None,
                vault: None,
            }),
            pending: Mutex::new(PendingState::default()),
        }
    }

    #[test]
    fn expired_pending_action_reports_action_expired() {
        let state = test_state();
        let action_id = format!("act_{}", "0".repeat(32));
        let planned_hash = format!("sha256:{}", "0".repeat(64));
        let account_handle = format!("acct_{}", "0".repeat(32));
        state.pending.lock().unwrap().pending.insert(
            action_id.clone(),
            PendingAction {
                planned_hash: planned_hash.clone(),
                account_handle: account_handle.clone(),
                revision: 1,
                action: ConnectorAction::read(1_000, 2_000),
                expires_at_ms: 1,
            },
        );
        // An intervening plan prunes expired pending into the bounded expired
        // map; execute must still report action_expired, not action_not_found.
        prune_pending(&mut state.pending.lock().unwrap(), now_ms());
        assert_eq!(state.pending.lock().unwrap().pending.len(), 0);
        let result = state.dispatch(Request::Execute {
            token: String::new(),
            account_handle,
            action_id,
            planned_hash,
        });
        assert_eq!(
            result.unwrap_err().code(),
            ConnectorErrorCode::ActionExpired
        );
    }

    #[test]
    fn wrong_token_is_rejected_before_dispatch() {
        let state = test_state();
        let response = state.handle_request(Request::Ping {
            token: "b".repeat(64),
        });
        assert!(matches!(
            response,
            Response::Error {
                code: ConnectorErrorCode::WorkerAuthFailed
            }
        ));
    }
}
