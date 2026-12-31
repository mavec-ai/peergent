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
    stop::{ConnectorSwitchState, STOP_POLL_INTERVAL, StopGate, read_switch_state},
    vault::{
        VaultPlaintext, find_account, parse_vault, read_passphrase_file, read_vault_file_bytes,
        vault_account_count,
    },
};

#[cfg(test)]
type WorkerStartupHook = Box<dyn Fn(&WorkerConfig)>;

#[cfg(test)]
thread_local! {
    static WORKER_STARTUP_HOOK: std::cell::RefCell<Option<WorkerStartupHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn call_worker_startup_hook(config: &WorkerConfig) {
    WORKER_STARTUP_HOOK.with(|slot| {
        if let Some(hook) = slot.borrow().as_ref() {
            hook(config);
        }
    });
}

#[cfg(test)]
fn set_worker_startup_hook(hook: Option<WorkerStartupHook>) {
    WORKER_STARTUP_HOOK.with(|slot| *slot.borrow_mut() = hook);
}

#[cfg(test)]
type WorkerPostGateHook = Box<dyn Fn(&Path)>;

#[cfg(test)]
thread_local! {
    static WORKER_POST_GATE_HOOK: std::cell::RefCell<Option<WorkerPostGateHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn call_worker_post_gate_hook(vault_path: &Path) {
    WORKER_POST_GATE_HOOK.with(|slot| {
        if let Some(hook) = slot.borrow().as_ref() {
            hook(vault_path);
        }
    });
}

#[cfg(test)]
fn set_worker_post_gate_hook(hook: Option<WorkerPostGateHook>) {
    WORKER_POST_GATE_HOOK.with(|slot| *slot.borrow_mut() = hook);
}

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
    nonce: String,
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

    fn clear_stopped_state(&self) {
        self.clear_vault_cache();
        if let Ok(mut state) = self.pending.lock() {
            // Pending plans are invalidated; expired/tombstone replay maps stay.
            state.pending.clear();
        }
    }

    fn ensure_enabled(&self) -> ConnectorResult<String> {
        let result = (|| -> ConnectorResult<String> {
            let gate = StopGate::try_shared(&self.config.vault_path)?;
            gate.verify_path(&self.config.vault_path)?;
            match read_switch_state(&self.config.vault_path) {
                ConnectorSwitchState::Enabled { nonce, .. } => Ok(nonce),
                _ => Err(ConnectorError::new(ConnectorErrorCode::ActionUnavailable)),
            }
        })();
        if result.is_err() {
            self.clear_stopped_state();
        }
        result
    }

    fn check_enabled_nonce(&self, expected_nonce: &str) -> ConnectorResult<()> {
        let result = (|| -> ConnectorResult<()> {
            let gate = StopGate::try_shared(&self.config.vault_path)?;
            gate.verify_path(&self.config.vault_path)?;
            match read_switch_state(&self.config.vault_path) {
                ConnectorSwitchState::Enabled { nonce, .. } if nonce == expected_nonce => Ok(()),
                _ => Err(ConnectorError::new(ConnectorErrorCode::ActionUnavailable)),
            }
        })();
        if result.is_err() {
            self.clear_stopped_state();
        }
        result
    }

    fn poll_stop_state_once(&self) -> bool {
        let blocked = match StopGate::try_shared(&self.config.vault_path) {
            Ok(gate) => {
                let enabled = matches!(
                    read_switch_state(&self.config.vault_path),
                    ConnectorSwitchState::Enabled { .. }
                );
                drop(gate);
                !enabled
            }
            Err(_) => true,
        };
        if blocked {
            self.clear_stopped_state();
        }
        blocked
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
        let nonce = match self.ensure_enabled() {
            Ok(nonce) => nonce,
            Err(err) => {
                return Response::Error { code: err.code() };
            }
        };
        match self.dispatch_checked(request, &nonce) {
            Ok(response) => response,
            Err(err) => Response::Error { code: err.code() },
        }
    }

    #[cfg(test)]
    fn dispatch(&self, request: Request) -> ConnectorResult<Response> {
        let nonce = self.ensure_enabled()?;
        self.dispatch_checked(request, &nonce)
    }

    fn dispatch_checked(&self, request: Request, _entry_nonce: &str) -> ConnectorResult<Response> {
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
                // Post-plan recheck under a fresh shared gate; no pending row is
                // inserted while stopped, and the current switch nonce is bound.
                let post_nonce = self.ensure_enabled()?;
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
                            nonce: post_nonce,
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
                // Pre-backend gate: lock + Enabled + exact plan switch nonce.
                // The shared gate is dropped before backend egress (KDF/network
                // never runs under any stop lock).
                self.check_enabled_nonce(&pending.nonce)?;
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
                let backend_result = self.backend.query_freebusy(account, &pending.action);
                // Post-backend gate for BOTH Ok and Err: verify lock inode,
                // Enabled, and the plan nonce; validate slot size inside gate.
                let post = (|| -> ConnectorResult<Response> {
                    let gate = StopGate::try_shared(&self.config.vault_path)?;
                    #[cfg(test)]
                    call_worker_post_gate_hook(&self.config.vault_path);
                    gate.verify_path(&self.config.vault_path)?;
                    match read_switch_state(&self.config.vault_path) {
                        ConnectorSwitchState::Enabled { nonce, .. } if nonce == pending.nonce => {
                            match backend_result {
                                Ok(slots) => {
                                    if slots.len() > peergent_core::MAX_FREEBUSY_SLOTS {
                                        return Err(ConnectorError::new(
                                            ConnectorErrorCode::ProviderBadResponse,
                                        ));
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
                                Err(err) => Err(err),
                            }
                        }
                        _ => Err(ConnectorError::new(ConnectorErrorCode::ActionUnavailable)),
                    }
                })();
                if matches!(&post, Err(err) if err.code() == ConnectorErrorCode::ActionUnavailable)
                {
                    self.clear_stopped_state();
                }
                post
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
        // Startup precheck: shared gate + healthy lock + Enabled only; the gate
        // is dropped before vault KDF so Argon2id never runs under a stop lock.
        let startup_precheck = (|| -> ConnectorResult<()> {
            let gate = StopGate::try_shared(&config.vault_path)?;
            gate.verify_path(&config.vault_path)?;
            if matches!(
                read_switch_state(&config.vault_path),
                ConnectorSwitchState::Enabled { .. }
            ) {
                Ok(())
            } else {
                Err(ConnectorError::new(ConnectorErrorCode::ActionUnavailable))
            }
        })();
        if startup_precheck.is_err() {
            cleanup_run_dir(&config);
            return Err(ConnectorError::new(ConnectorErrorCode::ActionUnavailable));
        }
        // Load/validate vault and passphrase at startup (fail fast closed);
        // no stop lock is held during decrypt.
        let passphrase = read_passphrase_file(&config.passphrase_file)?;
        let vault_bytes = read_vault_file_bytes(&config.vault_path)?;
        let _ = parse_vault(&vault_bytes, &passphrase)?;
        drop(passphrase);
        #[cfg(test)]
        call_worker_startup_hook(&config);
        // Reacquire shared gate, recheck state + lock inode, and bind the
        // socket while holding it (short, no KDF/network).
        let startup_gate = match StopGate::try_shared(&config.vault_path) {
            Ok(gate) => gate,
            Err(_) => {
                cleanup_run_dir(&config);
                return Err(ConnectorError::new(ConnectorErrorCode::ActionUnavailable));
            }
        };
        if startup_gate.verify_path(&config.vault_path).is_err()
            || !matches!(
                read_switch_state(&config.vault_path),
                ConnectorSwitchState::Enabled { .. }
            )
        {
            drop(startup_gate);
            cleanup_run_dir(&config);
            return Err(ConnectorError::new(ConnectorErrorCode::ActionUnavailable));
        }
        let listener = match std::os::unix::net::UnixListener::bind(&config.socket_path) {
            Ok(listener) => listener,
            Err(_) => {
                drop(startup_gate);
                cleanup_run_dir(&config);
                return Err(ConnectorError::new(ConnectorErrorCode::WorkerUnavailable));
            }
        };
        if std::fs::set_permissions(&config.socket_path, std::fs::Permissions::from_mode(0o600))
            .is_err()
        {
            drop(startup_gate);
            cleanup_run_dir(&config);
            return Err(ConnectorError::new(ConnectorErrorCode::Internal));
        }
        if listener.set_nonblocking(true).is_err() {
            drop(startup_gate);
            cleanup_run_dir(&config);
            return Err(ConnectorError::new(ConnectorErrorCode::Internal));
        }
        drop(startup_gate);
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
        let mut last_stop_poll = std::time::Instant::now();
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
                    if last_stop_poll.elapsed() >= STOP_POLL_INTERVAL {
                        let _ = state.poll_stop_state_once();
                        last_stop_poll = std::time::Instant::now();
                    }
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
    use crate::{
        stop::{ConnectorSwitchState, read_switch_state, switch_state_path, write_switch_state},
        vault::{CALENDAR_HTTP_KIND, link_account},
    };
    use std::sync::mpsc;
    use std::time::Instant;
    use tempfile::TempDir;

    const PASS: &str = "connector vault passphrase 123";
    const TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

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

    struct ScriptedBackend {
        calls: AtomicUsize,
        result: Mutex<Option<ConnectorResult<Vec<FreeBusySlot>>>>,
        started: Mutex<Option<mpsc::Sender<()>>>,
        release: Mutex<Option<mpsc::Receiver<()>>>,
        on_call: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl ScriptedBackend {
        fn immediate(result: ConnectorResult<Vec<FreeBusySlot>>) -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
                result: Mutex::new(Some(result)),
                started: Mutex::new(None),
                release: Mutex::new(None),
                on_call: Mutex::new(None),
            })
        }

        fn blocking(
            result: ConnectorResult<Vec<FreeBusySlot>>,
        ) -> (Arc<Self>, mpsc::Receiver<()>, mpsc::Sender<()>) {
            let (started_tx, started_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            (
                Arc::new(Self {
                    calls: AtomicUsize::new(0),
                    result: Mutex::new(Some(result)),
                    started: Mutex::new(Some(started_tx)),
                    release: Mutex::new(Some(release_rx)),
                    on_call: Mutex::new(None),
                }),
                started_rx,
                release_tx,
            )
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl CalendarBackend for ScriptedBackend {
        fn query_freebusy(
            &self,
            _account: &crate::vault::VaultAccount,
            _action: &ConnectorAction,
        ) -> ConnectorResult<Vec<FreeBusySlot>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some(hook) = self.on_call.lock().unwrap().take() {
                hook();
            }
            if let Some(tx) = self.started.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.release.lock().unwrap().take() {
                let _ = rx.recv();
            }
            self.result
                .lock()
                .unwrap()
                .take()
                .expect("backend called more than once")
        }
    }

    struct Fixture {
        _dir: TempDir,
        vault: PathBuf,
        passphrase_file: PathBuf,
        account_handle: String,
        state: Arc<WorkerState>,
    }

    impl Fixture {
        fn new(backend: Arc<dyn CalendarBackend>) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let connectors = dir.path().join("connectors");
            std::fs::create_dir(&connectors).unwrap();
            std::fs::set_permissions(
                &connectors,
                std::os::unix::fs::PermissionsExt::from_mode(0o700),
            )
            .unwrap();
            let vault = crate::vault::vault_path(dir.path());
            let passphrase_file = connectors.join("passphrase");
            std::fs::write(&passphrase_file, format!("{PASS}\n")).unwrap();
            std::fs::set_permissions(
                &passphrase_file,
                std::os::unix::fs::PermissionsExt::from_mode(0o600),
            )
            .unwrap();
            let meta = link_account(
                &vault,
                PASS,
                CALENDAR_HTTP_KIND,
                "Work",
                "https://calendar.example.com/freebusy",
                "secret-token-123",
                100,
            )
            .unwrap();
            let state = Arc::new(WorkerState {
                config: WorkerConfig {
                    vault_path: vault.clone(),
                    passphrase_file: passphrase_file.clone(),
                    socket_path: dir.path().join("run").join("s"),
                    token_file: dir.path().join("run").join("t"),
                    run_dir: dir.path().join("run"),
                },
                token: TOKEN.to_string(),
                backend,
                vault: Mutex::new(VaultCache {
                    digest: None,
                    passphrase_digest: None,
                    vault: None,
                }),
                pending: Mutex::new(PendingState::default()),
            });
            Self {
                _dir: dir,
                vault,
                passphrase_file,
                account_handle: meta.account_handle,
                state,
            }
        }

        fn ping(&self) -> Response {
            self.state.handle_request(Request::Ping {
                token: TOKEN.to_string(),
            })
        }

        fn plan(&self) -> Response {
            self.state.handle_request(Request::Plan {
                token: TOKEN.to_string(),
                account_handle: self.account_handle.clone(),
                action: ConnectorAction::read(1_000, 2_000),
            })
        }

        fn execute(&self, action_id: &str, planned_hash: &str) -> Response {
            self.state.handle_request(Request::Execute {
                token: TOKEN.to_string(),
                account_handle: self.account_handle.clone(),
                action_id: action_id.to_string(),
                planned_hash: planned_hash.to_string(),
            })
        }

        fn planned(&self) -> (String, String) {
            match self.plan() {
                Response::Planned {
                    action_id,
                    planned_hash,
                    ..
                } => (action_id, planned_hash),
                other => panic!("expected planned, got {other:?}"),
            }
        }

        fn worker_config(&self, run_dir: &Path) -> WorkerConfig {
            let token_file = run_dir.join("t");
            std::fs::write(&token_file, TOKEN).unwrap();
            std::fs::set_permissions(
                &token_file,
                std::os::unix::fs::PermissionsExt::from_mode(0o600),
            )
            .unwrap();
            WorkerConfig {
                vault_path: self.vault.clone(),
                passphrase_file: self.passphrase_file.clone(),
                socket_path: run_dir.join("s"),
                token_file,
                run_dir: run_dir.to_path_buf(),
            }
        }

        fn make_run_dir(&self) -> PathBuf {
            let run_dir = self._dir.path().join("run");
            std::fs::create_dir(&run_dir).unwrap();
            std::fs::set_permissions(
                &run_dir,
                std::os::unix::fs::PermissionsExt::from_mode(0o700),
            )
            .unwrap();
            run_dir
        }
    }

    fn expect_error(response: Response, code: ConnectorErrorCode) {
        match response {
            Response::Error { code: actual } => assert_eq!(actual, code),
            other => panic!("expected error {code:?}, got {other:?}"),
        }
    }

    fn one_slot() -> Vec<FreeBusySlot> {
        vec![FreeBusySlot {
            start_ms: 1_000,
            end_ms: 1_500,
            busy: true,
        }]
    }

    #[test]
    fn expired_pending_action_reports_action_expired() {
        let fixture = Fixture::new(Arc::new(PanicBackend));
        let action_id = format!("act_{}", "0".repeat(32));
        let planned_hash = format!("sha256:{}", "0".repeat(64));
        fixture.state.pending.lock().unwrap().pending.insert(
            action_id.clone(),
            PendingAction {
                planned_hash: planned_hash.clone(),
                account_handle: fixture.account_handle.clone(),
                revision: 1,
                action: ConnectorAction::read(1_000, 2_000),
                expires_at_ms: 1,
                nonce: String::new(),
            },
        );
        prune_pending(&mut fixture.state.pending.lock().unwrap(), now_ms());
        assert_eq!(fixture.state.pending.lock().unwrap().pending.len(), 0);
        let result = fixture.state.dispatch(Request::Execute {
            token: String::new(),
            account_handle: fixture.account_handle.clone(),
            action_id,
            planned_hash,
        });
        assert_eq!(
            result.unwrap_err().code(),
            ConnectorErrorCode::ActionExpired
        );
    }

    #[test]
    fn wrong_token_is_rejected_before_stop_check() {
        let fixture = Fixture::new(Arc::new(PanicBackend));
        write_switch_state(&fixture.vault, false, 200).unwrap();
        let response = fixture.state.handle_request(Request::Ping {
            token: "b".repeat(64),
        });
        expect_error(response, ConnectorErrorCode::WorkerAuthFailed);
    }

    #[test]
    fn disabled_worker_blocks_ping_plan_execute_and_clears_cache_pending() {
        let fixture = Fixture::new(Arc::new(PanicBackend));
        assert!(matches!(fixture.ping(), Response::Pong { accounts: 1, .. }));
        let (_action_id, _planned_hash) = fixture.planned();
        assert_eq!(fixture.state.pending.lock().unwrap().pending.len(), 1);
        write_switch_state(&fixture.vault, false, 200).unwrap();
        expect_error(fixture.ping(), ConnectorErrorCode::ActionUnavailable);
        assert!(fixture.state.vault.lock().unwrap().vault.is_none());
        assert!(fixture.state.pending.lock().unwrap().pending.is_empty());
        expect_error(fixture.plan(), ConnectorErrorCode::ActionUnavailable);
        expect_error(
            fixture.execute(
                &format!("act_{}", "0".repeat(32)),
                &format!("sha256:{}", "0".repeat(64)),
            ),
            ConnectorErrorCode::ActionUnavailable,
        );
    }

    #[test]
    fn plan_disable_enable_nonce_invalidates_pending_before_backend() {
        let fixture = Fixture::new(Arc::new(PanicBackend));
        let (action_id, planned_hash) = fixture.planned();
        write_switch_state(&fixture.vault, false, 200).unwrap();
        write_switch_state(&fixture.vault, true, 201).unwrap();
        expect_error(
            fixture.execute(&action_id, &planned_hash),
            ConnectorErrorCode::ActionUnavailable,
        );
        assert!(fixture.state.pending.lock().unwrap().pending.is_empty());
    }

    #[test]
    fn plan_revoke_vault_execute_account_not_found_without_backend_and_ping_count() {
        let fixture = Fixture::new(Arc::new(PanicBackend));
        let (action_id, planned_hash) = fixture.planned();
        assert!(
            crate::vault::revoke_account(&fixture.vault, PASS, &fixture.account_handle).unwrap()
        );
        expect_error(
            fixture.execute(&action_id, &planned_hash),
            ConnectorErrorCode::AccountNotFound,
        );
        match fixture.ping() {
            Response::Pong { accounts, .. } => assert_eq!(accounts, 0),
            other => panic!("expected pong, got {other:?}"),
        }
    }

    #[test]
    fn slow_backend_ok_stopped_post_gate_discards_slots_and_replay_denied_after_enable() {
        let (backend, started_rx, release_tx) = ScriptedBackend::blocking(Ok(one_slot()));
        let fixture = Fixture::new(backend.clone());
        let (action_id, planned_hash) = fixture.planned();
        let state = Arc::clone(&fixture.state);
        let account_handle = fixture.account_handle.clone();
        let action_id_thread = action_id.clone();
        let planned_hash_thread = planned_hash.clone();
        let handle = std::thread::spawn(move || {
            state.handle_request(Request::Execute {
                token: TOKEN.to_string(),
                account_handle,
                action_id: action_id_thread,
                planned_hash: planned_hash_thread,
            })
        });
        started_rx.recv().unwrap();
        write_switch_state(&fixture.vault, false, 300).unwrap();
        release_tx.send(()).unwrap();
        expect_error(
            handle.join().unwrap(),
            ConnectorErrorCode::ActionUnavailable,
        );
        assert_eq!(backend.calls(), 1);
        assert!(fixture.state.vault.lock().unwrap().vault.is_none());
        write_switch_state(&fixture.vault, true, 301).unwrap();
        // Tombstone remains: replay after enable is denied without backend.
        expect_error(
            fixture.execute(&action_id, &planned_hash),
            ConnectorErrorCode::ReplayDenied,
        );
        assert_eq!(backend.calls(), 1);
    }

    #[test]
    fn slow_backend_err_stopped_post_gate_returns_action_unavailable() {
        let (backend, started_rx, release_tx) = ScriptedBackend::blocking(Err(
            ConnectorError::new(ConnectorErrorCode::ProviderUnreachable),
        ));
        let fixture = Fixture::new(backend.clone());
        let (action_id, planned_hash) = fixture.planned();
        let state = Arc::clone(&fixture.state);
        let account_handle = fixture.account_handle.clone();
        let handle = std::thread::spawn(move || {
            state.handle_request(Request::Execute {
                token: TOKEN.to_string(),
                account_handle,
                action_id,
                planned_hash,
            })
        });
        started_rx.recv().unwrap();
        write_switch_state(&fixture.vault, false, 300).unwrap();
        release_tx.send(()).unwrap();
        expect_error(
            handle.join().unwrap(),
            ConnectorErrorCode::ActionUnavailable,
        );
        assert_eq!(backend.calls(), 1);
    }

    #[test]
    fn lock_missing_or_replaced_after_backend_returns_action_unavailable_no_slots() {
        // Pre-backend lock missing: top/pre checks fail and backend is not called.
        let fixture = Fixture::new(Arc::new(PanicBackend));
        let (action_id, planned_hash) = fixture.planned();
        let lock = crate::stop::lock_path_for_vault(&fixture.vault);
        std::fs::remove_file(&lock).unwrap();
        expect_error(
            fixture.execute(&action_id, &planned_hash),
            ConnectorErrorCode::ActionUnavailable,
        );

        // Lock removed while backend runs: post gate acquisition fails and Ok
        // slots are discarded (no Executed response).
        let backend = ScriptedBackend::immediate(Ok(one_slot()));
        let fixture = Fixture::new(backend.clone());
        let lock_for_backend = crate::stop::lock_path_for_vault(&fixture.vault);
        *backend.on_call.lock().unwrap() = Some(Box::new(move || {
            let _ = std::fs::remove_file(&lock_for_backend);
        }));
        let (action_id, planned_hash) = fixture.planned();
        expect_error(
            fixture.execute(&action_id, &planned_hash),
            ConnectorErrorCode::ActionUnavailable,
        );
        assert_eq!(backend.calls(), 1);

        // Lock inode replaced after the post gate was acquired: verify_path
        // fails and Ok slots are discarded.
        let fixture = Fixture::new(ScriptedBackend::immediate(Ok(one_slot())));
        let (action_id, planned_hash) = fixture.planned();
        let lock_path = crate::stop::lock_path_for_vault(&fixture.vault);
        set_worker_post_gate_hook(Some(Box::new(move |vault_path| {
            let lock_path = crate::stop::lock_path_for_vault(vault_path);
            let tmp = lock_path.with_file_name("replacement-lock");
            std::fs::write(&tmp, b"").unwrap();
            std::fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(0o600))
                .unwrap();
            std::fs::rename(&tmp, &lock_path).unwrap();
        })));
        expect_error(
            fixture.execute(&action_id, &planned_hash),
            ConnectorErrorCode::ActionUnavailable,
        );
        set_worker_post_gate_hook(None);
        assert!(lock_path.exists());
    }

    #[test]
    fn oversized_slots_rejected() {
        let slots: Vec<FreeBusySlot> = (0..(peergent_core::MAX_FREEBUSY_SLOTS + 2))
            .map(|i| FreeBusySlot {
                start_ms: i as u64,
                end_ms: i as u64 + 1,
                busy: true,
            })
            .collect();
        let fixture = Fixture::new(ScriptedBackend::immediate(Ok(slots)));
        let (action_id, planned_hash) = fixture.planned();
        expect_error(
            fixture.execute(&action_id, &planned_hash),
            ConnectorErrorCode::ProviderBadResponse,
        );
    }

    #[test]
    fn startup_disabled_and_race_hook_cleanup_run_dir_without_socket() {
        // Disabled before startup.
        let fixture = Fixture::new(Arc::new(PanicBackend));
        write_switch_state(&fixture.vault, false, 400).unwrap();
        let run_dir = fixture.make_run_dir();
        let config = fixture.worker_config(&run_dir);
        let err = run_worker_with_backend_until(
            config,
            Arc::new(PanicBackend),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap_err();
        assert_eq!(err.code(), ConnectorErrorCode::ActionUnavailable);
        assert!(!run_dir.exists());
        assert!(!run_dir.join("s").exists());

        // Enable then race: disable at cfg(test) hook after decrypt/before reacquire.
        write_switch_state(&fixture.vault, true, 401).unwrap();
        let run_dir = fixture.make_run_dir();
        let config = fixture.worker_config(&run_dir);
        let vault_hook = fixture.vault.clone();
        set_worker_startup_hook(Some(Box::new(move |_| {
            write_switch_state(&vault_hook, false, 402).unwrap();
        })));
        let err = run_worker_with_backend_until(
            config,
            Arc::new(PanicBackend),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap_err();
        set_worker_startup_hook(None);
        assert_eq!(err.code(), ConnectorErrorCode::ActionUnavailable);
        assert!(!run_dir.exists());
        assert!(!run_dir.join("s").exists());
    }

    #[test]
    fn idle_poll_clears_stopped_state_and_keeps_worker_alive() {
        let fixture = Fixture::new(Arc::new(PanicBackend));
        assert!(matches!(fixture.ping(), Response::Pong { .. }));
        let (_a, _h) = fixture.planned();
        write_switch_state(&fixture.vault, false, 500).unwrap();
        let started = Instant::now();
        assert!(fixture.state.poll_stop_state_once());
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(fixture.state.vault.lock().unwrap().vault.is_none());
        assert!(fixture.state.pending.lock().unwrap().pending.is_empty());
        // Poll while enabled leaves state intact.
        write_switch_state(&fixture.vault, true, 501).unwrap();
        assert!(matches!(fixture.ping(), Response::Pong { .. }));
        assert!(!fixture.state.poll_stop_state_once());
        let _ = (
            fixture.passphrase_file,
            switch_state_path(&fixture.vault),
            read_switch_state(&fixture.vault),
            ConnectorSwitchState::Uninitialized,
        );
    }
}
