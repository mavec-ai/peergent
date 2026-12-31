//! Daemon-side connector client: lazy worker spawn, lifeline, readiness, and
//! typed plan/execute/ping requests over the authenticated Unix socket.

use std::{
    fmt,
    io::Read as _,
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::Mutex,
    time::{Duration, Instant},
};

use peergent_core::{ConnectorAction, is_valid_account_handle};
use peergent_llm::FreeBusySlot;

use crate::{
    error::{ConnectorError, ConnectorErrorCode, ConnectorResult},
    protocol::{
        Request, Response, read_frame, valid_planned_hash, valid_worker_action_id, write_frame,
    },
    vault::{VAULT_DIR_NAME, VAULT_FILE_NAME},
};

pub const DEFAULT_CLIENT_TIMEOUT: Duration = Duration::from_secs(12);
pub const MIN_CLIENT_TIMEOUT_SECS: u64 = 10;
pub const MAX_CLIENT_TIMEOUT_SECS: u64 = 60;
const SPAWN_READINESS_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct WorkerCalendarConfig {
    pub executable: PathBuf,
    pub vault_path: PathBuf,
    pub passphrase_file: PathBuf,
    pub timeout: Duration,
}

impl WorkerCalendarConfig {
    pub fn for_data_dir(
        data_dir: &Path,
        executable: PathBuf,
        passphrase_file: PathBuf,
        timeout_secs: u64,
    ) -> Self {
        Self {
            executable,
            vault_path: data_dir.join(VAULT_DIR_NAME).join(VAULT_FILE_NAME),
            passphrase_file,
            timeout: Duration::from_secs(
                timeout_secs.clamp(MIN_CLIENT_TIMEOUT_SECS, MAX_CLIENT_TIMEOUT_SECS),
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedConnectorAction {
    pub worker_action_id: String,
    pub planned_hash: String,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkerPing {
    pub version: u8,
    pub accounts: usize,
}

pub trait ConnectorActionClient: Send + Sync {
    fn ping(&self) -> ConnectorResult<WorkerPing>;
    fn plan(
        &self,
        account_handle: &str,
        action: &ConnectorAction,
    ) -> ConnectorResult<PlannedConnectorAction>;
    fn execute(
        &self,
        account_handle: &str,
        planned: &PlannedConnectorAction,
    ) -> ConnectorResult<Vec<FreeBusySlot>>;
}

struct WorkerChild {
    child: Child,
    _lifeline: ChildStdin,
    run_dir: PathBuf,
    socket_path: PathBuf,
    token: String,
}

impl Drop for WorkerChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.socket_path);
        let _ = std::fs::remove_file(self.run_dir.join("t"));
        let _ = std::fs::remove_dir(&self.run_dir);
    }
}

impl WorkerChild {
    fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
}

pub struct WorkerCalendar {
    config: WorkerCalendarConfig,
    child: Mutex<Option<WorkerChild>>,
}

impl fmt::Debug for WorkerCalendar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkerCalendar")
            .field("vault_path", &self.config.vault_path)
            .field("passphrase_file", &self.config.passphrase_file)
            .field("timeout", &self.config.timeout)
            .finish()
    }
}

fn random_hex(n: usize) -> String {
    use rand::{RngCore, rngs::OsRng};
    let mut bytes = vec![0u8; n];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn validate_executable(executable: &Path) -> ConnectorResult<PathBuf> {
    #[cfg(not(unix))]
    {
        let _ = executable;
        return Err(ConnectorError::new(ConnectorErrorCode::WorkerUnavailable));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let canonical = std::fs::canonicalize(executable)
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::WorkerUnavailable))?;
        let meta = std::fs::symlink_metadata(&canonical)
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::WorkerUnavailable))?;
        let mode = meta.permissions().mode();
        if !meta.file_type().is_file() || mode & 0o111 == 0 || mode & 0o6000 != 0 {
            return Err(ConnectorError::new(ConnectorErrorCode::WorkerUnavailable));
        }
        Ok(canonical)
    }
}

fn ensure_connector_dir(dir: &Path) -> ConnectorResult<()> {
    #[cfg(not(unix))]
    {
        let _ = dir;
        return Err(ConnectorError::new(ConnectorErrorCode::WorkerUnavailable));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if !meta.file_type().is_dir()
                    || meta.uid() != rustix::process::getuid().as_raw()
                    || meta.permissions().mode() & 0o077 != 0
                {
                    return Err(ConnectorError::new(ConnectorErrorCode::VaultCorrupt));
                }
                Ok(())
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if let Some(parent) = dir.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(dir)
                    .map_err(|_| ConnectorError::new(ConnectorErrorCode::VaultCorrupt))?;
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                    .map_err(|_| ConnectorError::new(ConnectorErrorCode::VaultCorrupt))?;
                Ok(())
            }
            Err(_) => Err(ConnectorError::new(ConnectorErrorCode::VaultCorrupt)),
        }
    }
}

fn create_run_dir(connector_dir: &Path) -> ConnectorResult<PathBuf> {
    #[cfg(not(unix))]
    {
        let _ = connector_dir;
        return Err(ConnectorError::new(ConnectorErrorCode::WorkerUnavailable));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        ensure_connector_dir(connector_dir)?;
        sweep_stale_run_dirs(connector_dir);
        let candidate = connector_dir.join(format!("r-{}-{}", std::process::id(), random_hex(4)));
        let socket_candidate = candidate.join("s");
        let run_dir = if socket_candidate.as_os_str().len() <= 100 {
            candidate
        } else {
            std::env::temp_dir().join(format!("pgc-{}", random_hex(4)))
        };
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&run_dir)
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::WorkerUnavailable))?;
        std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::WorkerUnavailable))?;
        Ok(run_dir)
    }
}

#[cfg(unix)]
fn sweep_stale_run_dirs(connector_dir: &Path) {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let Ok(entries) = std::fs::read_dir(connector_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(rest) = name.strip_prefix("r-") else {
            continue;
        };
        let Some(pid_text) = rest.split('-').next() else {
            continue;
        };
        let Ok(pid) = pid_text.parse::<i32>() else {
            continue;
        };
        if pid == std::process::id() as i32 {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_dir()
            || meta.uid() != rustix::process::getuid().as_raw()
            || meta.permissions().mode() & 0o077 != 0
        {
            continue;
        }
        let dead = match rustix::process::Pid::from_raw(pid) {
            // Only ESRCH means no such process; EPERM means alive but not ours.
            Some(pid) => matches!(
                rustix::process::test_kill_process(pid),
                Err(errno) if errno == rustix::io::Errno::SRCH
            ),
            None => false,
        };
        if dead {
            let _ = std::fs::remove_file(path.join("s"));
            let _ = std::fs::remove_file(path.join("t"));
            let _ = std::fs::remove_dir(&path);
        }
    }
}

fn write_token_file(path: &Path, token: &str) -> ConnectorResult<()> {
    #[cfg(not(unix))]
    {
        let _ = (path, token);
        return Err(ConnectorError::new(ConnectorErrorCode::WorkerUnavailable));
    }
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::WorkerUnavailable))?;
        file.write_all(token.as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::WorkerUnavailable))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::WorkerUnavailable))?;
        Ok(())
    }
}

fn parse_worker_exit_code(child: &mut Child) -> Option<ConnectorErrorCode> {
    let mut stderr = child.stderr.take()?;
    let mut bytes = Vec::new();
    let _ = stderr.by_ref().take(256).read_to_end(&mut bytes);
    let text = String::from_utf8_lossy(&bytes);
    text.lines()
        .next()
        .map(str::trim)
        .and_then(ConnectorErrorCode::parse)
}

impl WorkerCalendar {
    pub fn new(config: WorkerCalendarConfig) -> Self {
        Self {
            config,
            child: Mutex::new(None),
        }
    }

    fn ensure_child(&self) -> ConnectorResult<(PathBuf, String)> {
        let mut guard = self
            .child
            .lock()
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::WorkerUnavailable))?;
        if let Some(child) = guard.as_mut() {
            if child.is_alive() {
                return Ok((child.socket_path.clone(), child.token.clone()));
            }
            *guard = None;
        }
        let executable = validate_executable(&self.config.executable)?;
        let connector_dir = self
            .config
            .vault_path
            .parent()
            .ok_or_else(|| ConnectorError::new(ConnectorErrorCode::WorkerUnavailable))?;
        let run_dir = create_run_dir(connector_dir)?;
        let socket_path = run_dir.join("s");
        let token_file = run_dir.join("t");
        let token = random_hex(32);
        if let Err(err) = write_token_file(&token_file, &token) {
            let _ = std::fs::remove_dir(&run_dir);
            return Err(err);
        }
        let mut command = Command::new(&executable);
        command
            .arg("connector-worker")
            .arg("--vault")
            .arg(&self.config.vault_path)
            .arg("--passphrase-file")
            .arg(&self.config.passphrase_file)
            .arg("--socket")
            .arg(&socket_path)
            .arg("--token-file")
            .arg(&token_file)
            .arg("--run-dir")
            .arg(&run_dir)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(_) => {
                let _ = std::fs::remove_file(&token_file);
                let _ = std::fs::remove_dir(&run_dir);
                return Err(ConnectorError::new(ConnectorErrorCode::WorkerUnavailable));
            }
        };
        let Some(lifeline) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_file(&token_file);
            let _ = std::fs::remove_dir(&run_dir);
            return Err(ConnectorError::new(ConnectorErrorCode::WorkerUnavailable));
        };
        let deadline = Instant::now() + SPAWN_READINESS_TIMEOUT;
        loop {
            if let Ok(Some(_)) = child.try_wait() {
                let code =
                    parse_worker_exit_code(&mut child).unwrap_or(ConnectorErrorCode::WorkerCrashed);
                let _ = std::fs::remove_file(&socket_path);
                let _ = std::fs::remove_file(&token_file);
                let _ = std::fs::remove_dir(&run_dir);
                return Err(ConnectorError::new(code));
            }
            if let Ok(stream) = std::os::unix::net::UnixStream::connect(&socket_path) {
                drop(stream);
                *guard = Some(WorkerChild {
                    child,
                    _lifeline: lifeline,
                    run_dir,
                    socket_path: socket_path.clone(),
                    token: token.clone(),
                });
                return Ok((socket_path, token));
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                let _ = std::fs::remove_file(&socket_path);
                let _ = std::fs::remove_file(&token_file);
                let _ = std::fs::remove_dir(&run_dir);
                return Err(ConnectorError::new(ConnectorErrorCode::WorkerUnavailable));
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    fn reset_dead_child(&self) {
        if let Ok(mut guard) = self.child.lock()
            && let Some(child) = guard.as_mut()
            && !child.is_alive()
        {
            *guard = None;
        }
    }

    fn request(&self, request: Request) -> ConnectorResult<Response> {
        let (socket_path, token) = self.ensure_child()?;
        let mut stream = std::os::unix::net::UnixStream::connect(&socket_path).map_err(|_| {
            self.reset_dead_child();
            ConnectorError::new(ConnectorErrorCode::WorkerUnavailable)
        })?;
        stream
            .set_read_timeout(Some(self.config.timeout))
            .and_then(|_| stream.set_write_timeout(Some(self.config.timeout)))
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::WorkerUnavailable))?;
        let request = match request {
            Request::Ping { .. } => Request::Ping { token },
            Request::Plan {
                account_handle,
                action,
                ..
            } => Request::Plan {
                token,
                account_handle,
                action,
            },
            Request::Execute {
                account_handle,
                action_id,
                planned_hash,
                ..
            } => Request::Execute {
                token,
                account_handle,
                action_id,
                planned_hash,
            },
        };
        write_frame(&mut stream, &request.to_value()).inspect_err(|_| {
            self.reset_dead_child();
        })?;
        let value = read_frame(&mut stream).map_err(|err| {
            self.reset_dead_child();
            if matches!(err.code(), ConnectorErrorCode::WorkerProtocolError) {
                ConnectorError::new(ConnectorErrorCode::WorkerUnavailable)
            } else {
                err
            }
        })?;
        match Response::from_value(value)? {
            Response::Error { code } => Err(ConnectorError::new(code)),
            response => Ok(response),
        }
    }
}

impl ConnectorActionClient for WorkerCalendar {
    fn ping(&self) -> ConnectorResult<WorkerPing> {
        match self.request(Request::Ping {
            token: String::new(),
        })? {
            Response::Pong { version, accounts } => Ok(WorkerPing { version, accounts }),
            _ => Err(ConnectorError::new(ConnectorErrorCode::WorkerProtocolError)),
        }
    }

    fn plan(
        &self,
        account_handle: &str,
        action: &ConnectorAction,
    ) -> ConnectorResult<PlannedConnectorAction> {
        if !is_valid_account_handle(account_handle) {
            return Err(ConnectorError::new(ConnectorErrorCode::InvalidAction));
        }
        action
            .validate()
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::InvalidAction))?;
        match self.request(Request::Plan {
            token: String::new(),
            account_handle: account_handle.to_string(),
            action: action.clone(),
        })? {
            Response::Planned {
                action_id,
                planned_hash,
                expires_at_ms,
            } => {
                if !valid_worker_action_id(&action_id) || !valid_planned_hash(&planned_hash) {
                    return Err(ConnectorError::new(ConnectorErrorCode::WorkerProtocolError));
                }
                Ok(PlannedConnectorAction {
                    worker_action_id: action_id,
                    planned_hash,
                    expires_at_ms,
                })
            }
            _ => Err(ConnectorError::new(ConnectorErrorCode::WorkerProtocolError)),
        }
    }

    fn execute(
        &self,
        account_handle: &str,
        planned: &PlannedConnectorAction,
    ) -> ConnectorResult<Vec<FreeBusySlot>> {
        if !is_valid_account_handle(account_handle) {
            return Err(ConnectorError::new(ConnectorErrorCode::InvalidAction));
        }
        match self.request(Request::Execute {
            token: String::new(),
            account_handle: account_handle.to_string(),
            action_id: planned.worker_action_id.clone(),
            planned_hash: planned.planned_hash.clone(),
        })? {
            Response::Executed { slots } => Ok(slots
                .into_iter()
                .map(|slot| FreeBusySlot {
                    start_ms: slot.start_ms,
                    end_ms: slot.end_ms,
                    busy: slot.busy,
                })
                .collect()),
            _ => Err(ConnectorError::new(ConnectorErrorCode::WorkerProtocolError)),
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn stale_sweep_treats_eperm_pid_as_alive_and_sweeps_only_esrch() {
        let dir = tempfile::tempdir().unwrap();
        let connector = dir.path();
        // PID 1 is alive; only exercise the EPERM-preserve branch when the kernel
        // actually returns EPERM for it (not rootless-same-PID1 or root).
        if rustix::process::getuid().as_raw() != 0
            && let Some(pid1) = rustix::process::Pid::from_raw(1)
            && matches!(
                rustix::process::test_kill_process(pid1),
                Err(errno) if errno == rustix::io::Errno::PERM
            )
        {
            let protected = connector.join("r-1-deadbeef");
            std::fs::create_dir(&protected).unwrap();
            std::fs::set_permissions(&protected, std::fs::Permissions::from_mode(0o700)).unwrap();
            sweep_stale_run_dirs(connector);
            assert!(
                protected.exists(),
                "an EPERM (alive) PID run dir must not be treated as stale"
            );
        }
        let dead = connector.join("r-99999999-dead");
        std::fs::create_dir(&dead).unwrap();
        std::fs::set_permissions(&dead, std::fs::Permissions::from_mode(0o700)).unwrap();
        sweep_stale_run_dirs(connector);
        assert!(!dead.exists(), "an ESRCH (dead) PID run dir must be swept");
    }
}
