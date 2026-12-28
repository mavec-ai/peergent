use std::{
    fs::{File, OpenOptions, TryLockError},
    path::Path,
    thread,
    time::{Duration, Instant},
};

use crate::error::DaemonError;

/// Per-data-dir advisory lock file name.
pub(crate) const IDENTITY_LOCK_FILE: &str = "identity.lock";
/// How long `Daemon::open` waits for the identity lock before `IdentityBusy`.
pub const IDENTITY_LOCK_WAIT: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Held for the duration of a cross-process identity reconciliation,
/// rotation, or fresh-install commit. The lock is released when dropped.
pub(crate) struct IdentityLock {
    _file: File,
}

fn open_lock_file(data_dir: &Path) -> Result<File, DaemonError> {
    let path = data_dir.join(IDENTITY_LOCK_FILE);
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

fn classify_lock(
    result: Result<(), TryLockError>,
    file: File,
) -> Result<IdentityLock, DaemonError> {
    match result {
        Ok(()) => Ok(IdentityLock { _file: file }),
        Err(TryLockError::WouldBlock) => Err(DaemonError::IdentityBusy),
        Err(TryLockError::Error(err)) => Err(DaemonError::Io(err)),
    }
}

/// Try to acquire the identity lock without waiting.
pub(crate) fn try_lock_identity(data_dir: &Path) -> Result<IdentityLock, DaemonError> {
    let file = open_lock_file(data_dir)?;
    let result = file.try_lock();
    classify_lock(result, file)
}

/// Acquire the identity lock, waiting up to [`IDENTITY_LOCK_WAIT`].
pub(crate) fn wait_lock_identity(data_dir: &Path) -> Result<IdentityLock, DaemonError> {
    let deadline = Instant::now() + IDENTITY_LOCK_WAIT;
    loop {
        let file = open_lock_file(data_dir)?;
        let result = file.try_lock();
        match result {
            Ok(()) => return Ok(IdentityLock { _file: file }),
            Err(TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    return Err(DaemonError::IdentityBusy);
                }
                thread::sleep(POLL_INTERVAL);
            }
            Err(TryLockError::Error(err)) => return Err(DaemonError::Io(err)),
        }
    }
}
