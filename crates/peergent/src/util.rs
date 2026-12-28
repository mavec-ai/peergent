use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use crate::error::DaemonError;

/// Current time in milliseconds since the Unix epoch.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Create `dir` (and parents) and restrict the directory to the current user.
pub fn ensure_private_dir(dir: &Path) -> Result<(), DaemonError> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Best-effort fsync of a path's parent directory after a rename/link.
pub(crate) fn fsync_parent(path: &Path) -> Result<(), DaemonError> {
    #[cfg(unix)]
    {
        let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
            return Ok(());
        };
        let dir = File::open(parent)?;
        dir.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn temp_sibling(path: &Path) -> Result<PathBuf, DaemonError> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    let file_name = path
        .file_name()
        .ok_or_else(|| DaemonError::InvalidRequest(format!("invalid path: {}", path.display())))?;
    let mut temp_name = file_name.to_os_string();
    temp_name.push(format!(".tmp-{}", uuid::Uuid::new_v4().simple()));
    Ok(match parent {
        Some(parent) => parent.join(temp_name),
        None => PathBuf::from(temp_name),
    })
}

/// Atomically replace `path` via a sibling temp file: 0600 on Unix, fsync file,
/// rename, fsync parent directory. Removes the temp file on failure.
pub fn write_private_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), DaemonError> {
    let temp = temp_sibling(path)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| -> Result<(), DaemonError> {
        let mut file = options.open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, path)?;
        fsync_parent(path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

/// Atomically write a private file (mode 0600 on Unix) via a sibling temp file
/// and rename, with file and parent-directory fsync.
pub fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), DaemonError> {
    write_private_file_atomic(path, bytes)
}

/// Write a new backup file without ever overwriting an existing path.
///
/// Writes a 0600 sibling temp file, fsyncs it, then atomically links it into
/// place (failing if the target exists), removes the temp file, and fsyncs the
/// parent directory. The target is either absent or the complete backup bytes.
pub fn write_backup_file_new(path: &Path, backup_json: &str) -> Result<(), DaemonError> {
    if path.exists() {
        return Err(DaemonError::InvalidRequest(format!(
            "backup file already exists: {}",
            path.display()
        )));
    }
    let temp = temp_sibling(path)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| -> Result<(), DaemonError> {
        let mut file = options.open(&temp)?;
        file.write_all(backup_json.as_bytes())?;
        file.sync_all()?;
        drop(file);
        match fs::hard_link(&temp, path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(DaemonError::InvalidRequest(format!(
                    "backup file already exists: {}",
                    path.display()
                )));
            }
            Err(err) => return Err(DaemonError::Io(err)),
        }
        let _ = fs::remove_file(&temp);
        fsync_parent(path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

/// True for wildcard bind addresses that cannot be dialed by a peer.
pub fn is_wildcard_addr(addr: &str) -> bool {
    peergent_core::is_wildcard_addr(addr)
}

/// Validate and normalize a reachable `host:port` address (not a wildcard).
pub fn validate_reachable_addr(addr: &str) -> Result<String, DaemonError> {
    peergent_core::validate_reachable_addr(addr).map_err(DaemonError::InvalidRequest)
}

/// Resolve the address advertised to peers from a bound listener address.
///
/// Wildcard binds (`0.0.0.0`, `[::]`) are rejected unless an explicit
/// `advertise` host:port is provided.
pub fn resolve_advertised_addr(
    bound: &SocketAddr,
    advertise: Option<&str>,
) -> Result<String, DaemonError> {
    peergent_core::resolve_advertised_addr(bound, advertise).map_err(DaemonError::InvalidRequest)
}
