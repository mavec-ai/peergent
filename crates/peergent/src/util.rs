use std::{
    fs::{self, OpenOptions},
    io::Write,
    net::SocketAddr,
    path::Path,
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

/// Atomically write a private file (mode 0600 on Unix) via a temp file and rename.
pub fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), DaemonError> {
    let tmp = path.with_extension("tmp");
    if tmp.exists() {
        let _ = fs::remove_file(&tmp);
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)?;
    Ok(())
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
