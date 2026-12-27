use std::{
    fs::{self, OpenOptions},
    io::Write,
    net::{IpAddr, Ipv6Addr, SocketAddr},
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

fn ip_is_wildcard(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_unspecified(),
        IpAddr::V6(v6) => {
            v6.is_unspecified() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_unspecified())
        }
    }
}

/// True for wildcard bind addresses that cannot be dialed by a peer.
pub fn is_wildcard_addr(addr: &str) -> bool {
    let addr = addr.trim();
    if let Ok(socket) = addr.parse::<SocketAddr>() {
        return ip_is_wildcard(socket.ip());
    }
    // Unparsed forms (e.g. missing brackets): only treat obvious wildcard
    // literals as wildcards, never hostnames that merely start with "0.0.0.0".
    let lower = addr.to_ascii_lowercase();
    let host_part = if lower.starts_with('[') {
        lower
            .split(']')
            .next()
            .map(|h| format!("{h}]"))
            .unwrap_or_default()
    } else {
        lower.split(':').next().unwrap_or("").to_string()
    };
    if let Ok(ip) = host_part.parse::<IpAddr>() {
        return ip_is_wildcard(ip);
    }
    if let Ok(ip) = host_part
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<Ipv6Addr>()
    {
        return ip_is_wildcard(IpAddr::V6(ip));
    }
    lower == "0.0.0.0" || lower == "[::]" || lower == "::" || lower.starts_with("0.0.0.0:")
}

/// Validate and normalize a reachable `host:port` address (not a wildcard).
pub fn validate_reachable_addr(addr: &str) -> Result<String, DaemonError> {
    let addr = addr.trim();
    if addr.is_empty() || addr.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(DaemonError::InvalidRequest(
            "address must be a reachable host:port".to_string(),
        ));
    }
    let (host, port) = if addr.starts_with('[') {
        let end = addr.find(']').ok_or_else(|| {
            DaemonError::InvalidRequest("IPv6 address must be enclosed in brackets".to_string())
        })?;
        let host = &addr[..=end];
        let rest = &addr[end + 1..];
        let port = rest.strip_prefix(':').ok_or_else(|| {
            DaemonError::InvalidRequest("address must include a :port".to_string())
        })?;
        (host, port)
    } else {
        let (host, port) = addr.rsplit_once(':').ok_or_else(|| {
            DaemonError::InvalidRequest("address must be a host:port".to_string())
        })?;
        if host.contains(':') {
            return Err(DaemonError::InvalidRequest(
                "IPv6 addresses must be enclosed in brackets".to_string(),
            ));
        }
        (host, port)
    };
    if host.is_empty() || host == "[]" {
        return Err(DaemonError::InvalidRequest(
            "address must have a non-empty host".to_string(),
        ));
    }
    let port_number: u16 = port
        .parse()
        .map_err(|_| DaemonError::InvalidRequest("address has an invalid port".to_string()))?;
    if port_number == 0 {
        return Err(DaemonError::InvalidRequest(
            "address port must not be zero".to_string(),
        ));
    }
    if is_wildcard_addr(addr) {
        return Err(DaemonError::InvalidRequest(
            "address must be reachable by peers, not a wildcard".to_string(),
        ));
    }
    Ok(addr.to_string())
}

/// Resolve the address advertised to peers from a bound listener address.
///
/// Wildcard binds (`0.0.0.0`, `[::]`) are rejected unless an explicit
/// `advertise` host:port is provided.
pub fn resolve_advertised_addr(
    bound: &SocketAddr,
    advertise: Option<&str>,
) -> Result<String, DaemonError> {
    if let Some(advertise) = advertise {
        let advertise = advertise.trim();
        return validate_reachable_addr(advertise).map_err(|_| {
            DaemonError::InvalidRequest(
                "advertise address must be a reachable host:port (not a wildcard)".to_string(),
            )
        });
    }
    if ip_is_wildcard(bound.ip()) {
        return Err(DaemonError::InvalidRequest(format!(
            "listen address {bound} is a wildcard; pass --advertise <reachable-host:port>"
        )));
    }
    Ok(bound.to_string())
}
