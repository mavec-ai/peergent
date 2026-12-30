//! SSRF-safe connector endpoint validation and public-IP resolution.

use std::{
    net::{SocketAddr, ToSocketAddrs},
    sync::mpsc,
    time::Duration,
};

use peergent_core::MAX_CONNECTOR_ENDPOINT_LEN;
use peergent_sandbox::policy::{normalize_allowed_host, validate_resolved_addrs};
use url::Url;

use crate::error::{ConnectorError, ConnectorErrorCode, ConnectorResult};

pub const CONNECTOR_PORT: u16 = 443;
pub const DNS_DEADLINE: Duration = Duration::from_secs(2);
pub const MAX_ENDPOINT_PATH_CHARS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointTarget {
    pub canonical_url: String,
    pub host: String,
    pub port: u16,
    #[cfg(test)]
    pub allow_test_loopback: bool,
}

/// Validate a human-configured connector endpoint: HTTPS only, canonical public
/// multi-label DNS host (no IP/localhost/ports), no userinfo/query/fragment,
/// bounded RFC3986-safe path. Test-only loopback construction lives in tests.
pub fn validate_endpoint_url(raw: &str) -> ConnectorResult<EndpointTarget> {
    if raw.is_empty()
        || raw.len() > MAX_CONNECTOR_ENDPOINT_LEN
        || raw.trim() != raw
        || !raw.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err(ConnectorError::new(ConnectorErrorCode::EgressBlocked));
    }
    if raw.contains("/../") || raw.ends_with("/..") || raw.contains("/./") || raw.ends_with("/.") {
        return Err(ConnectorError::new(ConnectorErrorCode::EgressBlocked));
    }
    let url =
        Url::parse(raw).map_err(|_| ConnectorError::new(ConnectorErrorCode::EgressBlocked))?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(ConnectorError::new(ConnectorErrorCode::EgressBlocked));
    }
    if url.port().is_some_and(|port| port != CONNECTOR_PORT) {
        return Err(ConnectorError::new(ConnectorErrorCode::EgressBlocked));
    }
    let Some(raw_host) = url.host_str() else {
        return Err(ConnectorError::new(ConnectorErrorCode::EgressBlocked));
    };
    let host = normalize_allowed_host(raw_host)
        .map_err(|_| ConnectorError::new(ConnectorErrorCode::EgressBlocked))?;
    let path = url.path();
    if path.len() <= 1
        || path.chars().count() > MAX_ENDPOINT_PATH_CHARS
        || !path.starts_with('/')
        || !path
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'?' && b != b'#')
        || path.contains("/../")
        || path.ends_with("/..")
        || path.contains("/./")
        || path.ends_with("/.")
    {
        return Err(ConnectorError::new(ConnectorErrorCode::EgressBlocked));
    }
    Ok(EndpointTarget {
        canonical_url: format!("https://{host}{path}"),
        host,
        port: CONNECTOR_PORT,
        #[cfg(test)]
        allow_test_loopback: false,
    })
}

#[cfg(test)]
pub(crate) fn test_loopback_target(port: u16, path: &str) -> EndpointTarget {
    EndpointTarget {
        canonical_url: format!("http://127.0.0.1:{port}{path}"),
        host: "127.0.0.1".to_string(),
        port,
        allow_test_loopback: true,
    }
}

/// Resolve the fixed target host once on a bounded deadline thread and require
/// every resolved address to be public. The returned addresses are dialed
/// directly (custom ureq resolver) so DNS cannot rebind between check and use.
pub fn resolve_public_addrs(target: &EndpointTarget) -> ConnectorResult<Vec<SocketAddr>> {
    #[cfg(test)]
    if target.allow_test_loopback {
        return Ok(vec![SocketAddr::from(([127, 0, 0, 1], target.port))]);
    }
    let host = target.host.clone();
    let port = target.port;
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let result = (host.as_str(), port)
            .to_socket_addrs()
            .map(|iter| iter.collect::<Vec<_>>());
        let _ = tx.send(result);
    });
    let addrs = rx
        .recv_timeout(DNS_DEADLINE)
        .map_err(|_| ConnectorError::new(ConnectorErrorCode::Timeout))?
        .map_err(|_| ConnectorError::new(ConnectorErrorCode::DnsFailed))?;
    if addrs.is_empty() {
        return Err(ConnectorError::new(ConnectorErrorCode::DnsFailed));
    }
    let ips: Vec<_> = addrs.iter().map(|addr| addr.ip()).collect();
    validate_resolved_addrs(&ips)
        .map_err(|_| ConnectorError::new(ConnectorErrorCode::SsrfBlocked))?;
    Ok(addrs)
}
