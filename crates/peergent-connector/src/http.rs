//! Shared SSRF-safe HTTP transport helpers for calendar backends. All target
//! validation happens before this module is called; `prepare_http` pins the
//! resolved public addresses and builds the bounded ureq agent.

use std::{
    io::Read as _,
    sync::{Arc, Mutex},
};

use crate::{
    backend::{HTTP_CONNECT_TIMEOUT, HTTP_OVERALL_TIMEOUT, HTTP_READ_TIMEOUT},
    egress::{EndpointTarget, resolve_public_addrs},
    error::{ConnectorError, ConnectorErrorCode, ConnectorResult},
};

pub(crate) struct PreparedHttp {
    pub(crate) agent: ureq::Agent,
    pub(crate) resolver_error: Arc<Mutex<Option<ConnectorErrorCode>>>,
}

pub(crate) fn prepare_http(target: &EndpointTarget) -> ConnectorResult<PreparedHttp> {
    let addrs = resolve_public_addrs(target)?;
    let expected_host = target.host.clone();
    let port = target.port;
    let resolver_error = Arc::new(Mutex::new(None));
    let resolver_error_clone = resolver_error.clone();
    let resolver = move |netloc: &str| -> std::io::Result<Vec<std::net::SocketAddr>> {
        let expected_netloc = format!("{expected_host}:{port}");
        if netloc != expected_netloc {
            *resolver_error_clone.lock().unwrap() = Some(ConnectorErrorCode::EgressBlocked);
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "unexpected connector target",
            ));
        }
        Ok(addrs.clone())
    };
    let mut builder = ureq::AgentBuilder::new()
        .redirects(0)
        .try_proxy_from_env(false)
        .timeout_connect(HTTP_CONNECT_TIMEOUT)
        .timeout_read(HTTP_READ_TIMEOUT)
        .timeout(HTTP_OVERALL_TIMEOUT)
        .resolver(resolver);
    #[cfg(not(test))]
    {
        builder = builder.https_only(true);
    }
    #[cfg(test)]
    if !target.allow_test_loopback {
        builder = builder.https_only(true);
    }
    Ok(PreparedHttp {
        agent: builder.build(),
        resolver_error,
    })
}

pub(crate) fn classify_transport_error(
    prepared: &PreparedHttp,
    transport: ureq::Transport,
) -> ConnectorError {
    if let Some(code) = *prepared.resolver_error.lock().unwrap() {
        return ConnectorError::new(code);
    }
    let code = match transport.kind() {
        ureq::ErrorKind::Dns => ConnectorErrorCode::DnsFailed,
        ureq::ErrorKind::InsecureRequestHttpsOnly => ConnectorErrorCode::EgressBlocked,
        ureq::ErrorKind::ConnectionFailed => ConnectorErrorCode::ProviderUnreachable,
        ureq::ErrorKind::Io => {
            if transport.to_string().contains("timed out") {
                ConnectorErrorCode::Timeout
            } else {
                ConnectorErrorCode::TlsFailed
            }
        }
        _ => ConnectorErrorCode::ProviderUnreachable,
    };
    ConnectorError::new(code)
}

pub(crate) fn map_status(status: u16) -> ConnectorError {
    let code = match status {
        300..=399 => ConnectorErrorCode::EgressBlocked,
        401 | 403 => ConnectorErrorCode::ProviderAuthFailed,
        429 => ConnectorErrorCode::ProviderRateLimited,
        _ => ConnectorErrorCode::ProviderRejected,
    };
    ConnectorError::new(code)
}

pub(crate) fn check_identity_encoding(response: &ureq::Response) -> ConnectorResult<()> {
    if let Some(encoding) = response.header("content-encoding")
        && !encoding.eq_ignore_ascii_case("identity")
    {
        return Err(ConnectorError::new(ConnectorErrorCode::ProviderBadResponse));
    }
    Ok(())
}

pub(crate) fn read_bounded_body(
    response: ureq::Response,
    max_bytes: usize,
) -> ConnectorResult<Vec<u8>> {
    let mut bytes = Vec::new();
    response
        .into_reader()
        .take(max_bytes.saturating_add(1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| ConnectorError::new(ConnectorErrorCode::ProviderUnreachable))?;
    if bytes.len() > max_bytes {
        return Err(ConnectorError::new(ConnectorErrorCode::ResponseTooLarge));
    }
    Ok(bytes)
}

/// Exact legacy `calendar_http` media-type rule: compare only the segment
/// before the first `;`, ignoring charset/parameters.
pub(crate) fn is_json_content_type(response: &ureq::Response) -> bool {
    response
        .header("content-type")
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        .is_some_and(|value| value.eq_ignore_ascii_case("application/json"))
}
