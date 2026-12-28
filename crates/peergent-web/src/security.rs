use std::sync::Arc;

use axum::{
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use url::Url;

use crate::{
    WebState,
    auth::{clear_cookie_header, csrf_matches, parse_cookie},
    error::{ApiError, WebError},
    util::now_ms,
};

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; style-src-attr 'unsafe-inline'; img-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'";

/// Host/Origin allowlist and cookie mode for loopback or explicit public HTTPS mode.
#[derive(Debug, Clone)]
pub struct AccessPolicy {
    public_url: Option<Url>,
    allowed_hosts: Vec<(String, u16)>,
    allowed_origins: Vec<String>,
    default_host_port: u16,
    bootstrap_origin: String,
}

fn origin_string(scheme: &str, host: &str, port: u16) -> String {
    let default_port = if scheme == "https" { 443 } else { 80 };
    let host_part = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == default_port {
        format!("{scheme}://{host_part}")
    } else {
        format!("{scheme}://{host_part}:{port}")
    }
}

fn parse_port(raw: &str) -> Option<u16> {
    if raw.is_empty() || raw.len() > 5 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = raw.parse().ok()?;
    (port != 0).then_some(port)
}

fn parse_host_authority(raw: &str, default_port: u16) -> Option<(String, u16)> {
    if raw.is_empty()
        || raw.len() > 255
        || raw.bytes().any(|b| b.is_ascii_whitespace())
        || raw.contains(['/', '@', '?', '#', '\\'])
    {
        return None;
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let end = rest.find(']')?;
        let host_part = &rest[..end];
        if host_part.is_empty()
            || !host_part
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return None;
        }
        let host = format!("[{}]", host_part.to_ascii_lowercase());
        let after = &rest[end + 1..];
        let port = if after.is_empty() {
            default_port
        } else {
            parse_port(after.strip_prefix(':')?)?
        };
        return Some((host, port));
    }
    if raw.matches(':').count() > 1 {
        return None;
    }
    let (host, port) = if let Some((host, port)) = raw.split_once(':') {
        (host.to_string(), parse_port(port)?)
    } else {
        (raw.to_string(), default_port)
    };
    if host.is_empty() || host.ends_with('.') {
        return None;
    }
    Some((host.to_ascii_lowercase(), port))
}

impl AccessPolicy {
    pub fn loopback(port: u16) -> Self {
        let hosts = ["127.0.0.1", "localhost", "[::1]"];
        let allowed_hosts = hosts
            .iter()
            .map(|host| ((*host).to_string(), port))
            .collect();
        let allowed_origins = hosts
            .iter()
            .map(|host| origin_string("http", host, port))
            .collect();
        let bootstrap_origin = origin_string("http", "127.0.0.1", port);
        Self {
            public_url: None,
            allowed_hosts,
            allowed_origins,
            default_host_port: 80,
            bootstrap_origin,
        }
    }

    pub fn public(url: Url) -> Result<Self, WebError> {
        if url.scheme() != "https" {
            return Err(WebError::InvalidPublicUrl(
                "scheme must be https".to_string(),
            ));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(WebError::InvalidPublicUrl(
                "userinfo is not allowed".to_string(),
            ));
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err(WebError::InvalidPublicUrl(
                "query and fragment are not allowed".to_string(),
            ));
        }
        if url.path() != "/" && !url.path().is_empty() {
            return Err(WebError::InvalidPublicUrl(
                "path must be empty or /".to_string(),
            ));
        }
        if url.port() == Some(0) {
            return Err(WebError::InvalidPublicUrl(
                "port must be between 1 and 65535".to_string(),
            ));
        }
        let Some(raw_host) = url.host_str() else {
            return Err(WebError::InvalidPublicUrl("host is required".to_string()));
        };
        let host = raw_host.to_ascii_lowercase();
        if host.is_empty() || host.ends_with('.') || host.chars().any(char::is_whitespace) {
            return Err(WebError::InvalidPublicUrl(
                "host is not a valid authority".to_string(),
            ));
        }
        let is_loopback_host = host == "localhost"
            || host.ends_with(".localhost")
            || matches!(url.host(), Some(url::Host::Ipv4(ip)) if ip.is_loopback())
            || matches!(url.host(), Some(url::Host::Ipv6(ip)) if ip.is_loopback()
                || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()));
        if is_loopback_host {
            return Err(WebError::InvalidPublicUrl(
                "loopback hosts are not allowed in --public-url".to_string(),
            ));
        }
        let Some(port) = url.port_or_known_default() else {
            return Err(WebError::InvalidPublicUrl(
                "could not determine port".to_string(),
            ));
        };
        let origin = url.origin().ascii_serialization();
        Ok(Self {
            public_url: Some(url),
            allowed_hosts: vec![(host, port)],
            allowed_origins: vec![origin.clone()],
            default_host_port: 443,
            bootstrap_origin: origin,
        })
    }

    pub fn public_mode(&self) -> bool {
        self.public_url.is_some()
    }

    pub fn bootstrap_url(&self, token: &str) -> String {
        format!("{}/#bootstrap={token}", self.bootstrap_origin)
    }

    pub fn validate_host(&self, raw: Option<&str>) -> bool {
        let Some(raw) = raw else {
            return false;
        };
        parse_host_authority(raw, self.default_host_port)
            .is_some_and(|authority| self.allowed_hosts.contains(&authority))
    }

    pub fn validate_origin(&self, origin: Option<&str>) -> bool {
        let Some(origin) = origin else {
            return false;
        };
        if origin.len() > 255 {
            return false;
        }
        let Ok(url) = Url::parse(origin) else {
            return false;
        };
        let normalized = url.origin().ascii_serialization();
        normalized == origin && self.allowed_origins.contains(&normalized)
    }

    fn validate_origin_optional(&self, headers: &HeaderMap) -> Result<(), ApiError> {
        if let Some(origin) = headers.get(header::ORIGIN) {
            let origin = origin.to_str().map_err(|_| {
                ApiError::new(
                    StatusCode::FORBIDDEN,
                    "forbidden_origin",
                    "Origin is not allowed.",
                )
            })?;
            if !self.validate_origin(Some(origin)) {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "forbidden_origin",
                    "Origin is not allowed.",
                ));
            }
        }
        check_fetch_metadata(headers)
    }
}

fn check_fetch_metadata(headers: &HeaderMap) -> Result<(), ApiError> {
    if let Some(site) = headers.get("sec-fetch-site") {
        let site = site.to_str().unwrap_or("");
        if site != "same-origin" {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "fetch_metadata_rejected",
                "Cross-site request rejected.",
            ));
        }
    }
    Ok(())
}

fn require_origin_and_fetch(headers: &HeaderMap, access: &AccessPolicy) -> Result<(), ApiError> {
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok());
    if !access.validate_origin(origin) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden_origin",
            "Origin is required and must match this UI.",
        ));
    }
    check_fetch_metadata(headers)
}

fn require_json_content_type(headers: &HeaderMap) -> Result<(), ApiError> {
    let Some(content_type) = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
    else {
        return Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "Content-Type must be application/json.",
        ));
    };
    let media_type = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if media_type != "application/json" {
        return Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "Content-Type must be application/json.",
        ));
    }
    Ok(())
}

fn has_request_body(headers: &HeaderMap) -> bool {
    if headers.contains_key(header::TRANSFER_ENCODING) {
        return true;
    }
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .is_some_and(|length| length > 0)
}

fn require_csrf(headers: &HeaderMap, expected: &str) -> Result<(), ApiError> {
    let Some(provided) = headers.get("x-peergent-csrf") else {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "csrf_missing",
            "CSRF token is missing.",
        ));
    };
    let provided = provided.to_str().map_err(|_| {
        ApiError::new(
            StatusCode::FORBIDDEN,
            "csrf_mismatch",
            "CSRF token does not match this session.",
        )
    })?;
    if !csrf_matches(expected, provided) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "csrf_mismatch",
            "CSRF token does not match this session.",
        ));
    }
    Ok(())
}

fn host_header(request: &Request) -> Option<String> {
    request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
        .or_else(|| {
            request
                .uri()
                .authority()
                .map(|authority| authority.as_str().to_string())
        })
}

fn apply_security_headers(mut response: Response, path: &str, access: &AccessPolicy) -> Response {
    let headers = response.headers_mut();
    headers.insert("content-security-policy", HeaderValue::from_static(CSP));
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert(
        "cross-origin-opener-policy",
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        "permissions-policy",
        HeaderValue::from_static(
            "accelerometer=(), camera=(), geolocation=(), microphone=(), payment=(), usb=()",
        ),
    );
    let cache_control = if path.starts_with("/api/") {
        "no-store"
    } else if path.starts_with("/assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    headers.insert("cache-control", HeaderValue::from_static(cache_control));
    if path == "/api/events" {
        headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
    }
    if access.public_mode() {
        headers.insert(
            "strict-transport-security",
            HeaderValue::from_static("max-age=31536000"),
        );
    }
    response
}

fn finish(response: Response, path: &str, access: &AccessPolicy, clear_cookie: bool) -> Response {
    let mut response = apply_security_headers(response, path, access);
    if clear_cookie
        && let Ok(value) = HeaderValue::from_str(&clear_cookie_header(access.public_mode()))
    {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

/// Global security middleware: Host allowlist, optional CORS-free OPTIONS rejection,
/// session cookie auth for `/api/*`, Origin/Fetch-Metadata/content-type/CSRF checks
/// for mutations, and security headers on every response.
pub async fn security_middleware(
    State(state): State<Arc<WebState>>,
    mut request: Request,
    next: Next,
) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let access = state.access.clone();

    if !access.validate_host(host_header(&request).as_deref()) {
        return finish(
            ApiError::new(
                StatusCode::MISDIRECTED_REQUEST,
                "misdirected_request",
                "Host is not allowed.",
            )
            .into_response(),
            &path,
            &access,
            false,
        );
    }
    if method == Method::OPTIONS {
        return finish(
            ApiError::new(
                StatusCode::METHOD_NOT_ALLOWED,
                "method_not_allowed",
                "Method not allowed.",
            )
            .into_response(),
            &path,
            &access,
            false,
        );
    }

    let is_api = path == "/api" || path.starts_with("/api/");
    let mut clear_cookie = false;
    if is_api {
        if path == "/api/auth/bootstrap" {
            if method == Method::POST {
                let checks = require_origin_and_fetch(request.headers(), &access)
                    .and_then(|_| require_json_content_type(request.headers()));
                if let Err(error) = checks {
                    return finish(error.into_response(), &path, &access, false);
                }
            }
            let response = next.run(request).await;
            return finish(response, &path, &access, false);
        }

        let now = now_ms();
        let cookie_header = request
            .headers()
            .get(header::COOKIE)
            .and_then(|value| value.to_str().ok());
        let raw_session =
            cookie_header.and_then(|header| parse_cookie(header, state.auth.cookie_name()));
        let is_sse = path == "/api/events" && method == Method::GET;
        let session =
            raw_session.and_then(|token| state.auth.validate_session(&token, now, !is_sse));
        let Some(session) = session else {
            clear_cookie = true;
            return finish(
                ApiError::unauthenticated().into_response(),
                &path,
                &access,
                clear_cookie,
            );
        };

        if !method.is_safe() {
            let checks = require_origin_and_fetch(request.headers(), &access)
                .and_then(|_| {
                    if method == Method::DELETE && !has_request_body(request.headers()) {
                        Ok(())
                    } else {
                        require_json_content_type(request.headers())
                    }
                })
                .and_then(|_| require_csrf(request.headers(), &session.csrf_token));
            if let Err(error) = checks {
                return finish(error.into_response(), &path, &access, false);
            }
        } else if is_sse && let Err(error) = access.validate_origin_optional(request.headers()) {
            return finish(error.into_response(), &path, &access, false);
        }
        request.extensions_mut().insert(session);
    }

    let response = next.run(request).await;
    finish(response, &path, &access, clear_cookie)
}
