//! Worker-internal calendar backends: strict reference `calendar_http`
//! adapter plus the default kind router (CalDAV lives in `caldav`). Endpoint
//! and credential come only from the unlocked vault; action params are bounded
//! times. Provider bodies/headers are never logged or surfaced.

use std::time::Duration;

use peergent_core::ConnectorAction;
use peergent_llm::FreeBusySlot;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::{
    caldav::CalDavCalendarBackend,
    egress::{EndpointTarget, validate_endpoint_url},
    error::{ConnectorError, ConnectorErrorCode, ConnectorResult},
    http::{
        check_identity_encoding, classify_transport_error, is_json_content_type, map_status,
        prepare_http, read_bounded_body,
    },
    vault::{CALENDAR_CALDAV_KIND, CALENDAR_HTTP_KIND, VaultAccount},
};

pub const MAX_RESPONSE_BYTES: usize = 256 * 1024;
pub const MAX_RAW_SLOTS: usize = 1024;
pub const MAX_NORMALIZED_SLOTS: usize = 256;
pub const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
pub const HTTP_READ_TIMEOUT: Duration = Duration::from_secs(4);
pub const HTTP_OVERALL_TIMEOUT: Duration = Duration::from_secs(7);

pub trait CalendarBackend: Send + Sync {
    fn query_freebusy(
        &self,
        account: &VaultAccount,
        action: &ConnectorAction,
    ) -> ConnectorResult<Vec<FreeBusySlot>>;
}

#[derive(Debug, Default)]
pub struct HttpCalendarBackend;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BackendChoice {
    Http,
    CalDav,
}

/// Default worker backend routed by vault-validated account kind.
#[derive(Debug, Default)]
pub struct CalendarBackendRouter {
    http: HttpCalendarBackend,
    caldav: CalDavCalendarBackend,
}

impl CalendarBackendRouter {
    pub(crate) fn choice(&self, kind: &str) -> ConnectorResult<BackendChoice> {
        match kind {
            CALENDAR_HTTP_KIND => Ok(BackendChoice::Http),
            CALENDAR_CALDAV_KIND => Ok(BackendChoice::CalDav),
            _ => Err(ConnectorError::new(ConnectorErrorCode::ActionUnavailable)),
        }
    }

    #[cfg(test)]
    pub(crate) fn execute_loopback(
        &self,
        kind: &str,
        target: &EndpointTarget,
        secret: &str,
        action: &ConnectorAction,
    ) -> ConnectorResult<Vec<FreeBusySlot>> {
        match self.choice(kind)? {
            BackendChoice::Http => self.http.execute(target, secret, action),
            BackendChoice::CalDav => self.caldav.execute(target, secret, action),
        }
    }
}

impl CalendarBackend for CalendarBackendRouter {
    fn query_freebusy(
        &self,
        account: &VaultAccount,
        action: &ConnectorAction,
    ) -> ConnectorResult<Vec<FreeBusySlot>> {
        match self.choice(&account.kind)? {
            BackendChoice::Http => self.http.query_freebusy(account, action),
            BackendChoice::CalDav => self.caldav.query_freebusy(account, action),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSlotsResponse {
    slots: Vec<RawSlot>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSlot {
    start_ms: u64,
    end_ms: u64,
    busy: bool,
}

/// Pure strict parser/normalizer for a provider response body (no network/HTTP
/// headers). Shared by the HTTP backend and fuzz/seeded tests.
pub fn parse_freebusy_response_body(
    bytes: &[u8],
    window_start: u64,
    window_end: u64,
) -> ConnectorResult<Vec<FreeBusySlot>> {
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err(ConnectorError::new(ConnectorErrorCode::ResponseTooLarge));
    }
    // Empty or malformed bodies fail as ProviderBadResponse (matches the prior
    // serde-based behavior; only oversize bodies are ResponseTooLarge).
    let parsed: RawSlotsResponse = serde_json::from_slice(bytes)
        .map_err(|_| ConnectorError::new(ConnectorErrorCode::ProviderBadResponse))?;
    normalize_slots(parsed.slots, window_start, window_end)
}

fn normalize_slots(
    raw: Vec<RawSlot>,
    window_start: u64,
    window_end: u64,
) -> ConnectorResult<Vec<FreeBusySlot>> {
    if raw.len() > MAX_RAW_SLOTS {
        return Err(ConnectorError::new(ConnectorErrorCode::ProviderBadResponse));
    }
    let mut slots = Vec::with_capacity(raw.len());
    for slot in raw {
        if slot.end_ms <= slot.start_ms {
            return Err(ConnectorError::new(ConnectorErrorCode::ProviderBadResponse));
        }
        let start = slot.start_ms.max(window_start);
        let end = slot.end_ms.min(window_end);
        if start < end {
            slots.push(FreeBusySlot {
                start_ms: start,
                end_ms: end,
                busy: slot.busy,
            });
        }
    }
    slots.sort_by_key(|slot| (slot.start_ms, slot.end_ms, slot.busy));
    slots.dedup();
    if slots.len() > MAX_NORMALIZED_SLOTS {
        slots.truncate(MAX_NORMALIZED_SLOTS);
    }
    Ok(slots)
}

fn target_for_account(account: &VaultAccount) -> ConnectorResult<EndpointTarget> {
    validate_endpoint_url(&account.endpoint_url)
}

impl HttpCalendarBackend {
    pub(crate) fn execute(
        &self,
        target: &EndpointTarget,
        secret: &str,
        action: &ConnectorAction,
    ) -> ConnectorResult<Vec<FreeBusySlot>> {
        let ConnectorAction::CalendarFreebusyRead { start_ms, end_ms } = action else {
            return Err(ConnectorError::new(ConnectorErrorCode::ActionNotAllowed));
        };
        action
            .validate()
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::InvalidAction))?;
        let prepared = prepare_http(target)?;
        let authorization = Zeroizing::new(format!("Bearer {secret}"));
        let body = serde_json::json!({"start_ms": start_ms, "end_ms": end_ms});
        let response = match prepared
            .agent
            .post(&target.canonical_url)
            .set("Authorization", &authorization)
            .set("Content-Type", "application/json")
            .set("Accept", "application/json")
            .set("User-Agent", "peergent-connector/1")
            .send_json(body)
        {
            Ok(response) => response,
            Err(ureq::Error::Status(status, _)) => {
                return Err(map_status(status));
            }
            Err(ureq::Error::Transport(transport)) => {
                return Err(classify_transport_error(&prepared, transport));
            }
        };
        let status = response.status();
        if status != 200 {
            return Err(map_status(status));
        }
        check_identity_encoding(&response)?;
        if !is_json_content_type(&response) {
            return Err(ConnectorError::new(ConnectorErrorCode::ProviderBadResponse));
        }
        let bytes = read_bounded_body(response, MAX_RESPONSE_BYTES)?;
        parse_freebusy_response_body(&bytes, *start_ms, *end_ms)
    }
}

impl CalendarBackend for HttpCalendarBackend {
    fn query_freebusy(
        &self,
        account: &VaultAccount,
        action: &ConnectorAction,
    ) -> ConnectorResult<Vec<FreeBusySlot>> {
        if account.kind != CALENDAR_HTTP_KIND {
            return Err(ConnectorError::new(ConnectorErrorCode::ActionUnavailable));
        }
        let target = target_for_account(account)?;
        self.execute(&target, &account.secret, action)
    }
}

#[cfg(test)]
mod tests {
    use std::{io::Read as _, io::Write as _, net::TcpListener, thread};

    use peergent_core::CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ;

    use super::*;
    use crate::egress::test_loopback_target;

    fn account(endpoint: String) -> VaultAccount {
        VaultAccount {
            account_handle: peergent_core::new_account_handle(),
            kind: crate::vault::CALENDAR_HTTP_KIND.to_string(),
            label: "Test".to_string(),
            endpoint_url: endpoint,
            secret: "secret-token-123".to_string(),
            scopes: vec![CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ.to_string()],
            created_at_ms: 1,
            revision: 1,
        }
    }

    fn serve_once(response: &'static str) -> (u16, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 8192];
            let mut request = Vec::new();
            let mut header_end: Option<usize> = None;
            let mut content_length = 0usize;
            loop {
                let n = stream.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                request.extend_from_slice(&buf[..n]);
                if header_end.is_none()
                    && let Some(pos) = request.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    let text = String::from_utf8_lossy(&request[..pos]).to_ascii_lowercase();
                    for line in text.split("\r\n") {
                        if let Some(value) = line.strip_prefix("content-length:") {
                            content_length = value.trim().parse().unwrap_or(0);
                        }
                    }
                }
                if let Some(end) = header_end
                    && request.len() >= end + content_length
                {
                    break;
                }
            }
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
            String::from_utf8_lossy(&request).to_string()
        });
        (port, handle)
    }

    #[test]
    fn injects_bearer_and_normalizes_slots() {
        let body = r#"{"slots":[{"start_ms":50,"end_ms":80,"busy":true},{"start_ms":90,"end_ms":200,"busy":false},{"start_ms":10,"end_ms":20,"busy":false}]}"#;
        let response: &'static str = Box::leak(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(), body
            )
            .into_boxed_str(),
        );
        let (port, handle) = serve_once(response);
        let target = test_loopback_target(port, "/freebusy");
        let backend = HttpCalendarBackend;
        let acct = account(target.canonical_url.clone());
        let slots = backend
            .execute(&target, &acct.secret, &ConnectorAction::read(60, 150))
            .unwrap();
        let request = handle.join().unwrap();
        assert!(request.starts_with("POST /freebusy HTTP/1.1"));
        assert!(
            request
                .to_ascii_lowercase()
                .contains("authorization: bearer secret-token-123")
        );
        assert!(request.contains(r#""start_ms":60"#));
        assert_eq!(
            slots,
            vec![
                FreeBusySlot {
                    start_ms: 60,
                    end_ms: 80,
                    busy: true
                },
                FreeBusySlot {
                    start_ms: 90,
                    end_ms: 150,
                    busy: false
                },
            ]
        );
    }

    #[test]
    fn rejects_redirect_auth_oversize_bad_media_and_bad_json() {
        for (status, expected) in [
            (302, ConnectorErrorCode::EgressBlocked),
            (401, ConnectorErrorCode::ProviderAuthFailed),
            (429, ConnectorErrorCode::ProviderRateLimited),
            (500, ConnectorErrorCode::ProviderRejected),
        ] {
            let response: &'static str = Box::leak(
                format!("HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .into_boxed_str(),
            );
            let (port, handle) = serve_once(response);
            let target = test_loopback_target(port, "/freebusy");
            let backend = HttpCalendarBackend;
            let err = backend
                .execute(&target, "secret", &ConnectorAction::read(0, 10))
                .unwrap_err();
            assert_eq!(err.code(), expected, "status {status}");
            let _ = handle.join();
        }
        let body = r#"{"slots":[]}"#;
        let response: &'static str = Box::leak(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(), body
            )
            .into_boxed_str(),
        );
        let (port, handle) = serve_once(response);
        let target = test_loopback_target(port, "/freebusy");
        let err = HttpCalendarBackend
            .execute(&target, "secret", &ConnectorAction::read(0, 10))
            .unwrap_err();
        assert_eq!(err.code(), ConnectorErrorCode::ProviderBadResponse);
        let _ = handle.join();

        let response: &'static str = Box::leak(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(), body
            )
            .into_boxed_str(),
        );
        let (port, handle) = serve_once(response);
        let target = test_loopback_target(port, "/freebusy");
        let err = HttpCalendarBackend
            .execute(&target, "secret", &ConnectorAction::read(0, 10))
            .unwrap_err();
        assert_eq!(err.code(), ConnectorErrorCode::ProviderBadResponse);
        let _ = handle.join();
    }

    #[test]
    fn endpoint_validation_blocks_ssrf_shapes() {
        for bad in [
            "http://example.com/freebusy",
            "https://localhost/freebusy",
            "https://127.0.0.1/freebusy",
            "https://169.254.169.254/latest",
            "https://[::1]/freebusy",
            "https://user:pass@example.com/freebusy",
            "https://example.com/freebusy?x=1",
            "https://example.com/freebusy#frag",
            "https://example.com:8443/freebusy",
            "https://example.com/../admin",
            "https://example.com/",
            "https://example.com/a b",
            "https://exämple.com/freebusy",
        ] {
            assert!(validate_endpoint_url(bad).is_err(), "must reject {bad}");
        }
        let ok = validate_endpoint_url("https://Calendar.Example.com/freebusy").unwrap();
        assert_eq!(ok.canonical_url, "https://calendar.example.com/freebusy");
        assert_eq!(ok.port, 443);
    }

    #[test]
    fn rejects_oversize_body_and_malformed_or_unknown_slot_json() {
        // Oversize body (>256 KiB) is rejected without buffering it all.
        let body = "x".repeat(300 * 1024);
        let big = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let big_static: &'static str = Box::leak(big.into_boxed_str());
        let (port, handle) = serve_once(big_static);
        let target = test_loopback_target(port, "/freebusy");
        let err = HttpCalendarBackend
            .execute(&target, "secret", &ConnectorAction::read(0, 10))
            .unwrap_err();
        assert_eq!(err.code(), ConnectorErrorCode::ResponseTooLarge);
        let _ = handle.join();

        // Unknown field inside a slot object is rejected by strict JSON.
        let body = r#"{"slots":[{"start_ms":1,"end_ms":2,"busy":true,"extra":1}]}"#;
        let response: &'static str = Box::leak(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .into_boxed_str(),
        );
        let (port, handle) = serve_once(response);
        let target = test_loopback_target(port, "/freebusy");
        let err = HttpCalendarBackend
            .execute(&target, "secret", &ConnectorAction::read(0, 10))
            .unwrap_err();
        assert_eq!(err.code(), ConnectorErrorCode::ProviderBadResponse);
        let _ = handle.join();

        // Truncated/malformed JSON.
        let body = r#"{"slots":["#;
        let response: &'static str = Box::leak(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .into_boxed_str(),
        );
        let (port, handle) = serve_once(response);
        let target = test_loopback_target(port, "/freebusy");
        let err = HttpCalendarBackend
            .execute(&target, "secret", &ConnectorAction::read(0, 10))
            .unwrap_err();
        assert_eq!(err.code(), ConnectorErrorCode::ProviderBadResponse);
        let _ = handle.join();
    }

    #[test]
    fn closed_loopback_port_maps_to_provider_unreachable() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let target = test_loopback_target(port, "/freebusy");
        let err = HttpCalendarBackend
            .execute(&target, "secret", &ConnectorAction::read(0, 10))
            .unwrap_err();
        assert_eq!(err.code(), ConnectorErrorCode::ProviderUnreachable);
    }

    #[test]
    fn stalled_response_maps_to_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            // Keep the connection open without responding until the client
            // times out and closes the socket.
            loop {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        });
        let target = test_loopback_target(port, "/freebusy");
        let err = HttpCalendarBackend
            .execute(&target, "secret", &ConnectorAction::read(0, 10))
            .unwrap_err();
        assert_eq!(err.code(), ConnectorErrorCode::Timeout);
        handle.join().unwrap();
    }

    #[test]
    fn passes_http_content_type_parsing_accepts_odd_charset() {
        let body = r#"{"slots":[]}"#;
        let response: &'static str = Box::leak(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=iso-8859-1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .into_boxed_str(),
        );
        let (port, handle) = serve_once(response);
        let target = test_loopback_target(port, "/freebusy");
        let slots = HttpCalendarBackend
            .execute(&target, "secret", &ConnectorAction::read(0, 10))
            .unwrap();
        assert!(slots.is_empty());
        let _ = handle.join();
    }
}
