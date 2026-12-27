//! Blind relay endpoint parsing, injectable client trait, and TCP client.
//!
//! One request per TCP connection with a single total deadline covering DNS,
//! connect, write, and read. Responses are validated strictly (frame size,
//! version, record count/shape, unique deposit IDs) before any crypto or ack
//! decision by the caller.

use std::collections::HashSet;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use async_trait::async_trait;
use tokio::net::TcpStream;

use crate::error::PostboxError;
use crate::frame::{map_io_error, read_frame, write_frame};
use crate::protocol::{
    DepositResult, POSTBOX_MAX_FETCH_RECORDS, POSTBOX_MAX_REQUEST_FRAME_BYTES,
    POSTBOX_MAX_RESPONSE_FRAME_BYTES, POSTBOX_PROTOCOL_VERSION, PostboxRecord, PostboxRequest,
    PostboxResponse, validate_record_shape, validate_request,
};

/// Parsed `tcp://host:port` relay endpoint.
///
/// Allowed hosts: IPv4 literal, DNS name (letters/digits/hyphen labels, ≤253
/// chars, no trailing dot), or bracketed IPv6 literal. No userinfo, path,
/// query, fragment, whitespace, or control characters. Public DNS/IPv6 hosts
/// are accepted; plain TCP exposes relay metadata to the network path until the
/// M6 Concierge fronts TLS/QUIC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostboxEndpoint {
    host: String,
    port: u16,
    ipv6: bool,
}

fn parse_port(raw: &str) -> Result<u16, PostboxError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PostboxError::Endpoint);
    }
    let port: u16 = raw.parse().map_err(|_| PostboxError::Endpoint)?;
    if port == 0 {
        return Err(PostboxError::Endpoint);
    }
    Ok(port)
}

fn validate_dns_host(host: &str) -> Result<(), PostboxError> {
    if host.is_empty() || host.len() > 253 || !host.is_ascii() {
        return Err(PostboxError::Endpoint);
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(PostboxError::Endpoint);
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return Err(PostboxError::Endpoint);
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(PostboxError::Endpoint);
        }
    }
    Ok(())
}

impl PostboxEndpoint {
    /// Parse and validate a relay endpoint string.
    pub fn parse(raw: &str) -> Result<Self, PostboxError> {
        let authority = raw.strip_prefix("tcp://").ok_or(PostboxError::Endpoint)?;
        if authority.is_empty()
            || authority.len() > 260
            || authority
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
            || authority.contains(['@', '/', '?', '#', '\\'])
        {
            return Err(PostboxError::Endpoint);
        }
        if let Some(after_bracket) = authority.strip_prefix('[') {
            let (host, remainder) = after_bracket
                .split_once(']')
                .ok_or(PostboxError::Endpoint)?;
            let port_raw = remainder.strip_prefix(':').ok_or(PostboxError::Endpoint)?;
            let addr: Ipv6Addr = host.parse().map_err(|_| PostboxError::Endpoint)?;
            let port = parse_port(port_raw)?;
            return Ok(Self {
                host: addr.to_string(),
                port,
                ipv6: true,
            });
        }
        let (host, port_raw) = authority.rsplit_once(':').ok_or(PostboxError::Endpoint)?;
        if host.contains(':') {
            return Err(PostboxError::Endpoint);
        }
        let port = parse_port(port_raw)?;
        if host.is_empty() || host.len() > 253 {
            return Err(PostboxError::Endpoint);
        }
        if host.parse::<Ipv4Addr>().is_ok() {
            return Ok(Self {
                host: host.to_string(),
                port,
                ipv6: false,
            });
        }
        validate_dns_host(host)?;
        Ok(Self {
            host: host.to_ascii_lowercase(),
            port,
            ipv6: false,
        })
    }

    /// Host without IPv6 brackets.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Relay port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// `host:port` or `[ipv6]:port` form suitable for `TcpStream::connect`.
    pub fn authority(&self) -> String {
        if self.ipv6 {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

impl fmt::Display for PostboxEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "tcp://{}", self.authority())
    }
}

/// Injectable Postbox client (real TCP client or fault-injection fakes).
#[async_trait]
pub trait PostboxApi: Send + Sync {
    async fn deposit(&self, record: &PostboxRecord) -> Result<DepositResult, PostboxError>;
    async fn fetch(&self, routing_ids: &[String]) -> Result<Vec<PostboxRecord>, PostboxError>;
    async fn ack(&self, routing_id: &str, deposit_ids: &[String]) -> Result<u64, PostboxError>;
}

/// TCP client configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PostboxClientConfig {
    /// Total deadline in milliseconds for DNS + connect + write + read.
    pub io_timeout_ms: u64,
}

impl Default for PostboxClientConfig {
    fn default() -> Self {
        Self {
            io_timeout_ms: 10_000,
        }
    }
}

/// Real TCP Postbox client: one framed JSON request/response per connection.
#[derive(Debug, Clone)]
pub struct TcpPostboxClient {
    endpoint: PostboxEndpoint,
    config: PostboxClientConfig,
}

impl TcpPostboxClient {
    pub fn new(endpoint: PostboxEndpoint, config: PostboxClientConfig) -> Self {
        Self { endpoint, config }
    }

    pub fn endpoint(&self) -> &PostboxEndpoint {
        &self.endpoint
    }

    async fn request(&self, request: &PostboxRequest) -> Result<PostboxResponse, PostboxError> {
        validate_request(request).map_err(PostboxError::Server)?;
        let payload = serde_json::to_vec(request).map_err(|_| PostboxError::Protocol)?;
        if payload.len() > POSTBOX_MAX_REQUEST_FRAME_BYTES {
            return Err(PostboxError::FrameTooLarge);
        }
        let addr = self.endpoint.authority();
        let timeout = Duration::from_millis(self.config.io_timeout_ms.max(1));
        let exchange = async {
            let mut stream = TcpStream::connect(&addr).await.map_err(map_io_error)?;
            let _ = stream.set_nodelay(true);
            write_frame(&mut stream, request, POSTBOX_MAX_REQUEST_FRAME_BYTES).await?;
            let frame = read_frame(&mut stream, POSTBOX_MAX_RESPONSE_FRAME_BYTES).await?;
            serde_json::from_slice::<PostboxResponse>(&frame).map_err(|_| PostboxError::Protocol)
        };
        tokio::time::timeout(timeout, exchange)
            .await
            .map_err(|_| PostboxError::Timeout)?
    }
}

fn expect_version(response: &PostboxResponse) -> Result<(), PostboxError> {
    if response.version() != POSTBOX_PROTOCOL_VERSION {
        return Err(PostboxError::Protocol);
    }
    Ok(())
}

pub(crate) fn validate_fetched_records(
    records: Vec<PostboxRecord>,
) -> Result<Vec<PostboxRecord>, PostboxError> {
    if records.len() > POSTBOX_MAX_FETCH_RECORDS {
        return Err(PostboxError::Protocol);
    }
    let mut seen_deposits = HashSet::with_capacity(records.len());
    for record in &records {
        validate_record_shape(record).map_err(|_| PostboxError::Protocol)?;
        if !seen_deposits.insert(record.deposit_id.as_str()) {
            return Err(PostboxError::Protocol);
        }
    }
    Ok(records)
}

#[async_trait]
impl PostboxApi for TcpPostboxClient {
    async fn deposit(&self, record: &PostboxRecord) -> Result<DepositResult, PostboxError> {
        let request = PostboxRequest::Deposit {
            v: POSTBOX_PROTOCOL_VERSION,
            record: record.clone(),
        };
        let response = self.request(&request).await?;
        expect_version(&response)?;
        match response {
            PostboxResponse::Deposited { duplicate, .. } => Ok(DepositResult { duplicate }),
            PostboxResponse::Error { code, .. } => Err(PostboxError::Server(code)),
            _ => Err(PostboxError::Protocol),
        }
    }

    async fn fetch(&self, routing_ids: &[String]) -> Result<Vec<PostboxRecord>, PostboxError> {
        let request = PostboxRequest::Fetch {
            v: POSTBOX_PROTOCOL_VERSION,
            routing_ids: routing_ids.to_vec(),
        };
        let response = self.request(&request).await?;
        expect_version(&response)?;
        match response {
            PostboxResponse::Fetched { records, .. } => validate_fetched_records(records),
            PostboxResponse::Error { code, .. } => Err(PostboxError::Server(code)),
            _ => Err(PostboxError::Protocol),
        }
    }

    async fn ack(&self, routing_id: &str, deposit_ids: &[String]) -> Result<u64, PostboxError> {
        let request = PostboxRequest::Ack {
            v: POSTBOX_PROTOCOL_VERSION,
            routing_id: routing_id.to_string(),
            deposit_ids: deposit_ids.to_vec(),
        };
        let response = self.request(&request).await?;
        expect_version(&response)?;
        match response {
            PostboxResponse::Acked { deleted, .. } => {
                if deleted > deposit_ids.len() {
                    return Err(PostboxError::Protocol);
                }
                Ok(deleted as u64)
            }
            PostboxResponse::Error { code, .. } => Err(PostboxError::Server(code)),
            _ => Err(PostboxError::Protocol),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use peergent_crypto::b64url_encode;

    #[test]
    fn endpoint_accepts_valid_forms_and_normalizes_dns() {
        let ipv4 = PostboxEndpoint::parse("tcp://127.0.0.1:7000").unwrap();
        assert_eq!(ipv4.host(), "127.0.0.1");
        assert_eq!(ipv4.port(), 7000);
        assert_eq!(ipv4.authority(), "127.0.0.1:7000");
        assert_eq!(ipv4.to_string(), "tcp://127.0.0.1:7000");

        let dns = PostboxEndpoint::parse("tcp://Relay.Example.COM:443").unwrap();
        assert_eq!(dns.host(), "relay.example.com");
        assert_eq!(dns.authority(), "relay.example.com:443");
        assert_eq!(dns.to_string(), "tcp://relay.example.com:443");

        let localhost = PostboxEndpoint::parse("tcp://localhost:7000").unwrap();
        assert_eq!(localhost.host(), "localhost");

        let ipv6 = PostboxEndpoint::parse("tcp://[::1]:7000").unwrap();
        assert_eq!(ipv6.host(), "::1");
        assert_eq!(ipv6.port(), 7000);
        assert_eq!(ipv6.authority(), "[::1]:7000");
        assert_eq!(ipv6.to_string(), "tcp://[::1]:7000");

        let full_v6 = PostboxEndpoint::parse("tcp://[2001:db8::1]:65535").unwrap();
        assert_eq!(full_v6.authority(), "[2001:db8::1]:65535");
    }

    #[test]
    fn endpoint_rejects_invalid_schemes_hosts_paths_and_ports() {
        for bad in [
            "",
            "http://127.0.0.1:7000",
            "127.0.0.1:7000",
            "tcp://",
            "tcp://:7000",
            "tcp://127.0.0.1",
            "tcp://127.0.0.1:",
            "tcp://127.0.0.1:0",
            "tcp://127.0.0.1:65536",
            "tcp://127.0.0.1:+80",
            "tcp://127.0.0.1:-1",
            "tcp://127.0.0.1:80a",
            "tcp://user@127.0.0.1:7000",
            "tcp://127.0.0.1:7000/path",
            "tcp://127.0.0.1:7000?x=1",
            "tcp://127.0.0.1:7000#frag",
            "tcp://127.0.0.1:7000\\x",
            "tcp://relay example.com:7000",
            "tcp://relay.example.com:7000\n",
            "tcp://relay.example.com\x001:7000",
            "tcp://-bad.example:7000",
            "tcp://bad-.example:7000",
            "tcp://bad_label.example:7000",
            "tcp://a..b:7000",
            "tcp://relay.example.com.:7000",
            "tcp://[::1:7000",
            "tcp://[::1]7000",
            "tcp://[::1]:0",
            "tcp://[not-v6]:7000",
            "tcp://::1:7000",
            "tcp://[fe80::1%25eth0]:7000",
            "tcp://128.0.0.1:7000:7000",
            "tcp://例え.jp:7000",
        ] {
            assert_eq!(
                PostboxEndpoint::parse(bad),
                Err(PostboxError::Endpoint),
                "should reject {bad:?}"
            );
        }
        let long_label = format!("tcp://{}.com:7000", "a".repeat(64));
        assert_eq!(
            PostboxEndpoint::parse(&long_label),
            Err(PostboxError::Endpoint)
        );
        let long_host = format!("tcp://{}:7000", vec!["abcdefgh"; 40].join("."));
        assert!(long_host.len() > 270);
        assert_eq!(
            PostboxEndpoint::parse(&long_host),
            Err(PostboxError::Endpoint)
        );
    }

    fn record_with(deposit: [u8; 16]) -> PostboxRecord {
        PostboxRecord {
            v: 1,
            routing_id: b64url_encode([1u8; 16]),
            deposit_id: b64url_encode(deposit),
            expires_at_ms: 10_000,
            ephemeral_pub: b64url_encode([3u8; 32]),
            nonce: b64url_encode([4u8; 24]),
            ciphertext: b64url_encode([5u8; 32]),
        }
    }

    #[test]
    fn fetched_record_response_validation_rejects_bad_batches() {
        let ok =
            validate_fetched_records(vec![record_with([1u8; 16]), record_with([2u8; 16])]).unwrap();
        assert_eq!(ok.len(), 2);

        // More than eight records.
        let nine = (0..9u8).map(|i| record_with([i; 16])).collect::<Vec<_>>();
        assert_eq!(validate_fetched_records(nine), Err(PostboxError::Protocol));

        // Duplicate deposit IDs across different routing IDs.
        let mut dup = record_with([1u8; 16]);
        dup.routing_id = b64url_encode([9u8; 16]);
        assert_eq!(
            validate_fetched_records(vec![record_with([1u8; 16]), dup]),
            Err(PostboxError::Protocol)
        );

        // Structurally invalid record (wrong version, bad ciphertext, wrong lengths).
        let mut bad_version = record_with([1u8; 16]);
        bad_version.v = 2;
        assert_eq!(
            validate_fetched_records(vec![bad_version]),
            Err(PostboxError::Protocol)
        );
        let mut bad_nonce = record_with([1u8; 16]);
        bad_nonce.nonce = b64url_encode([4u8; 23]);
        assert_eq!(
            validate_fetched_records(vec![bad_nonce]),
            Err(PostboxError::Protocol)
        );
        let mut oversized = record_with([1u8; 16]);
        oversized.ciphertext = b64url_encode(vec![0u8; 65_553]);
        assert_eq!(
            validate_fetched_records(vec![oversized]),
            Err(PostboxError::Protocol)
        );
    }
}
