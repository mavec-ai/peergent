//! Pure proxy/sandbox policy: hostname allowlist, public-IP classification,
//! proxy token generation/constant-time comparison, and bounded telemetry.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rand::{RngCore, rngs::OsRng};
use serde::Serialize;

use crate::error::SandboxError;

/// Maximum allowlisted host names accepted in one proxy configuration.
pub const MAX_ALLOWED_HOSTS: usize = 64;
/// Maximum length of a DNS hostname.
pub const MAX_HOST_LEN: usize = 253;
/// Length of the hexadecimal per-run proxy token (32 random bytes => 64 chars).
pub const PROXY_TOKEN_HEX_LEN: usize = 64;
/// Maximum number of egress events kept per run before only a dropped count grows.
pub const MAX_EGRESS_EVENTS: usize = 64;
/// Maximum concurrent tunnel handshakes/tunnels accepted by the proxy.
pub const MAX_PROXY_CONNECTIONS: usize = 32;
/// Maximum bytes read for a CONNECT request head.
pub const MAX_PROXY_HANDSHAKE_BYTES: usize = 8 * 1024;
/// Maximum bytes in one CONNECT header line.
pub const MAX_PROXY_LINE_BYTES: usize = 1024;
/// Maximum number of header lines in a CONNECT request.
pub const MAX_PROXY_HEADERS: usize = 64;
/// Timeout for reading/parsing the CONNECT request head.
pub const PROXY_HANDSHAKE_TIMEOUT_MS: u64 = 5_000;
/// Timeout for connecting to a resolved public upstream address.
pub const PROXY_CONNECT_TIMEOUT_MS: u64 = 5_000;

/// Closed proxy rejection reasons (also used as audit/event reason codes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyReject {
    Malformed,
    AuthFailed,
    HostNotAllowed,
    PortNotAllowed,
    SsrfBlocked,
    DnsFailed,
    UpstreamFailed,
    TooManyConnections,
}

impl ProxyReject {
    /// Stable closed string code.
    pub const fn as_str(self) -> &'static str {
        match self {
            ProxyReject::Malformed => "proxy_malformed",
            ProxyReject::AuthFailed => "proxy_auth_failed",
            ProxyReject::HostNotAllowed => "proxy_host_not_allowed",
            ProxyReject::PortNotAllowed => "proxy_port_not_allowed",
            ProxyReject::SsrfBlocked => "proxy_ssrf_blocked",
            ProxyReject::DnsFailed => "proxy_dns_failed",
            ProxyReject::UpstreamFailed => "proxy_upstream_failed",
            ProxyReject::TooManyConnections => "proxy_too_many_connections",
        }
    }
}

/// One bounded egress observability event returned to the daemon for audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EgressEvent {
    /// Whether a tunnel was established (`allowed`) or rejected (`rejected`).
    pub outcome: EgressOutcome,
    /// Canonical allowlisted host when the target matched the allowlist; never
    /// an unvalidated raw target supplied by the harness.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Fixed destination port (443) for allowed tunnels.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Closed rejection reason for rejected attempts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Bytes relayed client -> upstream (0 for rejected attempts).
    pub bytes_up: u64,
    /// Bytes relayed upstream -> client (0 for rejected attempts).
    pub bytes_down: u64,
}

/// Egress outcome class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressOutcome {
    Allowed,
    Rejected,
}

/// Aggregated bounded egress telemetry for one run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct EgressReport {
    /// Recorded events (at most [`MAX_EGRESS_EVENTS`]).
    pub events: Vec<EgressEvent>,
    /// Number of events omitted after the bounded buffer filled.
    pub dropped: u64,
}

impl EgressReport {
    /// Record one event, incrementing `dropped` once the bound is reached.
    pub fn push(&mut self, event: EgressEvent) {
        if self.events.len() < MAX_EGRESS_EVENTS {
            self.events.push(event);
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }
}

/// Validate and canonicalize one exact DNS hostname for the proxy allowlist.
///
/// Rejects IP literals (v4/v6), wildcards, ports, paths, whitespace/control,
/// non-ASCII/IDN, trailing dots, single-label names, and malformed labels.
pub fn normalize_allowed_host(raw: &str) -> Result<String, SandboxError> {
    if raw.is_empty() || raw.len() > MAX_HOST_LEN {
        return Err(SandboxError::InvalidConfig(
            "allowed host must be 1..=253 characters".to_string(),
        ));
    }
    if raw.bytes().any(|b| !b.is_ascii()) {
        return Err(SandboxError::InvalidConfig(
            "allowed host must be ASCII".to_string(),
        ));
    }
    if raw
        .bytes()
        .any(|b| !(b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
    {
        return Err(SandboxError::InvalidConfig(
            "allowed host contains invalid characters (wildcards, ports, paths, and whitespace are rejected)"
                .to_string(),
        ));
    }
    if raw.starts_with('.') || raw.ends_with('.') || raw.contains("..") {
        return Err(SandboxError::InvalidConfig(
            "allowed host has an empty label".to_string(),
        ));
    }
    let lower = raw.to_ascii_lowercase();
    if lower.parse::<IpAddr>().is_ok()
        || lower.parse::<Ipv4Addr>().is_ok()
        || lower.parse::<Ipv6Addr>().is_ok()
    {
        return Err(SandboxError::InvalidConfig(
            "allowed host must be a DNS name, not an IP literal".to_string(),
        ));
    }
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return Err(SandboxError::InvalidConfig(
            "allowed host must be a fully-qualified multi-label domain".to_string(),
        ));
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err(SandboxError::InvalidConfig(
                "allowed host has an invalid label length".to_string(),
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(SandboxError::InvalidConfig(
                "allowed host label must not start or end with '-'".to_string(),
            ));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(SandboxError::InvalidConfig(
                "allowed host label contains invalid characters".to_string(),
            ));
        }
    }
    if lower == "localhost" || lower.ends_with(".localhost") {
        return Err(SandboxError::InvalidConfig(
            "allowed host must not be localhost".to_string(),
        ));
    }
    // Reject numeric/hex-looking final labels (IPv4/octal/hex alias tricks).
    let last_label = labels.last().copied().unwrap_or_default();
    if !last_label.bytes().any(|b| b.is_ascii_alphabetic()) {
        return Err(SandboxError::InvalidConfig(
            "allowed host must end with a named top-level domain".to_string(),
        ));
    }
    Ok(lower)
}

/// Parse a comma-separated allowlist environment value into canonical unique
/// hostnames. Empty/whitespace-only input yields an empty (deny-all) allowlist.
pub fn parse_allowed_hosts(raw: &str) -> Result<Vec<String>, SandboxError> {
    let mut hosts = Vec::new();
    for part in raw.split(',') {
        let host = part.trim();
        if host.is_empty() {
            continue;
        }
        let canonical = normalize_allowed_host(host)?;
        if !hosts.contains(&canonical) {
            if hosts.len() >= MAX_ALLOWED_HOSTS {
                return Err(SandboxError::InvalidConfig(format!(
                    "at most {MAX_ALLOWED_HOSTS} allowed hosts are supported"
                )));
            }
            hosts.push(canonical);
        }
    }
    Ok(hosts)
}

/// Public/global IPv4 classification; every special-purpose, private,
/// loopback, link-local, CGNAT, documentation, benchmarking, multicast, and
/// reserved range returns `false`.
pub fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _d] = ip.octets();
    if a == 0 || a == 10 || a == 127 || a >= 224 {
        return false;
    }
    if a == 100 && (64..=127).contains(&b) {
        return false;
    }
    if a == 169 && b == 254 {
        return false;
    }
    if a == 172 && (16..=31).contains(&b) {
        return false;
    }
    if a == 192 && b == 168 {
        return false;
    }
    // 192.0.0.0/24 (IETF protocol assignments), 192.0.2.0/24 (TEST-NET-1)
    if a == 192 && b == 0 && (c == 0 || c == 2) {
        return false;
    }
    // 198.18.0.0/15 (benchmarking), 198.51.100.0/24 (TEST-NET-2)
    if a == 198 && (b == 18 || b == 19) {
        return false;
    }
    if a == 198 && b == 51 && c == 100 {
        return false;
    }
    // 203.0.113.0/24 (TEST-NET-3)
    if a == 203 && b == 0 && c == 113 {
        return false;
    }
    // 192.88.99.0/24 (deprecated 6to4 relay anycast)
    if a == 192 && b == 88 && c == 99 {
        return false;
    }
    true
}

/// Public/global IPv6 classification. Only global-unicast `2000::/3` addresses
/// outside IANA special-purpose ranges are accepted; IPv4-mapped and other
/// IPv4-embedded forms are rejected outright to avoid family-confusion bypasses.
pub fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if ip.to_ipv4_mapped().is_some() {
        return false;
    }
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    let seg = ip.segments();
    // Require global unicast 2000::/3.
    if (seg[0] & 0xe000) != 0x2000 {
        return false;
    }
    // 2001::/23 special-purpose (Teredo, ORCHID, benchmarking, AMT, etc.).
    if seg[0] == 0x2001 && seg[1] <= 0x01ff {
        return false;
    }
    // 2001:db8::/32 documentation.
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return false;
    }
    // 2002::/16 6to4 (can embed private IPv4).
    if seg[0] == 0x2002 {
        return false;
    }
    // 3fff::/20 documentation.
    if seg[0] == 0x3fff && seg[1] <= 0x0fff {
        return false;
    }
    // Unique-local fc00::/7, link-local fe80::/10, site-local fec0::/10 are
    // already outside 2000::/3 but keep the explicit checks for clarity.
    if (seg[0] & 0xfe00) == 0xfc00 || (seg[0] & 0xffc0) == 0xfe80 || (seg[0] & 0xffc0) == 0xfec0 {
        return false;
    }
    true
}

/// Public/global classification for either IP family.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

/// Validate a set of DNS-resolved addresses for one allowlisted host.
///
/// Rejects empty results and rejects the whole host if **any** resolved address
/// is non-public (strict SSRF policy). Duplicate addresses are removed.
pub fn validate_resolved_addrs(addrs: &[IpAddr]) -> Result<Vec<IpAddr>, ProxyReject> {
    if addrs.is_empty() {
        return Err(ProxyReject::DnsFailed);
    }
    let mut out = Vec::new();
    for &ip in addrs {
        if !is_public_ip(ip) {
            return Err(ProxyReject::SsrfBlocked);
        }
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    Ok(out)
}

/// Generate a fresh 256-bit proxy token as 64 lowercase hex characters.
pub fn generate_proxy_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Constant-time equality for fixed-size secrets/tokens. Length differences
/// are folded into the accumulator so no prefix comparison short-circuits.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    let max = a.len().max(b.len());
    for index in 0..max {
        let left = a.get(index).copied().unwrap_or(0);
        let right = b.get(index).copied().unwrap_or(0);
        diff |= usize::from(left ^ right);
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_allowlist_accepts_only_exact_canonical_dns_names() {
        assert_eq!(
            normalize_allowed_host("OpenCode.AI").unwrap(),
            "opencode.ai"
        );
        assert_eq!(
            normalize_allowed_host("api-1.example.com").unwrap(),
            "api-1.example.com"
        );
        assert_eq!(
            parse_allowed_hosts(" OpenCode.AI , api.example.com,opencode.ai ").unwrap(),
            vec!["opencode.ai", "api.example.com"]
        );
        assert!(parse_allowed_hosts("   ").unwrap().is_empty());
        assert!(parse_allowed_hosts("").unwrap().is_empty());

        let long_label = format!("{}.com", "a".repeat(64));
        for bad in [
            "",
            "localhost",
            "example",
            "*.example.com",
            "example.com:443",
            "https://example.com",
            "example.com/path",
            "1.2.3.4",
            "2001:4860:4860::8888",
            "example..com",
            ".example.com",
            "example.com.",
            "exa mple.com",
            "exa\nmple.com",
            "-example.com",
            "example-.com",
            "exämple.com",
            "foo.localhost",
            "0x7f.0.0.1",
            "127.0.0.1",
            long_label.as_str(),
        ] {
            assert!(
                normalize_allowed_host(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn allowlist_count_is_bounded() {
        let raw = (0..=MAX_ALLOWED_HOSTS)
            .map(|i| format!("h{i}.example.com"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(parse_allowed_hosts(&raw).is_err());
    }

    #[test]
    fn ipv4_public_classification_covers_special_ranges() {
        for public in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "172.32.0.1",
            "100.128.0.1",
        ] {
            assert!(
                is_public_ipv4(public.parse().unwrap()),
                "expected public {public}"
            );
        }
        for private in [
            "0.0.0.0",
            "0.255.255.255",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "127.255.255.255",
            "169.254.1.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.9",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            assert!(
                !is_public_ipv4(private.parse().unwrap()),
                "expected non-public {private}"
            );
        }
    }

    #[test]
    fn ipv6_public_classification_covers_special_ranges() {
        for public in [
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "2606:2800:220:1:248:1893:25c8:1946",
        ] {
            assert!(
                is_public_ipv6(public.parse().unwrap()),
                "expected public {public}"
            );
        }
        for private in [
            "::",
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "2001:db8::1",
            "2001::1",
            "2001:2::1",
            "2002:7f00:1::1",
            "3fff::1",
            "64:ff9b::7f00:1",
            "64:ff9b:1::7f00:1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:192.168.1.1",
            "::ffff:8.8.8.8",
            "100::1",
        ] {
            assert!(
                !is_public_ipv6(private.parse().unwrap()),
                "expected non-public {private}"
            );
        }
        // IPv4-mapped addresses are rejected outright, even when mapped to public v4.
        assert!(!is_public_ipv6("::ffff:8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn resolved_addresses_reject_any_non_public_or_empty() {
        let public: IpAddr = "1.1.1.1".parse().unwrap();
        let public6: IpAddr = "2606:4700:4700::1111".parse().unwrap();
        assert_eq!(
            validate_resolved_addrs(&[public, public6, public]).unwrap(),
            vec![public, public6]
        );
        assert_eq!(
            validate_resolved_addrs(&[public, "127.0.0.1".parse().unwrap()]).unwrap_err(),
            ProxyReject::SsrfBlocked
        );
        assert_eq!(
            validate_resolved_addrs(&[]).unwrap_err(),
            ProxyReject::DnsFailed
        );
    }

    #[test]
    fn proxy_tokens_are_256_bit_hex_and_constant_time_compare() {
        let token = generate_proxy_token();
        assert_eq!(token.len(), PROXY_TOKEN_HEX_LEN);
        assert!(
            token
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        let other = generate_proxy_token();
        assert_ne!(token, other);
        assert!(constant_time_eq(token.as_bytes(), token.as_bytes()));
        assert!(!constant_time_eq(token.as_bytes(), other.as_bytes()));
        assert!(!constant_time_eq(token.as_bytes(), &token.as_bytes()[..63]));
        assert!(constant_time_eq(b"", b""));
        assert!(!constant_time_eq(b"a", b""));
    }

    #[test]
    fn reject_codes_are_closed_stable_strings() {
        assert_eq!(ProxyReject::Malformed.as_str(), "proxy_malformed");
        assert_eq!(ProxyReject::AuthFailed.as_str(), "proxy_auth_failed");
        assert_eq!(
            ProxyReject::HostNotAllowed.as_str(),
            "proxy_host_not_allowed"
        );
        assert_eq!(
            ProxyReject::PortNotAllowed.as_str(),
            "proxy_port_not_allowed"
        );
        assert_eq!(ProxyReject::SsrfBlocked.as_str(), "proxy_ssrf_blocked");
        assert_eq!(ProxyReject::DnsFailed.as_str(), "proxy_dns_failed");
        assert_eq!(
            ProxyReject::UpstreamFailed.as_str(),
            "proxy_upstream_failed"
        );
        assert_eq!(
            ProxyReject::TooManyConnections.as_str(),
            "proxy_too_many_connections"
        );
    }

    #[test]
    fn egress_report_is_bounded_and_counts_dropped_events() {
        let mut report = EgressReport::default();
        for _ in 0..MAX_EGRESS_EVENTS + 3 {
            report.push(EgressEvent {
                outcome: EgressOutcome::Rejected,
                host: None,
                port: None,
                reason: Some(ProxyReject::AuthFailed.as_str().to_string()),
                bytes_up: 0,
                bytes_down: 0,
            });
        }
        assert_eq!(report.events.len(), MAX_EGRESS_EVENTS);
        assert_eq!(report.dropped, 3);
    }
}
