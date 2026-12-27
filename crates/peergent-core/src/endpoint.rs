//! Transport endpoint descriptors and pure address validation helpers.
//!
//! A peer can advertise multiple reachable transports (direct Noise/TCP and/or
//! iroh QUIC). These types are transport-agnostic domain data; only the
//! transport crate knows how to dial them.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use serde::{Deserialize, Serialize};

/// Maximum number of endpoints accepted in one descriptor set.
pub const MAX_ENDPOINTS: usize = 8;

/// A dialable transport endpoint advertised by a peer.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "transport", rename_all = "snake_case", deny_unknown_fields)]
pub enum EndpointDescriptor {
    /// Direct Noise_XX over TCP.
    Tcp {
        /// Reachable `host:port` address of the peer's Noise listener.
        addr: String,
    },
    /// iroh QUIC endpoint identified by its Ed25519 public key.
    Iroh {
        /// Base64url (no padding) encoding of the 32-byte Ed25519 endpoint id.
        /// Must equal the owning identity's `ed25519_pub`.
        endpoint_id: String,
        /// Optional home relay URL (`http://` or `https://`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        relay_url: Option<String>,
        /// Optional direct `host:port` UDP socket addresses.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        direct_addrs: Vec<String>,
    },
}

impl EndpointDescriptor {
    /// Build a TCP descriptor.
    pub fn tcp(addr: impl Into<String>) -> Self {
        Self::Tcp { addr: addr.into() }
    }

    /// Build an iroh descriptor.
    pub fn iroh(
        endpoint_id: impl Into<String>,
        relay_url: Option<String>,
        direct_addrs: Vec<String>,
    ) -> Self {
        Self::Iroh {
            endpoint_id: endpoint_id.into(),
            relay_url,
            direct_addrs,
        }
    }

    /// Whether this descriptor is a TCP endpoint.
    pub fn is_tcp(&self) -> bool {
        matches!(self, Self::Tcp { .. })
    }

    /// Whether this descriptor is an iroh endpoint.
    pub fn is_iroh(&self) -> bool {
        matches!(self, Self::Iroh { .. })
    }

    /// Validate the transport-independent shape of this descriptor.
    ///
    /// Key/URL/address parsing that needs transport-specific types is performed
    /// again in `peergent-transport`; this catches malformed or unreachable
    /// obvious cases before anything is signed or dialed.
    pub fn validate_basic(&self) -> Result<(), String> {
        match self {
            Self::Tcp { addr } => {
                let normalized = validate_reachable_addr(addr)?;
                if normalized != *addr {
                    return Err(
                        "tcp address must be normalized without surrounding whitespace".to_string(),
                    );
                }
                if addr.len() > 255 {
                    return Err("tcp address is too long".to_string());
                }
                Ok(())
            }
            Self::Iroh {
                endpoint_id,
                relay_url,
                direct_addrs,
            } => {
                // 32 bytes of unpadded base64url is exactly 43 characters.
                if endpoint_id.len() != 43
                    || !endpoint_id
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                {
                    return Err(
                        "iroh endpoint_id must be a 43-character base64url key string".to_string(),
                    );
                }
                if direct_addrs.len() > 16 {
                    return Err("iroh descriptor has too many direct addresses".to_string());
                }
                let has_relay = match relay_url {
                    Some(url) => {
                        let trimmed = url.trim();
                        if trimmed.is_empty()
                            || trimmed != url
                            || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
                        {
                            return Err("iroh relay_url is invalid".to_string());
                        }
                        if trimmed.len() > 512 {
                            return Err("iroh relay_url is too long".to_string());
                        }
                        let lower = trimmed.to_ascii_lowercase();
                        if !lower.starts_with("https://") && !lower.starts_with("http://") {
                            return Err(
                                "iroh relay_url must start with http:// or https://".to_string()
                            );
                        }
                        let Some((_, rest)) = lower.split_once("://") else {
                            return Err("iroh relay_url has no host".to_string());
                        };
                        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
                        if authority.is_empty()
                            || authority.starts_with(':')
                            || authority.contains('@')
                        {
                            return Err("iroh relay_url has no valid host".to_string());
                        }
                        let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
                            let Some(end) = bracketed.find(']') else {
                                return Err(
                                    "iroh relay_url has an unterminated IPv6 host".to_string()
                                );
                            };
                            let host = &bracketed[..end];
                            let after = &bracketed[end + 1..];
                            let port = if after.is_empty() {
                                None
                            } else {
                                Some(after.strip_prefix(':').ok_or_else(|| {
                                    "iroh relay_url has invalid text after IPv6 host".to_string()
                                })?)
                            };
                            (host, port)
                        } else if let Some((host, port)) = authority.rsplit_once(':') {
                            if host.contains(':') {
                                return Err(
                                    "iroh relay_url IPv6 host must be bracketed".to_string()
                                );
                            }
                            (host, Some(port))
                        } else {
                            (authority, None)
                        };
                        if host.is_empty() {
                            return Err("iroh relay_url has no valid host".to_string());
                        }
                        if let Some(port) = port {
                            let port: u16 = port
                                .parse()
                                .map_err(|_| "iroh relay_url has an invalid port".to_string())?;
                            if port == 0 {
                                return Err("iroh relay_url port must not be zero".to_string());
                            }
                        }
                        true
                    }
                    None => false,
                };
                for addr in direct_addrs {
                    let parsed: SocketAddr = addr
                        .parse()
                        .map_err(|_| "iroh direct address must be an IP:port".to_string())?;
                    if parsed.port() == 0 {
                        return Err("iroh direct address port must not be zero".to_string());
                    }
                    if ip_is_wildcard(parsed.ip()) {
                        return Err(
                            "iroh direct address must be reachable by peers, not a wildcard"
                                .to_string(),
                        );
                    }
                }
                if !has_relay && direct_addrs.is_empty() {
                    return Err(
                        "iroh descriptor needs a relay_url or at least one direct address"
                            .to_string(),
                    );
                }
                Ok(())
            }
        }
    }
}

/// Validate a non-empty, ordered set of peer endpoints.
///
/// At most one descriptor per transport is allowed so dialing and display
/// semantics stay unambiguous.
pub fn validate_endpoint_set(endpoints: &[EndpointDescriptor]) -> Result<(), String> {
    if endpoints.is_empty() {
        return Err("at least one endpoint is required".to_string());
    }
    if endpoints.len() > MAX_ENDPOINTS {
        return Err(format!(
            "too many endpoints ({}, max {MAX_ENDPOINTS})",
            endpoints.len()
        ));
    }
    let mut saw_tcp = false;
    let mut saw_iroh = false;
    for endpoint in endpoints {
        match endpoint {
            EndpointDescriptor::Tcp { .. } => {
                if saw_tcp {
                    return Err("duplicate tcp endpoint descriptor".to_string());
                }
                saw_tcp = true;
            }
            EndpointDescriptor::Iroh { .. } => {
                if saw_iroh {
                    return Err("duplicate iroh endpoint descriptor".to_string());
                }
                saw_iroh = true;
            }
        }
        endpoint.validate_basic()?;
    }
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
pub fn validate_reachable_addr(addr: &str) -> Result<String, String> {
    let addr = addr.trim();
    if addr.is_empty() || addr.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("address must be a reachable host:port".to_string());
    }
    let (host, port) = if addr.starts_with('[') {
        let end = addr
            .find(']')
            .ok_or_else(|| "IPv6 address must be enclosed in brackets".to_string())?;
        let host = &addr[..=end];
        let rest = &addr[end + 1..];
        let port = rest
            .strip_prefix(':')
            .ok_or_else(|| "address must include a :port".to_string())?;
        (host, port)
    } else {
        let (host, port) = addr
            .rsplit_once(':')
            .ok_or_else(|| "address must be a host:port".to_string())?;
        if host.contains(':') {
            return Err("IPv6 addresses must be enclosed in brackets".to_string());
        }
        (host, port)
    };
    if host.is_empty() || host == "[]" {
        return Err("address must have a non-empty host".to_string());
    }
    let port_number: u16 = port
        .parse()
        .map_err(|_| "address has an invalid port".to_string())?;
    if port_number == 0 {
        return Err("address port must not be zero".to_string());
    }
    if is_wildcard_addr(addr) {
        return Err("address must be reachable by peers, not a wildcard".to_string());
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
) -> Result<String, String> {
    if let Some(advertise) = advertise {
        let advertise = advertise.trim();
        return validate_reachable_addr(advertise).map_err(|_| {
            "advertise address must be a reachable host:port (not a wildcard)".to_string()
        });
    }
    if ip_is_wildcard(bound.ip()) {
        return Err(format!(
            "listen address {bound} is a wildcard; pass --advertise <reachable-host:port>"
        ));
    }
    Ok(bound.to_string())
}
