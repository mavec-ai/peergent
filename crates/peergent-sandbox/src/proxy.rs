//! Per-run authenticated HTTP CONNECT egress proxy.
//!
//! The proxy is the only host network path available to a sandboxed harness.
//! It accepts only authenticated `CONNECT host:443 HTTP/1.1`, exact allowlisted
//! DNS hostnames, resolves them on the host side with bounded/abandonable
//! lookup isolation, rejects any non-public address, connects directly to a
//! validated public IP within a total deadline, and records bounded byte-count
//! telemetry. TLS stays end-to-end and opaque.

use std::{
    fmt,
    io::{self, Read, Write},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use zeroize::Zeroize;

use crate::{
    error::SandboxError,
    policy::{
        EgressEvent, EgressOutcome, EgressReport, MAX_PROXY_CONNECTIONS, MAX_PROXY_HANDSHAKE_BYTES,
        MAX_PROXY_HEADERS, MAX_PROXY_LINE_BYTES, PROXY_HANDSHAKE_TIMEOUT_MS, ProxyReject,
        constant_time_eq, generate_proxy_token, normalize_allowed_host, validate_resolved_addrs,
    },
};

const READ_POLL_TIMEOUT: Duration = Duration::from_millis(200);
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const CONNECT_TIMEOUT: Duration = Duration::from_millis(crate::policy::PROXY_CONNECT_TIMEOUT_MS);
const DNS_WAIT_POLL: Duration = Duration::from_millis(100);
const MAX_ABANDONED_DNS_LOOKUPS: usize = 4;

const RESPONSE_OK: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";
const RESPONSE_BAD_REQUEST: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const RESPONSE_FORBIDDEN: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Secret token wrapper with zeroizing drop and redacted Debug.
pub(crate) struct SecretToken(String);

impl SecretToken {
    fn generate() -> Self {
        Self(generate_proxy_token())
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl Drop for SecretToken {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

/// Endpoint the host proxy listens on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyEndpoint {
    /// Loopback TCP listener (used directly by tests/other backends).
    Tcp(SocketAddr),
    /// Private Unix stream socket (Linux relay path).
    Unix(PathBuf),
}

/// Low-level bidirectional stream used by the proxy and test connectors.
pub trait RelayStream: Read + Write + Send {
    /// Set read timeout.
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
    /// Set write timeout.
    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
    /// Make the stream blocking or non-blocking.
    fn set_blocking(&self, blocking: bool) -> io::Result<()>;
    /// Clone the handle for the opposite relay direction.
    fn try_clone_box(&self) -> io::Result<Box<dyn RelayStream>>;
    /// Shutdown the write half.
    fn shutdown_write(&self) -> io::Result<()>;
    /// Shutdown both halves.
    fn shutdown_both(&self) -> io::Result<()>;
}

impl RelayStream for TcpStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, timeout)
    }
    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_write_timeout(self, timeout)
    }
    fn set_blocking(&self, blocking: bool) -> io::Result<()> {
        TcpStream::set_nonblocking(self, !blocking)
    }
    fn try_clone_box(&self) -> io::Result<Box<dyn RelayStream>> {
        Ok(Box::new(self.try_clone()?))
    }
    fn shutdown_write(&self) -> io::Result<()> {
        self.shutdown(std::net::Shutdown::Write)
    }
    fn shutdown_both(&self) -> io::Result<()> {
        self.shutdown(std::net::Shutdown::Both)
    }
}

impl RelayStream for UnixStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        UnixStream::set_read_timeout(self, timeout)
    }
    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        UnixStream::set_write_timeout(self, timeout)
    }
    fn set_blocking(&self, blocking: bool) -> io::Result<()> {
        UnixStream::set_nonblocking(self, !blocking)
    }
    fn try_clone_box(&self) -> io::Result<Box<dyn RelayStream>> {
        Ok(Box::new(self.try_clone()?))
    }
    fn shutdown_write(&self) -> io::Result<()> {
        self.shutdown(std::net::Shutdown::Write)
    }
    fn shutdown_both(&self) -> io::Result<()> {
        self.shutdown(std::net::Shutdown::Both)
    }
}

/// Destination connector abstraction (real system resolver in production,
/// deterministic test double in unit tests).
pub trait Connector: Send + Sync {
    /// Resolve an allowlisted host to addresses (validated by proxy).
    fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, ProxyReject>;
    /// Connect to one of the validated public addresses on `port`.
    fn connect(
        &self,
        host: &str,
        addrs: &[IpAddr],
        port: u16,
    ) -> Result<Box<dyn RelayStream>, ProxyReject>;
}

struct SystemConnector;

impl Connector for SystemConnector {
    fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, ProxyReject> {
        let resolved = (host, 443u16)
            .to_socket_addrs()
            .map_err(|_| ProxyReject::DnsFailed)?;
        let mut addrs = Vec::new();
        for addr in resolved.take(32) {
            addrs.push(addr.ip());
        }
        validate_resolved_addrs(&addrs)
    }

    fn connect(
        &self,
        _host: &str,
        addrs: &[IpAddr],
        port: u16,
    ) -> Result<Box<dyn RelayStream>, ProxyReject> {
        // Total bounded deadline across all resolved addresses; never re-resolves.
        let deadline = Instant::now() + CONNECT_TIMEOUT;
        for ip in addrs {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let addr = SocketAddr::new(*ip, port);
            match TcpStream::connect_timeout(&addr, remaining) {
                Ok(stream) => {
                    let _ = stream.set_nodelay(true);
                    return Ok(Box::new(stream));
                }
                Err(err) if err.kind() == io::ErrorKind::TimedOut => break,
                Err(_) => continue,
            }
        }
        Err(ProxyReject::UpstreamFailed)
    }
}

/// Shared per-proxy runtime state.
struct ProxyShared {
    allowlist: Vec<String>,
    token: Arc<SecretToken>,
    connector: Arc<dyn Connector>,
    events: Arc<Mutex<EgressReport>>,
    stop: Arc<AtomicBool>,
    active: Arc<AtomicUsize>,
    dns_in_flight: Arc<AtomicUsize>,
}

impl ProxyShared {
    fn record(&self, event: EgressEvent) {
        let mut events = lock(&self.events);
        events.push(event);
    }

    fn reject(&self, reason: ProxyReject) {
        self.record(EgressEvent {
            outcome: EgressOutcome::Rejected,
            host: None,
            port: None,
            reason: Some(reason.as_str().to_string()),
            bytes_up: 0,
            bytes_down: 0,
        });
    }
}

enum Listener {
    Tcp(TcpListener),
    Unix {
        listener: UnixListener,
        path: PathBuf,
    },
}

impl Listener {
    fn accept(&self) -> io::Result<Option<Box<dyn RelayStream>>> {
        match self {
            Listener::Tcp(listener) => match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    Ok(Some(Box::new(stream)))
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(None),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => Ok(None),
                Err(err) => Err(err),
            },
            Listener::Unix { listener, .. } => match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    Ok(Some(Box::new(stream)))
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(None),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => Ok(None),
                Err(err) => Err(err),
            },
        }
    }

    fn cleanup(&self) {
        if let Listener::Unix { path, .. } = self {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Per-run authenticated egress proxy.
pub struct EgressProxy {
    endpoint: ProxyEndpoint,
    token: Arc<SecretToken>,
    allowlist: Vec<String>,
    events: Arc<Mutex<EgressReport>>,
    stop: Arc<AtomicBool>,
    supervisor: Option<JoinHandle<()>>,
}

impl fmt::Debug for EgressProxy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EgressProxy")
            .field("endpoint", &self.endpoint)
            .field("allowlist", &self.allowlist)
            .field("token", &"<redacted>")
            .finish()
    }
}

impl EgressProxy {
    /// Start a loopback TCP proxy bound to `127.0.0.1:0`.
    pub fn start_tcp(allowed_hosts: Vec<String>) -> Result<(Self, SocketAddr), SandboxError> {
        let allowlist = normalize_allowlist(allowed_hosts)?;
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .map_err(|_| SandboxError::Proxy("failed to bind loopback proxy".to_string()))?;
        listener
            .set_nonblocking(true)
            .map_err(|_| SandboxError::Proxy("failed to configure loopback proxy".to_string()))?;
        let addr = listener.local_addr().map_err(|_| {
            SandboxError::Proxy("failed to read loopback proxy address".to_string())
        })?;
        let proxy = Self::start_with_listener(
            Listener::Tcp(listener),
            ProxyEndpoint::Tcp(addr),
            allowlist,
            Arc::new(SystemConnector),
        )?;
        Ok((proxy, addr))
    }

    /// Start a Unix-socket proxy at a caller-owned private path.
    pub fn start_unix(allowed_hosts: Vec<String>, path: &Path) -> Result<Self, SandboxError> {
        let allowlist = normalize_allowlist(allowed_hosts)?;
        if path.exists() {
            return Err(SandboxError::Proxy(
                "proxy socket path already exists".to_string(),
            ));
        }
        let listener = UnixListener::bind(path)
            .map_err(|_| SandboxError::Proxy("failed to bind proxy socket".to_string()))?;
        if let Err(err) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
            let _ = std::fs::remove_file(path);
            return Err(SandboxError::Proxy(format!(
                "failed to secure proxy socket permissions: {}",
                err.kind()
            )));
        }
        if let Err(err) = listener.set_nonblocking(true) {
            let _ = std::fs::remove_file(path);
            return Err(SandboxError::Proxy(format!(
                "failed to configure proxy socket: {}",
                err.kind()
            )));
        }
        Self::start_with_listener(
            Listener::Unix {
                listener,
                path: path.to_path_buf(),
            },
            ProxyEndpoint::Unix(path.to_path_buf()),
            allowlist,
            Arc::new(SystemConnector),
        )
    }

    fn start_with_listener(
        listener: Listener,
        endpoint: ProxyEndpoint,
        allowlist: Vec<String>,
        connector: Arc<dyn Connector>,
    ) -> Result<Self, SandboxError> {
        let token = Arc::new(SecretToken::generate());
        let events = Arc::new(Mutex::new(EgressReport::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let active = Arc::new(AtomicUsize::new(0));
        let dns_in_flight = Arc::new(AtomicUsize::new(0));
        let shared = Arc::new(ProxyShared {
            allowlist: allowlist.clone(),
            token: token.clone(),
            connector,
            events: events.clone(),
            stop: stop.clone(),
            active,
            dns_in_flight,
        });
        let supervisor = thread::Builder::new()
            .name("peergent-egress-proxy".to_string())
            .spawn(move || supervise(listener, shared))
            .map_err(|_| SandboxError::Proxy("failed to start proxy thread".to_string()))?;
        Ok(Self {
            endpoint,
            token,
            allowlist,
            events,
            stop,
            supervisor: Some(supervisor),
        })
    }

    /// Proxy listening endpoint.
    pub fn endpoint(&self) -> &ProxyEndpoint {
        &self.endpoint
    }

    /// Effective canonical allowlist.
    pub fn allowlist(&self) -> &[String] {
        &self.allowlist
    }

    /// Loopback address when bound on TCP.
    pub fn tcp_addr(&self) -> Option<SocketAddr> {
        match self.endpoint {
            ProxyEndpoint::Tcp(addr) => Some(addr),
            ProxyEndpoint::Unix(_) => None,
        }
    }

    /// Unix socket path when bound on Unix.
    pub fn unix_path(&self) -> Option<&Path> {
        match &self.endpoint {
            ProxyEndpoint::Unix(path) => Some(path.as_path()),
            ProxyEndpoint::Tcp(_) => None,
        }
    }

    /// Proxy URL (with credentials) for a harness using the TCP endpoint.
    #[allow(dead_code)]
    pub(crate) fn tcp_proxy_url(&self) -> Result<String, SandboxError> {
        let Some(addr) = self.tcp_addr() else {
            return Err(SandboxError::Proxy(
                "TCP proxy URL requested for Unix proxy".to_string(),
            ));
        };
        Ok(format!(
            "http://peergent:{}@127.0.0.1:{}",
            self.token.as_str(),
            addr.port()
        ))
    }

    /// Write the per-run proxy token to a fresh 0600 file for the Linux relay.
    pub fn write_token_file(&self, path: &Path) -> Result<(), SandboxError> {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|_| SandboxError::Proxy("failed to create proxy token file".to_string()))?;
        file.write_all(self.token.as_str().as_bytes())
            .map_err(|_| SandboxError::Proxy("failed to write proxy token file".to_string()))?;
        file.sync_all()
            .map_err(|_| SandboxError::Proxy("failed to sync proxy token file".to_string()))?;
        Ok(())
    }

    fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.supervisor.take() {
            let _ = handle.join();
        }
    }

    /// Stop accepting/relaying and return bounded telemetry.
    pub fn shutdown(mut self) -> EgressReport {
        self.stop_and_join();
        lock(&self.events).clone()
    }

    /// Snapshot events without stopping (used by tests/observability).
    pub fn report_snapshot(&self) -> EgressReport {
        lock(&self.events).clone()
    }
}

impl Drop for EgressProxy {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

fn normalize_allowlist(hosts: Vec<String>) -> Result<Vec<String>, SandboxError> {
    let mut out = Vec::new();
    for host in hosts {
        let canonical = normalize_allowed_host(&host)?;
        if !out.contains(&canonical) {
            if out.len() >= crate::policy::MAX_ALLOWED_HOSTS {
                return Err(SandboxError::InvalidConfig(format!(
                    "at most {} allowed hosts are supported",
                    crate::policy::MAX_ALLOWED_HOSTS
                )));
            }
            out.push(canonical);
        }
    }
    Ok(out)
}

struct ActiveGuard {
    active: Arc<AtomicUsize>,
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}

fn supervise(listener: Listener, shared: Arc<ProxyShared>) {
    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    while !shared.stop.load(Ordering::SeqCst) {
        workers.retain(|handle| !handle.is_finished());
        match listener.accept() {
            Ok(Some(stream)) => {
                let previous = shared.active.fetch_add(1, Ordering::SeqCst);
                if previous >= MAX_PROXY_CONNECTIONS {
                    shared.active.fetch_sub(1, Ordering::SeqCst);
                    shared.reject(ProxyReject::TooManyConnections);
                    let _ = stream.shutdown_both();
                    continue;
                }
                let guard = ActiveGuard {
                    active: shared.active.clone(),
                };
                let worker_shared = shared.clone();
                let handle = thread::Builder::new()
                    .name("peergent-egress-worker".to_string())
                    .spawn(move || {
                        let _guard = guard;
                        handle_connection(stream, &worker_shared);
                    });
                if let Ok(handle) = handle {
                    workers.push(handle);
                }
            }
            Ok(None) => thread::sleep(Duration::from_millis(5)),
            Err(_) => thread::sleep(Duration::from_millis(10)),
        }
    }
    for worker in workers {
        let _ = worker.join();
    }
    listener.cleanup();
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedHead {
    host: String,
    port: u16,
    auth_values: Vec<String>,
}

fn handle_connection(mut client: Box<dyn RelayStream>, shared: &ProxyShared) {
    let _ = client.set_read_timeout(Some(READ_POLL_TIMEOUT));
    let _ = client.set_write_timeout(Some(WRITE_TIMEOUT));
    let (head, initial_data) = match read_connect_head(&mut *client, &shared.stop) {
        HeadRead::Ready(head, initial) => (head, initial),
        HeadRead::Stopped => return,
        HeadRead::Malformed => {
            let _ = client.write_all(RESPONSE_BAD_REQUEST);
            shared.reject(ProxyReject::Malformed);
            let _ = client.shutdown_both();
            return;
        }
    };
    let parsed = match parse_connect_head(&head) {
        Ok(parsed) => parsed,
        Err(ParseError::Malformed) => {
            let _ = client.write_all(RESPONSE_BAD_REQUEST);
            shared.reject(ProxyReject::Malformed);
            let _ = client.shutdown_both();
            return;
        }
        Err(ParseError::AuthFailed) => {
            let _ = client.write_all(RESPONSE_FORBIDDEN);
            shared.reject(ProxyReject::AuthFailed);
            let _ = client.shutdown_both();
            return;
        }
    };
    if !authorize(&parsed.auth_values, shared.token.as_str()) {
        let _ = client.write_all(RESPONSE_FORBIDDEN);
        shared.reject(ProxyReject::AuthFailed);
        let _ = client.shutdown_both();
        return;
    }
    if parsed.port != 443 {
        let _ = client.write_all(RESPONSE_FORBIDDEN);
        shared.reject(ProxyReject::PortNotAllowed);
        let _ = client.shutdown_both();
        return;
    }
    let Ok(canonical_host) = normalize_allowed_host(&parsed.host.to_ascii_lowercase()) else {
        let _ = client.write_all(RESPONSE_FORBIDDEN);
        shared.reject(ProxyReject::HostNotAllowed);
        let _ = client.shutdown_both();
        return;
    };
    if !shared
        .allowlist
        .iter()
        .any(|allowed| constant_time_eq(allowed.as_bytes(), canonical_host.as_bytes()))
    {
        let _ = client.write_all(RESPONSE_FORBIDDEN);
        shared.reject(ProxyReject::HostNotAllowed);
        let _ = client.shutdown_both();
        return;
    }
    let addrs = match resolve_with_stop(shared, &canonical_host) {
        DnsOutcome::Resolved(addrs) => addrs,
        DnsOutcome::Rejected(reason) => {
            let _ = client.write_all(RESPONSE_FORBIDDEN);
            if !shared.stop.load(Ordering::SeqCst) {
                shared.reject(reason);
            }
            let _ = client.shutdown_both();
            return;
        }
        DnsOutcome::Stopped => {
            let _ = client.shutdown_both();
            return;
        }
    };
    let mut upstream = match connect_with_stop(shared, &canonical_host, &addrs) {
        ConnectOutcome::Connected(stream) => stream,
        ConnectOutcome::Rejected(reason) => {
            if shared.stop.load(Ordering::SeqCst) {
                let _ = client.shutdown_both();
                return;
            }
            let _ = client.write_all(RESPONSE_FORBIDDEN);
            shared.reject(reason);
            let _ = client.shutdown_both();
            return;
        }
        ConnectOutcome::Stopped => {
            let _ = client.shutdown_both();
            return;
        }
    };
    let _ = upstream.set_read_timeout(Some(READ_POLL_TIMEOUT));
    let _ = upstream.set_write_timeout(Some(WRITE_TIMEOUT));
    if client.write_all(RESPONSE_OK).is_err() {
        let _ = client.shutdown_both();
        let _ = upstream.shutdown_both();
        shared.record(EgressEvent {
            outcome: EgressOutcome::Allowed,
            host: Some(canonical_host),
            port: Some(443),
            reason: None,
            bytes_up: 0,
            bytes_down: 0,
        });
        return;
    }

    let mut bytes_up: u64 = 0;
    let mut bytes_down: u64 = 0;
    if !initial_data.is_empty() {
        let (written, complete) = write_counted(&mut *upstream, &initial_data);
        bytes_up = bytes_up.saturating_add(written);
        if !complete {
            let _ = client.shutdown_both();
            shared.record(EgressEvent {
                outcome: EgressOutcome::Allowed,
                host: Some(canonical_host),
                port: Some(443),
                reason: None,
                bytes_up,
                bytes_down,
            });
            return;
        }
    }

    match (client.try_clone_box(), upstream.try_clone_box()) {
        (Ok(mut client_reader), Ok(mut upstream_writer)) => {
            let stop = shared.stop.clone();
            let mut client_writer = client;
            let mut upstream_reader = upstream;
            let upload = thread::Builder::new()
                .name("peergent-egress-upload".to_string())
                .spawn(move || copy_direction(&mut *client_reader, &mut *upstream_writer, &stop))
                .ok();
            let down = copy_direction(&mut *upstream_reader, &mut *client_writer, &shared.stop);
            if let Some(upload) = upload
                && let Ok(Ok(up)) = upload.join()
            {
                bytes_up = bytes_up.saturating_add(up);
            }
            if let Ok(down) = down {
                bytes_down = bytes_down.saturating_add(down);
            }
        }
        _ => {
            let _ = client.shutdown_both();
            let _ = upstream.shutdown_both();
        }
    }
    shared.record(EgressEvent {
        outcome: EgressOutcome::Allowed,
        host: Some(canonical_host),
        port: Some(443),
        reason: None,
        bytes_up,
        bytes_down,
    });
}

enum ConnectOutcome {
    Connected(Box<dyn RelayStream>),
    Rejected(ProxyReject),
    Stopped,
}

/// Run the TCP connect on a detached worker with a bounded stop-aware wait, so
/// an in-flight kernel connect (up to the 5 s deadline) cannot block proxy
/// shutdown. The production connector itself also enforces the total deadline.
fn connect_with_stop(shared: &ProxyShared, host: &str, addrs: &[IpAddr]) -> ConnectOutcome {
    let connector = shared.connector.clone();
    let host_owned = host.to_string();
    let addrs_owned = addrs.to_vec();
    let (sender, receiver) = std::sync::mpsc::channel();
    if thread::Builder::new()
        .name("peergent-egress-connect".to_string())
        .spawn(move || {
            let result = connector.connect(&host_owned, &addrs_owned, 443);
            let _ = sender.send(result);
        })
        .is_err()
    {
        return ConnectOutcome::Rejected(ProxyReject::UpstreamFailed);
    }
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    loop {
        if shared.stop.load(Ordering::SeqCst) {
            return ConnectOutcome::Stopped;
        }
        if Instant::now() >= deadline {
            return ConnectOutcome::Rejected(ProxyReject::UpstreamFailed);
        }
        match receiver.recv_timeout(DNS_WAIT_POLL) {
            Ok(Ok(stream)) => return ConnectOutcome::Connected(stream),
            Ok(Err(reason)) => return ConnectOutcome::Rejected(reason),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return ConnectOutcome::Rejected(ProxyReject::UpstreamFailed);
            }
        }
    }
}

enum DnsOutcome {
    Resolved(Vec<IpAddr>),
    Rejected(ProxyReject),
    Stopped,
}

struct DnsPermit {
    in_flight: Arc<AtomicUsize>,
}

impl Drop for DnsPermit {
    fn drop(&mut self) {
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Resolve on a detached worker with a bounded wait so a stuck system resolver
/// can never block proxy shutdown/deadlock. At most 4 abandoned lookups exist.
fn resolve_with_stop(shared: &ProxyShared, host: &str) -> DnsOutcome {
    let previous = shared.dns_in_flight.fetch_add(1, Ordering::SeqCst);
    if previous >= MAX_ABANDONED_DNS_LOOKUPS {
        shared.dns_in_flight.fetch_sub(1, Ordering::SeqCst);
        return DnsOutcome::Rejected(ProxyReject::DnsFailed);
    }
    let permit = DnsPermit {
        in_flight: shared.dns_in_flight.clone(),
    };
    let (sender, receiver) = std::sync::mpsc::channel();
    let connector = shared.connector.clone();
    let host_owned = host.to_string();
    let _ = thread::Builder::new()
        .name("peergent-egress-dns".to_string())
        .spawn(move || {
            let result = connector
                .resolve(&host_owned)
                .and_then(|addrs| validate_resolved_addrs(&addrs));
            let _ = sender.send(result);
            drop(permit);
        });
    let deadline = Instant::now() + Duration::from_millis(PROXY_HANDSHAKE_TIMEOUT_MS);
    loop {
        if shared.stop.load(Ordering::SeqCst) {
            return DnsOutcome::Stopped;
        }
        if Instant::now() >= deadline {
            return DnsOutcome::Rejected(ProxyReject::DnsFailed);
        }
        match receiver.recv_timeout(DNS_WAIT_POLL) {
            Ok(Ok(addrs)) => return DnsOutcome::Resolved(addrs),
            Ok(Err(reason)) => return DnsOutcome::Rejected(reason),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return DnsOutcome::Rejected(ProxyReject::DnsFailed);
            }
        }
    }
}

/// Write all bytes, returning the exact number of bytes accepted by the peer
/// (including partial writes before an error) and whether the write completed.
fn write_counted(writer: &mut dyn RelayStream, mut data: &[u8]) -> (u64, bool) {
    let mut total = 0u64;
    while !data.is_empty() {
        match writer.write(data) {
            Ok(0) => return (total, false),
            Ok(n) => {
                total = total.saturating_add(n as u64);
                data = &data[n..];
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return (total, false),
        }
    }
    (total, true)
}

fn copy_direction(
    reader: &mut dyn RelayStream,
    writer: &mut dyn RelayStream,
    stop: &AtomicBool,
) -> io::Result<u64> {
    let mut buffer = [0u8; 16 * 1024];
    let mut total: u64 = 0;
    loop {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        match reader.read(&mut buffer) {
            Ok(0) => {
                let _ = writer.shutdown_write();
                break;
            }
            Ok(n) => {
                let (written, complete) = write_counted(writer, &buffer[..n]);
                total = total.saturating_add(written);
                if !complete {
                    break;
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => break,
        }
    }
    Ok(total)
}

enum HeadRead {
    Ready(Vec<u8>, Vec<u8>),
    Malformed,
    Stopped,
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

fn read_connect_head(stream: &mut dyn RelayStream, stop: &AtomicBool) -> HeadRead {
    let deadline = Instant::now() + Duration::from_millis(PROXY_HANDSHAKE_TIMEOUT_MS);
    let mut buffer = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    loop {
        if stop.load(Ordering::SeqCst) {
            return HeadRead::Stopped;
        }
        if Instant::now() > deadline {
            return HeadRead::Malformed;
        }
        if let Some(pos) = find_header_end(&buffer) {
            let remaining = buffer.split_off(pos + 4);
            return HeadRead::Ready(buffer, remaining);
        }
        if buffer.len() >= MAX_PROXY_HANDSHAKE_BYTES {
            return HeadRead::Malformed;
        }
        match stream.read(&mut chunk) {
            Ok(0) => return HeadRead::Malformed,
            Ok(n) => {
                buffer.extend_from_slice(&chunk[..n]);
                if buffer.len() > MAX_PROXY_HANDSHAKE_BYTES {
                    return HeadRead::Malformed;
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => return HeadRead::Malformed,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ParseError {
    Malformed,
    AuthFailed,
}

/// Strictly parse the CONNECT head: CRLF-only ASCII, single spaces on the
/// request line, `CONNECT host:port HTTP/1.1`, bounded headers, no obs-fold,
/// no control characters/tabs, no body headers, no duplicate auth headers.
fn parse_connect_head(head: &[u8]) -> Result<ParsedHead, ParseError> {
    if head.len() > MAX_PROXY_HANDSHAKE_BYTES || head.is_empty() {
        return Err(ParseError::Malformed);
    }
    if !head.is_ascii()
        || head.contains(&0)
        || head.iter().any(|&b| b < 0x20 && b != b'\r' && b != b'\n')
    {
        return Err(ParseError::Malformed);
    }
    let Some(body) = head.strip_suffix(b"\r\n\r\n") else {
        return Err(ParseError::Malformed);
    };
    // Reject bare CR/LF or empty lines inside the header section.
    let mut index = 0usize;
    while index < body.len() {
        match body[index] {
            b'\r' => {
                if body.get(index + 1) == Some(&b'\n') {
                    index += 2;
                } else {
                    return Err(ParseError::Malformed);
                }
            }
            b'\n' => return Err(ParseError::Malformed),
            _ => index += 1,
        }
    }
    let text = std::str::from_utf8(body).map_err(|_| ParseError::Malformed)?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next().ok_or(ParseError::Malformed)?;
    if request_line.is_empty() || request_line.len() > MAX_PROXY_LINE_BYTES {
        return Err(ParseError::Malformed);
    }
    let parts: Vec<&str> = request_line.split(' ').collect();
    if parts.len() != 3 || parts.iter().any(|part| part.is_empty()) {
        return Err(ParseError::Malformed);
    }
    if parts[0] != "CONNECT" || parts[2] != "HTTP/1.1" {
        return Err(ParseError::Malformed);
    }
    let target = parts[1];
    if target
        .bytes()
        .any(|b| !(b.is_ascii_alphanumeric() || b".:-_".contains(&b)))
    {
        return Err(ParseError::Malformed);
    }
    let mut target_parts = target.split(':');
    let host = target_parts.next().ok_or(ParseError::Malformed)?;
    let port_raw = target_parts.next().ok_or(ParseError::Malformed)?;
    if target_parts.next().is_some() || host.is_empty() || port_raw.is_empty() {
        return Err(ParseError::Malformed);
    }
    if port_raw.starts_with('0') || !port_raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseError::Malformed);
    }
    let port: u16 = port_raw.parse().map_err(|_| ParseError::Malformed)?;
    if port == 0 {
        return Err(ParseError::Malformed);
    }

    let mut header_count = 0usize;
    let mut auth_values = Vec::new();
    for line in lines {
        if line.is_empty() {
            return Err(ParseError::Malformed);
        }
        header_count += 1;
        if header_count > MAX_PROXY_HEADERS || line.len() > MAX_PROXY_LINE_BYTES {
            return Err(ParseError::Malformed);
        }
        if line.contains('\t') || line.starts_with(' ') {
            return Err(ParseError::Malformed);
        }
        let (name, value) = line.split_once(':').ok_or(ParseError::Malformed)?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            return Err(ParseError::Malformed);
        }
        if name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("expect")
        {
            return Err(ParseError::Malformed);
        }
        let value = value.trim_matches(' ');
        if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(ParseError::Malformed);
        }
        if name.eq_ignore_ascii_case("proxy-authorization") {
            if value.is_empty() {
                return Err(ParseError::Malformed);
            }
            if !auth_values.is_empty() {
                return Err(ParseError::AuthFailed);
            }
            auth_values.push(value.to_string());
        }
    }
    Ok(ParsedHead {
        host: host.to_string(),
        port,
        auth_values,
    })
}

fn authorize(values: &[String], token: &str) -> bool {
    if values.len() != 1 {
        return false;
    }
    let value = &values[0];
    let Some((scheme, credentials)) = value.split_once(' ') else {
        return false;
    };
    if credentials.is_empty() || credentials.contains(' ') {
        return false;
    }
    if scheme.eq_ignore_ascii_case("bearer") {
        return constant_time_eq(credentials.as_bytes(), token.as_bytes());
    }
    if scheme.eq_ignore_ascii_case("basic") {
        let Ok(decoded) = BASE64.decode(credentials) else {
            return false;
        };
        let Ok(decoded) = std::str::from_utf8(&decoded) else {
            return false;
        };
        let Some((user, password)) = decoded.split_once(':') else {
            return false;
        };
        if user != "peergent" {
            return false;
        }
        return constant_time_eq(password.as_bytes(), token.as_bytes());
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::MAX_EGRESS_EVENTS;

    type ConnectLog = Arc<Mutex<Vec<(String, Vec<IpAddr>, u16)>>>;

    #[derive(Clone)]
    struct TestConnector {
        resolved: Result<Vec<IpAddr>, ProxyReject>,
        connect_to: Option<SocketAddr>,
        connect_requests: ConnectLog,
    }

    impl Connector for TestConnector {
        fn resolve(&self, _host: &str) -> Result<Vec<IpAddr>, ProxyReject> {
            self.resolved.clone()
        }
        fn connect(
            &self,
            host: &str,
            addrs: &[IpAddr],
            port: u16,
        ) -> Result<Box<dyn RelayStream>, ProxyReject> {
            lock(&self.connect_requests).push((host.to_string(), addrs.to_vec(), port));
            let addr = self.connect_to.ok_or(ProxyReject::UpstreamFailed)?;
            let stream = TcpStream::connect(addr).map_err(|_| ProxyReject::UpstreamFailed)?;
            Ok(Box::new(stream))
        }
    }

    fn test_proxy(
        hosts: &[&str],
        resolved: Result<Vec<IpAddr>, ProxyReject>,
        connect_to: Option<SocketAddr>,
    ) -> (EgressProxy, SocketAddr, ConnectLog) {
        let allowlist =
            normalize_allowlist(hosts.iter().map(|h| (*h).to_string()).collect()).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let connector = Arc::new(TestConnector {
            resolved,
            connect_to,
            connect_requests: requests.clone(),
        });
        let proxy = EgressProxy::start_with_listener(
            Listener::Tcp(listener),
            ProxyEndpoint::Tcp(addr),
            allowlist,
            connector,
        )
        .unwrap();
        (proxy, addr, requests)
    }

    fn start_echo() -> (SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            for stream in listener.incoming().take(1) {
                let Ok(mut stream) = stream else { continue };
                let mut buf = [0u8; 1024];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        });
        (addr, handle)
    }

    fn basic(token: &str) -> String {
        BASE64.encode(format!("peergent:{token}"))
    }

    fn exchange(addr: SocketAddr, request: &[u8]) -> (String, Vec<u8>) {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream.write_all(request).unwrap();
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(_) => break,
            }
        }
        let split = out
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|p| p + 4)
            .unwrap_or(out.len());
        (
            String::from_utf8_lossy(&out[..split]).to_string(),
            out[split..].to_vec(),
        )
    }

    #[test]
    fn parser_accepts_strict_connect_and_rejects_malformed() {
        let head = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
        assert_eq!(
            parse_connect_head(head).unwrap(),
            ParsedHead {
                host: "example.com".to_string(),
                port: 443,
                auth_values: Vec::new()
            }
        );
        for bad in [
            b"GET http://x/ HTTP/1.1\r\n\r\n".as_slice(),
            b"CONNECT example.com:443 HTTP/2\r\n\r\n",
            b"CONNECT example.com HTTP/1.1\r\n\r\n",
            b"CONNECT  example.com:443 HTTP/1.1\r\n\r\n",
            b"CONNECT example.com:443  HTTP/1.1\r\n\r\n",
            b"CONNECT user@example.com:443 HTTP/1.1\r\n\r\n",
            b"CONNECT example.com:0 HTTP/1.1\r\n\r\n",
            b"CONNECT example.com:0443 HTTP/1.1\r\n\r\n",
            b"CONNECT example.com:+443 HTTP/1.1\r\n\r\n",
            b"CONNECT example.com:443 HTTP/1.1\r\n\tHost: x\r\n\r\n",
            b"CONNECT example.com:443 HTTP/1.1\r\nHost : x\r\n\r\n",
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: a\tb\r\n\r\n",
            b"CONNECT example.com:443 HTTP/1.1\r\nContent-Length: 1\r\n\r\n",
            b"CONNECT example.com:443 HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"CONNECT example.com:443 HTTP/1.1\r\nX: y\n\r\n",
            b"CONNECT example.com:443 HTTP/1.0\r\n\r\n",
            b" CONNECT example.com:443 HTTP/1.1\r\n\r\n",
            b"CONNECT example.com:443 HTTP/1.1\r\nX: y\r\n\r\nEXTRA",
        ] {
            assert!(
                parse_connect_head(bad).is_err(),
                "expected rejection for {:?}",
                String::from_utf8_lossy(bad)
            );
        }
        let many = format!(
            "CONNECT example.com:443 HTTP/1.1\r\n{}\r\n\r\n",
            "X: y\r\n".repeat(MAX_PROXY_HEADERS + 1)
        );
        assert!(parse_connect_head(many.as_bytes()).is_err());
        let long_line = format!(
            "CONNECT example.com:443 HTTP/1.1\r\nX: {}\r\n\r\n",
            "a".repeat(MAX_PROXY_LINE_BYTES)
        );
        assert!(parse_connect_head(long_line.as_bytes()).is_err());
        let dup_auth = b"CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic a\r\nproxy-authorization: Basic b\r\n\r\n";
        assert_eq!(parse_connect_head(dup_auth), Err(ParseError::AuthFailed));
        // Port 80 parses structurally; policy rejects it as PortNotAllowed.
        assert_eq!(
            parse_connect_head(b"CONNECT example.com:80 HTTP/1.1\r\n\r\n")
                .unwrap()
                .port,
            80
        );
    }

    #[test]
    fn authorize_accepts_basic_and_bearer_only_for_exact_token() {
        let token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert!(authorize(&[format!("Basic {}", basic(token))], token));
        assert!(authorize(&[format!("basic {}", basic(token))], token));
        assert!(authorize(&[format!("Bearer {token}")], token));
        assert!(!authorize(&[format!("Bearer {}", "f".repeat(64))], token));
        assert!(!authorize(
            &[format!("Basic {}", BASE64.encode("other:bad"))],
            token
        ));
        assert!(!authorize(
            &[format!("Basic {}", basic(&token[..63]))],
            token
        ));
        assert!(!authorize(&[format!("Bearer {token}")], &token[..63]));
        assert!(!authorize(&["Bearer".to_string()], token));
        assert!(!authorize(&[], token));
        assert!(!authorize(
            &[format!("Bearer {token}"), format!("Bearer {token}")],
            token
        ));
        assert!(!authorize(&[format!("Bearer {token} extra")], token));
    }

    #[test]
    fn reject_paths_send_generic_403_and_never_call_connector() {
        let public: IpAddr = "1.1.1.1".parse().unwrap();
        let (proxy, addr, requests) = test_proxy(&["opencode.ai"], Ok(vec![public]), None);
        let token = proxy.token.as_str().to_string();

        let (head, _) = exchange(
            addr,
            b"CONNECT opencode.ai:443 HTTP/1.1\r\nProxy-Authorization: Basic eA==\r\n\r\n",
        );
        assert!(head.starts_with("HTTP/1.1 403"), "{head}");
        assert!(requests.lock().unwrap().is_empty());

        let req = format!(
            "CONNECT evil.example:443 HTTP/1.1\r\nProxy-Authorization: Basic {}\r\n\r\n",
            basic(&token)
        );
        let (head, _) = exchange(addr, req.as_bytes());
        assert!(head.starts_with("HTTP/1.1 403"), "{head}");
        assert!(requests.lock().unwrap().is_empty());

        let req = format!(
            "CONNECT opencode.ai:80 HTTP/1.1\r\nProxy-Authorization: Basic {}\r\n\r\n",
            basic(&token)
        );
        let (head, _) = exchange(addr, req.as_bytes());
        assert!(head.starts_with("HTTP/1.1 403"), "{head}");
        assert!(requests.lock().unwrap().is_empty());

        let (head, _) = exchange(addr, b"GARBAGE\r\n\r\n");
        assert!(head.starts_with("HTTP/1.1 400"), "{head}");
        let report = proxy.shutdown();
        let reasons: Vec<_> = report
            .events
            .iter()
            .filter_map(|event| event.reason.as_deref())
            .collect();
        assert!(reasons.contains(&"proxy_auth_failed"), "{reasons:?}");
        assert!(reasons.contains(&"proxy_host_not_allowed"), "{reasons:?}");
        assert!(reasons.contains(&"proxy_port_not_allowed"), "{reasons:?}");
        assert!(reasons.contains(&"proxy_malformed"), "{reasons:?}");
        // Rejected events never carry host/target data.
        assert!(report.events.iter().all(|event| event.host.is_none()));
    }

    #[test]
    fn ssrf_dns_and_upstream_failures_are_rejected_and_audited_without_host() {
        let (proxy, addr, _) = test_proxy(
            &["opencode.ai"],
            Ok(vec!["127.0.0.1".parse().unwrap()]),
            None,
        );
        let token = proxy.token.as_str().to_string();
        let req = format!(
            "CONNECT opencode.ai:443 HTTP/1.1\r\nProxy-Authorization: Bearer {token}\r\n\r\n"
        );
        let (head, _) = exchange(addr, req.as_bytes());
        assert!(head.starts_with("HTTP/1.1 403"), "{head}");
        let report = proxy.shutdown();
        assert_eq!(report.events.len(), 1);
        assert_eq!(report.events[0].host, None);
        assert_eq!(
            report.events[0].reason.as_deref(),
            Some("proxy_ssrf_blocked")
        );

        let (proxy, addr, _) = test_proxy(&["opencode.ai"], Err(ProxyReject::DnsFailed), None);
        let token = proxy.token.as_str().to_string();
        let req = format!(
            "CONNECT opencode.ai:443 HTTP/1.1\r\nProxy-Authorization: Bearer {token}\r\n\r\n"
        );
        let (head, _) = exchange(addr, req.as_bytes());
        assert!(head.starts_with("HTTP/1.1 403"), "{head}");
        let report = proxy.shutdown();
        assert_eq!(report.events[0].reason.as_deref(), Some("proxy_dns_failed"));
        assert_eq!(report.events[0].host, None);

        let public: IpAddr = "93.184.216.34".parse().unwrap();
        let (proxy, addr, _) = test_proxy(&["opencode.ai"], Ok(vec![public]), None);
        let token = proxy.token.as_str().to_string();
        let req = format!(
            "CONNECT opencode.ai:443 HTTP/1.1\r\nProxy-Authorization: Bearer {token}\r\n\r\n"
        );
        let (head, _) = exchange(addr, req.as_bytes());
        assert!(head.starts_with("HTTP/1.1 403"), "{head}");
        let report = proxy.shutdown();
        assert_eq!(
            report.events[0].reason.as_deref(),
            Some("proxy_upstream_failed")
        );
        assert_eq!(report.events[0].host, None);
    }

    #[test]
    fn allowed_tunnel_relays_initial_data_bidirectional_bytes_and_records_event() {
        let (echo_addr, echo) = start_echo();
        let public: IpAddr = "93.184.216.34".parse().unwrap();
        let (proxy, addr, requests) =
            test_proxy(&["opencode.ai"], Ok(vec![public]), Some(echo_addr));
        let token = proxy.token.as_str().to_string();
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let request = format!(
            "CONNECT opencode.ai:443 HTTP/1.1\r\nProxy-Authorization: Basic {}\r\n\r\nEARLY",
            basic(&token)
        );
        stream.write_all(request.as_bytes()).unwrap();
        let mut head = Vec::new();
        let mut buf = [0u8; 256];
        loop {
            let n = stream.read(&mut buf).unwrap();
            head.extend_from_slice(&buf[..n]);
            if head.windows(4).any(|w| w == b"\r\n\r\n") || n == 0 {
                break;
            }
        }
        let split = head.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        assert!(
            String::from_utf8_lossy(&head[..split]).starts_with("HTTP/1.1 200"),
            "{}",
            String::from_utf8_lossy(&head[..split])
        );
        let mut echoed = head[split..].to_vec();
        stream.write_all(b"PING").unwrap();
        while echoed.len() < 9 {
            let n = stream.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            echoed.extend_from_slice(&buf[..n]);
        }
        assert_eq!(&echoed[..9], b"EARLYPING");
        let _ = stream.shutdown(std::net::Shutdown::Both);
        let report = proxy.shutdown();
        let _ = echo.join();
        assert_eq!(report.events.len(), 1);
        let event = &report.events[0];
        assert_eq!(event.outcome, EgressOutcome::Allowed);
        assert_eq!(event.host.as_deref(), Some("opencode.ai"));
        assert_eq!(event.port, Some(443));
        assert_eq!(event.bytes_up, 9);
        assert!(event.bytes_down >= 8, "{event:?}");
        assert_eq!(event.reason, None);
        let calls = requests.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "opencode.ai");
        assert_eq!(calls[0].1, vec![public]);
        assert_eq!(calls[0].2, 443);
    }

    #[test]
    fn oversized_handshake_is_rejected_and_bounded() {
        let (proxy, addr, requests) = test_proxy(&["opencode.ai"], Ok(vec![]), None);
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let big = vec![b'A'; MAX_PROXY_HANDSHAKE_BYTES + 100];
        let _ = stream.write_all(&big);
        let mut buf = [0u8; 256];
        let n = stream.read(&mut buf).unwrap_or(0);
        let response = String::from_utf8_lossy(&buf[..n]);
        assert!(response.starts_with("HTTP/1.1 400"), "{response}");
        let report = proxy.shutdown();
        assert_eq!(report.events.len(), 1);
        assert_eq!(report.events[0].reason.as_deref(), Some("proxy_malformed"));
        assert!(requests.lock().unwrap().is_empty());
    }

    #[test]
    fn events_are_bounded_with_dropped_count() {
        let (proxy, addr, _) = test_proxy(&["opencode.ai"], Ok(vec![]), None);
        for _ in 0..MAX_EGRESS_EVENTS + 5 {
            let _ = exchange(addr, b"GARBAGE\r\n\r\n");
        }
        let report = proxy.shutdown();
        assert_eq!(report.events.len(), MAX_EGRESS_EVENTS);
        assert_eq!(report.dropped, 5);
    }

    #[test]
    fn unix_listener_accepts_private_socket_and_removes_it_on_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("proxy.sock");
        let proxy = EgressProxy::start_unix(vec!["opencode.ai".to_string()], &path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(proxy.unix_path(), Some(path.as_path()));
        assert!(proxy.tcp_proxy_url().is_err());
        let token_path = dir.path().join("token");
        proxy.write_token_file(&token_path).unwrap();
        let mode = std::fs::metadata(&token_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(
            std::fs::read_to_string(&token_path).unwrap(),
            proxy.token.as_str()
        );
        assert!(proxy.write_token_file(&token_path).is_err());
        let _ = proxy.shutdown();
        assert!(!path.exists());
    }

    #[test]
    fn proxy_debug_redacts_token() {
        let (proxy, _addr, _) = test_proxy(&["opencode.ai"], Ok(vec![]), None);
        let debug = format!("{proxy:?}");
        assert!(debug.contains("<redacted>"), "{debug}");
        assert!(!debug.contains(proxy.token.as_str()));
    }

    #[test]
    fn head_reader_preserves_initial_data_after_header() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let client = thread::spawn(move || {
            let mut stream = TcpStream::connect(addr).unwrap();
            stream
                .write_all(b"CONNECT opencode.ai:443 HTTP/1.1\r\n\r\nBODY")
                .unwrap();
            let mut buf = [0u8; 2];
            stream.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"ok");
        });
        let (mut stream, _) = listener.accept().unwrap();
        let stop = AtomicBool::new(false);
        let result = read_connect_head(&mut stream, &stop);
        let HeadRead::Ready(head, body) = result else {
            panic!("expected ready");
        };
        assert_eq!(head, b"CONNECT opencode.ai:443 HTTP/1.1\r\n\r\n");
        assert_eq!(body, b"BODY");
        stream.write_all(b"ok").unwrap();
        client.join().unwrap();
    }

    #[test]
    fn system_connector_malformed_dns_maps_closed() {
        let result = SystemConnector.resolve("bad host name");
        assert_eq!(result, Err(ProxyReject::DnsFailed));
    }

    #[test]
    fn connection_cap_rejects_excess_slow_clients_with_closed_event() {
        let (proxy, addr, _) = test_proxy(&["opencode.ai"], Ok(vec![]), None);
        let mut held = Vec::new();
        for _ in 0..MAX_PROXY_CONNECTIONS {
            let stream = TcpStream::connect(addr).unwrap();
            held.push(stream);
        }
        // Allow the accept loop to hand all 32 clients to workers.
        thread::sleep(Duration::from_millis(200));
        let mut extra = TcpStream::connect(addr).unwrap();
        extra
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buf = [0u8; 16];
        let _ = extra.write_all(b"CONNECT opencode.ai:443 HTTP/1.1\r\n\r\n");
        let n = extra.read(&mut buf).unwrap_or(0);
        assert_eq!(n, 0, "excess connection must be closed without response");
        drop(extra);
        drop(held);
        let report = proxy.shutdown();
        assert!(
            report
                .events
                .iter()
                .any(|event| { event.reason.as_deref() == Some("proxy_too_many_connections") }),
            "{:?}",
            report.events
        );
    }

    #[test]
    fn slow_dns_lookup_does_not_block_proxy_shutdown() {
        struct HangingConnector;
        impl Connector for HangingConnector {
            fn resolve(&self, _host: &str) -> Result<Vec<IpAddr>, ProxyReject> {
                thread::sleep(Duration::from_secs(30));
                Ok(Vec::new())
            }
            fn connect(
                &self,
                _host: &str,
                _addrs: &[IpAddr],
                _port: u16,
            ) -> Result<Box<dyn RelayStream>, ProxyReject> {
                Err(ProxyReject::UpstreamFailed)
            }
        }
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy = EgressProxy::start_with_listener(
            Listener::Tcp(listener),
            ProxyEndpoint::Tcp(addr),
            vec!["opencode.ai".to_string()],
            Arc::new(HangingConnector),
        )
        .unwrap();
        let token = proxy.token.as_str().to_string();
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .write_all(
                format!(
                    "CONNECT opencode.ai:443 HTTP/1.1\r\nProxy-Authorization: Bearer {token}\r\n\r\n"
                )
                .as_bytes(),
            )
            .unwrap();
        thread::sleep(Duration::from_millis(150));
        let started = Instant::now();
        let _ = proxy.shutdown();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "shutdown blocked by DNS lookup: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn slow_upstream_connect_does_not_block_proxy_shutdown() {
        struct HangingConnectConnector;
        impl Connector for HangingConnectConnector {
            fn resolve(&self, _host: &str) -> Result<Vec<IpAddr>, ProxyReject> {
                Ok(vec!["93.184.216.34".parse().unwrap()])
            }
            fn connect(
                &self,
                _host: &str,
                _addrs: &[IpAddr],
                _port: u16,
            ) -> Result<Box<dyn RelayStream>, ProxyReject> {
                thread::sleep(Duration::from_secs(5));
                Err(ProxyReject::UpstreamFailed)
            }
        }
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy = EgressProxy::start_with_listener(
            Listener::Tcp(listener),
            ProxyEndpoint::Tcp(addr),
            vec!["opencode.ai".to_string()],
            Arc::new(HangingConnectConnector),
        )
        .unwrap();
        let token = proxy.token.as_str().to_string();
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .write_all(
                format!(
                    "CONNECT opencode.ai:443 HTTP/1.1\r\nProxy-Authorization: Bearer {token}\r\n\r\n"
                )
                .as_bytes(),
            )
            .unwrap();
        thread::sleep(Duration::from_millis(150));
        let started = Instant::now();
        let _ = proxy.shutdown();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "shutdown blocked by upstream connect: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn counted_write_records_partial_bytes_before_error() {
        struct PartialWriteStream;
        impl Read for PartialWriteStream {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                Ok(0)
            }
        }
        impl Write for PartialWriteStream {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if buf.is_empty() { Ok(0) } else { Ok(1) }
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl RelayStream for PartialWriteStream {
            fn set_read_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
                Ok(())
            }
            fn set_write_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
                Ok(())
            }
            fn set_blocking(&self, _blocking: bool) -> io::Result<()> {
                Ok(())
            }
            fn try_clone_box(&self) -> io::Result<Box<dyn RelayStream>> {
                Err(io::Error::other("not cloneable"))
            }
            fn shutdown_write(&self) -> io::Result<()> {
                Ok(())
            }
            fn shutdown_both(&self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut stream = PartialWriteStream;
        let (written, complete) = write_counted(&mut stream, b"abcd");
        assert_eq!(written, 4);
        assert!(complete);
        // A stream that always accepts one byte still reports exact bytes; an
        // immediate error after a partial write must count that partial byte.
        struct OneByteThenError {
            accepted: bool,
        }
        impl Read for OneByteThenError {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                Ok(0)
            }
        }
        impl Write for OneByteThenError {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if self.accepted || buf.is_empty() {
                    Err(io::Error::other("write failed"))
                } else {
                    self.accepted = true;
                    Ok(1)
                }
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl RelayStream for OneByteThenError {
            fn set_read_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
                Ok(())
            }
            fn set_write_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
                Ok(())
            }
            fn set_blocking(&self, _blocking: bool) -> io::Result<()> {
                Ok(())
            }
            fn try_clone_box(&self) -> io::Result<Box<dyn RelayStream>> {
                Err(io::Error::other("not cloneable"))
            }
            fn shutdown_write(&self) -> io::Result<()> {
                Ok(())
            }
            fn shutdown_both(&self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut failing = OneByteThenError { accepted: false };
        let (written, complete) = write_counted(&mut failing, b"abcd");
        assert_eq!(written, 1);
        assert!(!complete);
    }
}
