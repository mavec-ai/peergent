#![allow(dead_code)]

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use iroh::RelayUrl;
use iroh_relay::server::{
    AllowAll, CertConfig, RelayConfig as RelayServerConfig, RelayUrls, Server, ServerConfig,
    TlsConfig,
};
use peergent_core::EndpointDescriptor;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Mutex,
    task::JoinHandle,
};

pub fn b64_id(bytes: &[u8; 32]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn iroh_descriptor(
    id: &[u8; 32],
    relay_url: Option<String>,
    direct: Vec<String>,
) -> EndpointDescriptor {
    EndpointDescriptor::iroh(b64_id(id), relay_url, direct)
}

pub fn ed25519_public(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
}

/// A local HTTPS relay for tests, with the TLS root cert exposed so clients can
/// trust it via `IrohConfig::custom_relay`.
pub struct TestRelay {
    pub relay_url: String,
    pub relay_map: iroh::RelayMap,
    pub https_addr: SocketAddr,
    pub tls_roots_der: Vec<Vec<u8>>,
    _server: Server,
}

/// Start a local relay server. If `advertised_url` is set, the server binds its
/// real HTTPS listener on a random port but authenticates clients against that
/// advertised URL (used to place a recording TCP proxy in front of the relay).
pub async fn start_relay(advertised_url: Option<String>) -> TestRelay {
    let (certs, server_config) = iroh_relay::server::testing::self_signed_tls_certs_and_config();
    let pre_bound = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind relay");
    let tls = TlsConfig::from_https_listener(pre_bound, CertConfig::Manual { server_config })
        .expect("tls config");
    let https_addr: SocketAddr = tls.https_bind_addr;
    let actual_url = format!("https://{https_addr}/");
    let advertised = advertised_url.unwrap_or(actual_url);
    let relay_url: RelayUrl = advertised.parse().expect("valid relay url");
    let mut relay = RelayServerConfig::new((Ipv4Addr::LOCALHOST, 0));
    relay.tls = Some(tls);
    relay.key_cache_capacity = Some(1024);
    relay.access = Arc::new(AllowAll);
    relay.relay_urls = Some(RelayUrls::new([relay_url.clone()]).expect("relay urls"));
    let mut config = ServerConfig::default();
    config.relay = Some(relay);
    let server = Server::spawn(config).await.expect("spawn relay");
    let relay_map = iroh::RelayConfig::new(relay_url.clone(), None).into();
    TestRelay {
        relay_url: advertised,
        relay_map,
        https_addr,
        tls_roots_der: certs.iter().map(|c| c.as_ref().to_vec()).collect(),
        _server: server,
    }
}

pub struct RecordingProxy {
    pub advertised_url: String,
    pub captured: Arc<Mutex<Vec<u8>>>,
    task: JoinHandle<()>,
}

impl Drop for RecordingProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Bind a TCP listener that will act as the advertized relay URL; call
/// [`RecordingProxy::start`] after the relay is running to forward bytes.
pub async fn reserve_proxy() -> (TcpListener, SocketAddr, String) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("https://{addr}/");
    (listener, addr, url)
}

impl RecordingProxy {
    pub fn start(listener: TcpListener, advertised_url: String, target: SocketAddr) -> Self {
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_task = captured.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((inbound, _)) = listener.accept().await else {
                    break;
                };
                let Ok(outbound) = TcpStream::connect(target).await else {
                    continue;
                };
                let captured = captured_task.clone();
                tokio::spawn(async move {
                    let (mut in_read, mut in_write) = inbound.into_split();
                    let (mut out_read, mut out_write) = outbound.into_split();
                    let c1 = captured.clone();
                    let c2 = captured;
                    let a = tokio::spawn(
                        async move { forward(&mut in_read, &mut out_write, c1).await },
                    );
                    let b = tokio::spawn(
                        async move { forward(&mut out_read, &mut in_write, c2).await },
                    );
                    let _ = tokio::join!(a, b);
                });
            }
        });
        Self {
            advertised_url,
            captured,
            task,
        }
    }
}

async fn forward(
    reader: &mut tokio::net::tcp::OwnedReadHalf,
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    captured: Arc<Mutex<Vec<u8>>>,
) {
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                captured.lock().await.extend_from_slice(&buf[..n]);
                if writer.write_all(&buf[..n]).await.is_err() {
                    break;
                }
                let _ = writer.flush().await;
            }
        }
    }
    let _ = writer.shutdown().await;
}

pub async fn wait_until<F>(mut check: F, max_wait: Duration) -> bool
where
    F: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + max_wait;
    loop {
        if check() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Build a raw iroh endpoint configured like peergent's transport for wire-level
/// tests that need direct control over QUIC streams.
pub async fn raw_endpoint(
    seed: &[u8; 32],
    relay_url: &str,
    tls_roots_der: &[Vec<u8>],
    relay_only: bool,
) -> iroh::Endpoint {
    raw_endpoint_with(
        seed,
        relay_url,
        tls_roots_der,
        relay_only,
        peergent_transport::IROH_ALPN,
        None,
    )
    .await
}

/// Raw iroh endpoint with explicit ALPN and optional TLS crypto provider
/// (used to build classical-only TLS and old-ALPN peers for downgrade tests).
pub async fn raw_endpoint_with(
    seed: &[u8; 32],
    relay_url: &str,
    tls_roots_der: &[Vec<u8>],
    relay_only: bool,
    alpn: &[u8],
    provider: Option<Arc<noq::rustls::crypto::CryptoProvider>>,
) -> iroh::Endpoint {
    use iroh::{SecretKey, endpoint::presets, tls::CaTlsConfig};
    use rustls_pki_types::CertificateDer;

    let roots: Vec<CertificateDer<'static>> = tls_roots_der
        .iter()
        .map(|der| CertificateDer::from(der.clone()))
        .collect();
    let mut builder = iroh::Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::from_bytes(seed))
        .alpns(vec![alpn.to_vec()])
        .relay_mode(iroh::RelayMode::custom([relay_url
            .parse::<RelayUrl>()
            .expect("relay url")]))
        .ca_tls_config(CaTlsConfig::custom_roots(roots));
    if let Some(provider) = provider {
        builder = builder.crypto_provider(provider);
    }
    if relay_only {
        builder = builder.clear_ip_transports();
    }
    let endpoint = builder.bind().await.expect("bind raw endpoint");
    tokio::time::timeout(Duration::from_secs(10), endpoint.online())
        .await
        .expect("raw endpoint online timeout");
    endpoint
}

/// Crypto provider restricted to the classical X25519 TLS group.
#[allow(deprecated)] // intentionally classical-only for downgrade tests
pub fn classical_only_provider() -> Arc<noq::rustls::crypto::CryptoProvider> {
    let mut provider = noq::rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![noq::rustls::crypto::ring::kx_group::X25519];
    Arc::new(provider)
}
