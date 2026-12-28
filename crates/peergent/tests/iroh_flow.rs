use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use iroh::RelayUrl;
use iroh_relay::server::{
    AllowAll, CertConfig, RelayConfig as RelayServerConfig, RelayUrls, Server, ServerConfig,
    TlsConfig,
};
use peergent::{
    Daemon, DaemonOptions, EndpointDescriptor, IrohConfig, PairingHost, ResolveOutcome,
    SubmitOutcome, TransportOptions,
};
use peergent_core::{Part, RelationshipState};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Mutex as AsyncMutex,
    task::JoinHandle,
};

const PASS: &str = "iroh-flow-test-passphrase";

fn approve_citation(daemon: &Daemon, approval_id: &str, now: u64) -> &'static [String] {
    let approval = daemon
        .approval(approval_id)
        .unwrap()
        .expect("approval must exist for test citation");
    let message = daemon
        .record_user_message(
            &approval.peer_agent_id,
            "Yes, approve and send it.",
            peergent_core::UserMessageKind::ApprovalReply,
            Some(approval_id),
            None,
            now,
        )
        .unwrap();
    Box::leak(vec![message.id].into_boxed_slice())
}

fn text(body: &str) -> Part {
    Part::Text {
        text: body.to_string(),
    }
}

struct TestRelay {
    relay_url: String,
    https_addr: SocketAddr,
    tls_roots_der: Vec<Vec<u8>>,
    _server: Server,
}

async fn start_relay(advertised_url: Option<String>) -> TestRelay {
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
    relay.relay_urls = Some(RelayUrls::new([relay_url]).expect("relay urls"));
    let mut config = ServerConfig::default();
    config.relay = Some(relay);
    let server = Server::spawn(config).await.expect("spawn relay");
    TestRelay {
        relay_url: advertised,
        https_addr,
        tls_roots_der: certs.iter().map(|c| c.as_ref().to_vec()).collect(),
        _server: server,
    }
}

fn iroh_config(relay: &TestRelay) -> IrohConfig {
    IrohConfig::custom_relay(
        vec![relay.relay_url.clone()],
        relay.tls_roots_der.clone(),
        true,
    )
}

fn daemon_with_iroh(dir: &std::path::Path, name: &str, config: IrohConfig) -> Daemon {
    Daemon::init_with_options(
        dir,
        name,
        PASS,
        DaemonOptions::tcp_only().with_transport(TransportOptions::with_iroh(config)),
    )
    .unwrap()
}

fn daemon_open_with_iroh(dir: &std::path::Path, config: IrohConfig) -> Daemon {
    Daemon::open_with_options(
        dir,
        PASS,
        DaemonOptions::tcp_only().with_transport(TransportOptions::with_iroh(config)),
    )
    .unwrap()
}

fn is_iroh(endpoint: &EndpointDescriptor) -> bool {
    endpoint.is_iroh()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pair_and_deliver_over_iroh_relay_only_simulated_nat() {
    let relay = start_relay(None).await;
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let a = daemon_with_iroh(dir_a.path(), "Alice", iroh_config(&relay));
    let b = daemon_with_iroh(dir_b.path(), "Bob", iroh_config(&relay));

    // Iroh-only listeners: no TCP endpoint exists at all. Relay-only mode also
    // removes direct IP transports, so all traffic is forced through the relay
    // (simulated NAT with no reachable direct path).
    let a_listener = a.transport_listener(None, true).await.unwrap();
    let a_endpoints = a_listener.descriptors();
    assert_eq!(a_endpoints.len(), 1);
    assert!(is_iroh(&a_endpoints[0]));
    match &a_endpoints[0] {
        EndpointDescriptor::Iroh {
            relay_url,
            direct_addrs,
            ..
        } => {
            assert_eq!(relay_url.as_deref(), Some(relay.relay_url.as_str()));
            assert!(direct_addrs.is_empty());
        }
        other => panic!("expected iroh endpoint, got {other:?}"),
    }
    let host = PairingHost::start_with_listener(
        &a,
        a_listener,
        "Alice",
        60_000,
        peergent::util::now_ms(),
        false,
    )
    .await
    .unwrap();
    let code = host.invite_code().to_string();
    let b_listener = b.transport_listener(None, true).await.unwrap();
    let b_endpoints = b_listener.descriptors();
    assert_eq!(b_endpoints.len(), 1);
    assert!(is_iroh(&b_endpoints[0]));

    let host_sas = Arc::new(Mutex::new(None::<String>));
    let join_sas = Arc::new(Mutex::new(None::<String>));
    let host_sas_cb = host_sas.clone();
    let join_sas_cb = join_sas.clone();
    let (host_result, join_result) = tokio::join!(
        host.wait_for_peer(move |prompt| {
            *host_sas_cb.lock().unwrap() = Some(prompt.sas.display());
            true
        }),
        b.join_invite_with_endpoints(&code, &b_endpoints, move |prompt| {
            *join_sas_cb.lock().unwrap() = Some(prompt.sas.display());
            true
        })
    );
    let host_rel = host_result.expect("host pairing over iroh");
    let join_rel = join_result.expect("invitee pairing over iroh");
    assert_eq!(host_rel.relationship.id, join_rel.relationship.id);
    let host_sas = host_sas.lock().unwrap().clone().unwrap();
    let join_sas = join_sas.lock().unwrap().clone().unwrap();
    assert_eq!(host_sas, join_sas, "both humans must see the same SAS");
    assert!(!host_sas.is_empty());

    let a_peer = a.peer(b.agent_id()).unwrap();
    let b_peer = b.peer(a.agent_id()).unwrap();
    assert!(a_peer.peer_endpoints.iter().all(is_iroh));
    assert!(b_peer.peer_endpoints.iter().all(is_iroh));
    assert_eq!(a_peer.relationship.state, RelationshipState::Active);
    assert_eq!(b_peer.relationship.state, RelationshipState::Active);

    // A -> B delivery over iroh.
    let approval_id = match a
        .submit_draft(
            b.agent_id(),
            vec![text("Hello over iroh")],
            "Coordinate",
            2_000,
        )
        .await
        .unwrap()
    {
        SubmitOutcome::Held { approval_id, .. } => approval_id,
        other => panic!("expected held, got {other:?}"),
    };
    let (resolved, inbound) = tokio::join!(
        a.resolve_approval(
            &approval_id,
            peergent::ApprovalDecision::Approve,
            approve_citation(&a, &approval_id, 2_100),
            Some("ok"),
            2_100
        ),
        b.accept_inbound(&b_listener, Duration::from_secs(10))
    );
    assert!(matches!(resolved.unwrap(), ResolveOutcome::Sent { .. }));
    let inbound = inbound.expect("inbound over iroh");
    assert_eq!(inbound.relationship_id, host_rel.relationship.id);
    assert_eq!(inbound.envelope.parts, vec![text("Hello over iroh")]);
    assert_eq!(b.messages(a.agent_id()).unwrap().len(), 1);

    // B -> A reply over iroh (host.listener() is the iroh-only listener A kept).
    let reply_id = match b
        .submit_draft(
            a.agent_id(),
            vec![text("Reply over iroh")],
            "Coordinate",
            3_000,
        )
        .await
        .unwrap()
    {
        SubmitOutcome::Held { approval_id, .. } => approval_id,
        other => panic!("expected held, got {other:?}"),
    };
    let (resolved, inbound) = tokio::join!(
        b.resolve_approval(
            &reply_id,
            peergent::ApprovalDecision::Approve,
            approve_citation(&b, &reply_id, 3_100),
            Some("ok"),
            3_100
        ),
        a.accept_inbound(host.listener(), Duration::from_secs(10))
    );
    assert!(matches!(resolved.unwrap(), ResolveOutcome::Sent { .. }));
    let inbound = inbound.expect("inbound reply over iroh");
    assert_eq!(inbound.envelope.parts, vec![text("Reply over iroh")]);
    // One outbound (A -> B) and one inbound (B -> A) in the same relationship.
    assert_eq!(a.messages(b.agent_id()).unwrap().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dual_transport_invite_falls_back_to_iroh_and_delivers() {
    let relay = start_relay(None).await;
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let a = daemon_with_iroh(dir_a.path(), "Alice", iroh_config(&relay));
    let b = daemon_with_iroh(dir_b.path(), "Bob", iroh_config(&relay));

    // Reserve a loopback port and drop it: it is almost certainly closed, so
    // the advertised TCP endpoint fails fast while iroh succeeds.
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead.local_addr().unwrap().to_string();
    drop(dead);

    let a_listener = a
        .transport_listener(Some(("127.0.0.1:0", Some(dead_addr.as_str()))), true)
        .await
        .unwrap();
    let a_endpoints = a_listener.descriptors();
    assert_eq!(a_endpoints.len(), 2);
    assert_eq!(a_endpoints[0], EndpointDescriptor::tcp(dead_addr.clone()));
    assert!(a_endpoints[1].is_iroh());

    let host = PairingHost::start_with_listener(
        &a,
        a_listener,
        "Alice",
        60_000,
        peergent::util::now_ms(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(host.invite_payload().endpoints, a_endpoints);
    let b_listener = b
        .transport_listener(Some(("127.0.0.1:0", None)), true)
        .await
        .unwrap();
    let b_endpoints = b_listener.descriptors();
    assert_eq!(b_endpoints.len(), 2);

    let code = host.invite_code().to_string();
    let (host_result, join_result) = tokio::join!(
        host.wait_for_peer(|_| true),
        b.join_invite_with_endpoints(&code, &b_endpoints, |_| true)
    );
    host_result.expect("host pairs despite dead TCP endpoint");
    let join_rel = join_result.expect("invitee falls back to iroh");
    assert_eq!(join_rel.relationship.id, host_rel_id(&a, b.agent_id()));

    let a_peer = a.peer(b.agent_id()).unwrap();
    let b_peer = b.peer(a.agent_id()).unwrap();
    assert_eq!(a_peer.peer_endpoints, b_endpoints);
    // Bob stored both of Alice's advertised endpoints: dead TCP first, iroh second.
    assert_eq!(b_peer.peer_endpoints, a_endpoints);

    // B -> A delivery must skip the dead TCP endpoint and succeed over iroh.
    let reply_id = match b
        .submit_draft(
            a.agent_id(),
            vec![text("Fallback delivery")],
            "Coordinate",
            4_000,
        )
        .await
        .unwrap()
    {
        SubmitOutcome::Held { approval_id, .. } => approval_id,
        other => panic!("expected held, got {other:?}"),
    };
    let (resolved, inbound) = tokio::join!(
        b.resolve_approval(
            &reply_id,
            peergent::ApprovalDecision::Approve,
            approve_citation(&b, &reply_id, 4_100),
            Some("ok"),
            4_100
        ),
        a.accept_inbound(host.listener(), Duration::from_secs(10))
    );
    assert!(matches!(resolved.unwrap(), ResolveOutcome::Sent { .. }));
    let inbound = inbound.expect("fallback inbound over iroh");
    assert_eq!(inbound.envelope.parts, vec![text("Fallback delivery")]);
}

fn host_rel_id(a: &Daemon, peer_agent_id: &str) -> String {
    a.peer(peer_agent_id).unwrap().relationship.id
}

struct RecordingProxy {
    captured: Arc<AsyncMutex<Vec<u8>>>,
    task: JoinHandle<()>,
}

impl Drop for RecordingProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl RecordingProxy {
    fn start(listener: TcpListener, target: SocketAddr) -> Self {
        let captured = Arc::new(AsyncMutex::new(Vec::new()));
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
        Self { captured, task }
    }
}

async fn forward(
    reader: &mut tokio::net::tcp::OwnedReadHalf,
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    captured: Arc<AsyncMutex<Vec<u8>>>,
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_proxy_sees_only_ciphertext_during_full_iroh_flow() {
    let proxy_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_url = format!("https://{proxy_addr}/");
    let relay = start_relay(Some(proxy_url.clone())).await;
    let proxy = RecordingProxy::start(proxy_listener, relay.https_addr);

    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let config =
        IrohConfig::custom_relay(vec![proxy_url.clone()], relay.tls_roots_der.clone(), true);
    let a = daemon_with_iroh(dir_a.path(), "Alice", config.clone());
    let b = daemon_with_iroh(dir_b.path(), "Bob", config);

    let a_listener = a.transport_listener(None, true).await.unwrap();
    let host = PairingHost::start_with_listener(
        &a,
        a_listener,
        "Alice",
        60_000,
        peergent::util::now_ms(),
        false,
    )
    .await
    .unwrap();
    let code = host.invite_code().to_string();
    let b_listener = b.transport_listener(None, true).await.unwrap();
    let b_endpoints = b_listener.descriptors();
    let (host_result, join_result) = tokio::join!(
        host.wait_for_peer(|_| true),
        b.join_invite_with_endpoints(&code, &b_endpoints, |_| true)
    );
    host_result.unwrap();
    join_result.unwrap();

    let marker = "PEERGENT-FULL-FLOW-PLAINTEXT-MARKER-5c1e7b";
    let approval_id = match a
        .submit_draft(b.agent_id(), vec![text(marker)], "Coordinate", 5_000)
        .await
        .unwrap()
    {
        SubmitOutcome::Held { approval_id, .. } => approval_id,
        other => panic!("expected held, got {other:?}"),
    };
    let (resolved, inbound) = tokio::join!(
        a.resolve_approval(
            &approval_id,
            peergent::ApprovalDecision::Approve,
            approve_citation(&a, &approval_id, 5_100),
            Some("ok"),
            5_100
        ),
        b.accept_inbound(&b_listener, Duration::from_secs(10))
    );
    assert!(matches!(resolved.unwrap(), ResolveOutcome::Sent { .. }));
    let inbound = inbound.unwrap();
    assert_eq!(inbound.envelope.parts, vec![text(marker)]);

    let captured = proxy.captured.lock().await;
    assert!(
        !captured.is_empty(),
        "recording proxy must have observed relay traffic"
    );
    assert!(
        !captured
            .windows(marker.len())
            .any(|window| window == marker.as_bytes()),
        "plaintext marker leaked to the relay path ({} bytes observed)",
        captured.len()
    );
    // Sanity: the marker really did travel (it is present after decryption on
    // Bob's side); only the relay path bytes are scanned above.
    drop(captured);
}

#[tokio::test]
async fn iroh_only_transport_listener_requires_iroh_enabled() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::init(dir.path(), "Alice", PASS).unwrap();
    let err = daemon
        .transport_listener(None, true)
        .await
        .expect_err("no TCP and no iroh configured");
    assert!(matches!(err, peergent::DaemonError::InvalidRequest(_)));
    // Reopening the persisted daemon with an iroh config works.
    drop(daemon);
    let relay = start_relay(None).await;
    let reopened = daemon_open_with_iroh(dir.path(), iroh_config(&relay));
    let listener = reopened.transport_listener(None, true).await.unwrap();
    assert_eq!(listener.descriptors().len(), 1);
    assert!(listener.descriptors()[0].is_iroh());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unreachable_iroh_setup_never_gates_a_reachable_tcp_endpoint() {
    let relay = start_relay(None).await;
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let config = iroh_config(&relay);
    let a = daemon_with_iroh(dir_a.path(), "Alice", config.clone());
    let b = daemon_with_iroh(dir_b.path(), "Bob", config);

    let a_listener = a
        .transport_listener(Some(("127.0.0.1:0", None)), true)
        .await
        .unwrap();
    assert_eq!(a_listener.descriptors().len(), 2);
    let host = PairingHost::start_with_listener(
        &a,
        a_listener,
        "Alice",
        60_000,
        peergent::util::now_ms(),
        false,
    )
    .await
    .unwrap();
    let code = host.invite_code().to_string();
    let invite_endpoints = host.invite_payload().endpoints.clone();
    assert_eq!(invite_endpoints.len(), 2);
    assert!(invite_endpoints[0].is_tcp());
    assert!(invite_endpoints[1].is_iroh());

    // The relay goes away after the invite was created: the iroh descriptor is
    // now unreachable (and binding a fresh iroh endpoint for Bob would block on
    // the online timeout). Bob advertises TCP only, while dialing all invite
    // endpoints: TCP must win without waiting for iroh setup/connect.
    drop(relay);

    let b_listener = b
        .transport_listener(Some(("127.0.0.1:0", None)), false)
        .await
        .unwrap();
    let b_endpoints = b_listener.descriptors();
    assert_eq!(b_endpoints.len(), 1);
    assert!(b_endpoints[0].is_tcp());

    let started = std::time::Instant::now();
    let (host_result, join_result) = tokio::join!(
        host.wait_for_peer(|_| true),
        b.join_invite_with_endpoints(&code, &b_endpoints, |_| true)
    );
    host_result.expect("host pairs over live TCP");
    join_result.expect("invitee pairs over live TCP despite dead iroh endpoint");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "TCP pairing must not wait for unreachable iroh setup/connect ({:?})",
        started.elapsed()
    );
    assert_eq!(a.peer(b.agent_id()).unwrap().peer_endpoints, b_endpoints);
    assert_eq!(
        b.peer(a.agent_id()).unwrap().peer_endpoints,
        invite_endpoints
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_inbound_deliveries_are_both_accepted_over_iroh() {
    let relay = start_relay(None).await;
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_c = tempfile::tempdir().unwrap();
    let cfg = iroh_config(&relay);
    let a = daemon_with_iroh(dir_a.path(), "Alice", cfg.clone());
    let b = daemon_with_iroh(dir_b.path(), "Bob", cfg.clone());
    let c = daemon_with_iroh(dir_c.path(), "Carol", cfg);

    // Alice accepts inbound on a listener backed by her single shared iroh
    // endpoint. Pairing Bob uses a second listener object over the same
    // endpoint; pairing Carol happens by Alice dialing Carol and advertising
    // Alice's shared endpoint descriptor.
    let a_inbound_listener = a.transport_listener(None, true).await.unwrap();
    let a_advertised = a_inbound_listener.descriptors();
    assert_eq!(a_advertised.len(), 1);
    assert!(a_advertised[0].is_iroh());

    // Pair Bob (Alice hosts).
    let a_pair_b_listener = a.transport_listener(None, true).await.unwrap();
    let host_b = PairingHost::start_with_listener(
        &a,
        a_pair_b_listener,
        "Alice",
        60_000,
        peergent::util::now_ms(),
        false,
    )
    .await
    .unwrap();
    let b_listener = b.transport_listener(None, true).await.unwrap();
    let b_endpoints = b_listener.descriptors();
    let code_b = host_b.invite_code().to_string();
    let (host_res, join_res) = tokio::join!(
        host_b.wait_for_peer(|_| true),
        b.join_invite_with_endpoints(&code_b, &b_endpoints, |_| true)
    );
    host_res.expect("Alice pairs Bob");
    join_res.expect("Bob pairs Alice");

    // Pair Carol (Carol hosts, Alice joins advertising her shared endpoint).
    let c_pair_listener = c.transport_listener(None, true).await.unwrap();
    let host_c = PairingHost::start_with_listener(
        &c,
        c_pair_listener,
        "Carol",
        60_000,
        peergent::util::now_ms(),
        false,
    )
    .await
    .unwrap();
    let code_c = host_c.invite_code().to_string();
    let (host_res, join_res) = tokio::join!(
        host_c.wait_for_peer(|_| true),
        a.join_invite_with_endpoints(&code_c, &a_advertised, |_| true)
    );
    host_res.expect("Carol pairs Alice");
    join_res.expect("Alice pairs Carol");

    // Bob and Carol hold one draft each and deliver them concurrently.
    let id_b = match b
        .submit_draft(a.agent_id(), vec![text("from bob")], "Coordinate", 6_000)
        .await
        .unwrap()
    {
        SubmitOutcome::Held { approval_id, .. } => approval_id,
        other => panic!("expected held, got {other:?}"),
    };
    let id_c = match c
        .submit_draft(a.agent_id(), vec![text("from carol")], "Coordinate", 6_000)
        .await
        .unwrap()
    {
        SubmitOutcome::Held { approval_id, .. } => approval_id,
        other => panic!("expected held, got {other:?}"),
    };

    let accept_two = async {
        let first = a
            .accept_inbound(&a_inbound_listener, Duration::from_secs(10))
            .await?;
        let second = a
            .accept_inbound(&a_inbound_listener, Duration::from_secs(10))
            .await?;
        Ok::<_, peergent::DaemonError>((first, second))
    };
    let (res_b, res_c, accepted) = tokio::join!(
        b.resolve_approval(
            &id_b,
            peergent::ApprovalDecision::Approve,
            approve_citation(&b, &id_b, 6_100),
            Some("ok"),
            6_100
        ),
        c.resolve_approval(
            &id_c,
            peergent::ApprovalDecision::Approve,
            approve_citation(&c, &id_c, 6_100),
            Some("ok"),
            6_100
        ),
        accept_two
    );
    assert!(matches!(res_b.unwrap(), ResolveOutcome::Sent { .. }));
    assert!(matches!(res_c.unwrap(), ResolveOutcome::Sent { .. }));
    let (first, second) = accepted.expect("both concurrent inbound deliveries must be accepted");
    let mut parts = [first.envelope.parts, second.envelope.parts];
    parts.sort_by(|a, b| format!("{a:?}").cmp(&format!("{b:?}")));
    assert_eq!(parts[0], vec![text("from bob")]);
    assert_eq!(parts[1], vec![text("from carol")]);
    assert_eq!(a.messages(b.agent_id()).unwrap().len(), 1);
    assert_eq!(a.messages(c.agent_id()).unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "release-mode performance measurement"]
async fn measure_iroh_local_relay_pairing_with_channel_auth() {
    use std::time::Instant;
    const N: u32 = 3;
    let relay = start_relay(None).await;
    let mut total = Duration::ZERO;
    for _ in 0..N {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let a = daemon_with_iroh(dir_a.path(), "Alice", iroh_config(&relay));
        let b = daemon_with_iroh(dir_b.path(), "Bob", iroh_config(&relay));
        let a_listener = a.transport_listener(None, true).await.unwrap();
        let host = PairingHost::start_with_listener(
            &a,
            a_listener,
            "Alice",
            60_000,
            peergent::util::now_ms(),
            false,
        )
        .await
        .unwrap();
        let code = host.invite_code().to_string();
        let b_listener = b.transport_listener(None, true).await.unwrap();
        let b_endpoints = b_listener.descriptors();
        let started = Instant::now();
        let (host_res, join_res) = tokio::join!(
            host.wait_for_peer(|_| true),
            b.join_invite_with_endpoints(&code, &b_endpoints, |_| true)
        );
        host_res.unwrap();
        join_res.unwrap();
        total += started.elapsed();
    }
    let avg = total.as_secs_f64() * 1000.0 / f64::from(N);
    println!(
        "iroh local-relay full pairing incl. channel auth ({N} fresh pairs): {total:?} total, {avg:.3} ms/pair"
    );
    if !cfg!(debug_assertions) {
        assert!(avg < 5000.0, "iroh pairing too slow: {avg} ms");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn iroh_pairing_join_rejects_bad_ml_dsa_channel_auth_before_invite_secret() {
    use peergent::DaemonError;
    use peergent_crypto::{Identity, SignatureDomain, channel_auth_responder_bytes, create_invite};
    use peergent_transport::IrohTransport;

    let relay = start_relay(None).await;
    let cfg = iroh_config(&relay);
    let host_identity =
        Identity::from_secret_material(&[0x61; 32], &[0x62; 32], &[0x63; 32], &[0x64; 64]).unwrap();
    let fake_host = IrohTransport::bind(&[0x61; 32], cfg.clone()).await.unwrap();
    let host_desc = fake_host.descriptor().unwrap();
    let (code, _) = create_invite(
        &host_identity,
        "FakeHost",
        std::slice::from_ref(&host_desc),
        "rel-fake-iroh-pair",
        60_000,
        peergent::util::now_ms(),
        false,
    )
    .unwrap();

    let dir_b = tempfile::tempdir().unwrap();
    let bob = daemon_with_iroh(dir_b.path(), "Bob", cfg);
    let bob_listener = bob.transport_listener(None, true).await.unwrap();
    let bob_endpoints = bob_listener.descriptors();

    let host_task = tokio::spawn(async move {
        let mut conn = fake_host
            .accept_timeout(Duration::from_secs(10))
            .await
            .unwrap();
        let hello: serde_json::Value = conn.recv_json().await.unwrap();
        assert_eq!(hello["v"], 3);
        assert_eq!(hello["message"]["type"], "channel_hello");
        let transcript = channel_auth_responder_bytes(&conn.channel_binding());
        let mut sig = host_identity.sign(SignatureDomain::ChannelAuth, &transcript);
        // Valid Ed25519 half (same endpoint id/TLS key), broken ML-DSA half:
        // models an attacker who forges only the classical identity.
        sig.ml_dsa.truncate(sig.ml_dsa.len() - 8);
        conn.send_json(&serde_json::json!({
            "v": 3,
            "message": {"type": "channel_auth", "signature": sig}
        }))
        .await
        .unwrap();
        let next = tokio::time::timeout(
            Duration::from_millis(800),
            conn.recv_json::<serde_json::Value>(),
        )
        .await;
        assert!(
            next.is_err() || next.unwrap().is_err(),
            "invitee must not send InviteOpen after failed iroh ChannelAuth"
        );
        fake_host.close().await;
    });

    let err = bob
        .join_invite_with_endpoints(&code, &bob_endpoints, |_| true)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, DaemonError::Protocol(msg) if msg.contains("channel authentication failed")),
        "unexpected error: {err:?}"
    );
    host_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn iroh_direct_delivery_rejects_bad_ml_dsa_channel_auth_before_envelope() {
    use peergent::DaemonError;
    use peergent_core::{Relationship, RelationshipMode, RelationshipState, TrustPreset};
    use peergent_crypto::{Identity, SignatureDomain, b64url_encode, channel_auth_responder_bytes};
    use peergent_store::{Store, StoredRelationship};
    use peergent_transport::IrohTransport;

    let relay = start_relay(None).await;
    let cfg = iroh_config(&relay);
    let bob =
        Identity::from_secret_material(&[0x71; 32], &[0x72; 32], &[0x73; 32], &[0x74; 64]).unwrap();
    let bob_agent_id = bob.agent_id().to_string();
    let fake_recipient = IrohTransport::bind(&[0x71; 32], cfg.clone()).await.unwrap();
    let recipient_desc = fake_recipient.descriptor().unwrap();
    let now = peergent::util::now_ms();

    let mut rel = Relationship::new(
        "rel-iroh-fake",
        bob_agent_id.clone(),
        "Bob",
        TrustPreset::Restricted,
        now,
    );
    rel.mode = RelationshipMode::Direct;
    rel.transition(RelationshipState::Accepted, now).unwrap();
    rel.transition(RelationshipState::Connecting, now).unwrap();
    rel.transition(RelationshipState::Active, now).unwrap();
    let stored = StoredRelationship {
        relationship: rel,
        peer_ed25519_pub: b64url_encode(bob.ed25519_public()),
        peer_x25519_pub: b64url_encode(bob.x25519_public()),
        peer_ml_dsa_pub: b64url_encode(bob.ml_dsa_public()),
        peer_ml_kem_pub: b64url_encode(bob.ml_kem_public()),
        peer_endpoints: vec![recipient_desc.clone()],
        peer_key_generation: 0,
        peer_root_ed25519_pub: b64url_encode(bob.ed25519_public()),
        peer_root_x25519_pub: b64url_encode(bob.x25519_public()),
        peer_root_ml_dsa_pub: b64url_encode(bob.ml_dsa_public()),
    };

    let dir_a = tempfile::tempdir().unwrap();
    let alice = daemon_with_iroh(dir_a.path(), "Alice", cfg.clone());
    drop(alice);
    {
        let mut store = Store::open(&dir_a.path().join("peergent.sqlite")).unwrap();
        store.upsert_relationship(&stored).unwrap();
    }
    let alice = daemon_open_with_iroh(dir_a.path(), cfg);

    let recipient_task = tokio::spawn(async move {
        let mut conn = fake_recipient
            .accept_timeout(Duration::from_secs(10))
            .await
            .unwrap();
        let hello: serde_json::Value = conn.recv_json().await.unwrap();
        assert_eq!(hello["message"]["type"], "channel_hello");
        let transcript = channel_auth_responder_bytes(&conn.channel_binding());
        let mut sig = bob.sign(SignatureDomain::ChannelAuth, &transcript);
        // Valid Ed25519 half (same endpoint id/TLS key), broken ML-DSA half.
        sig.ml_dsa.truncate(sig.ml_dsa.len() - 8);
        conn.send_json(&serde_json::json!({
            "v": 3,
            "message": {"type": "channel_auth", "signature": sig}
        }))
        .await
        .unwrap();
        let next = tokio::time::timeout(
            Duration::from_millis(800),
            conn.recv_json::<serde_json::Value>(),
        )
        .await;
        assert!(
            next.is_err() || next.unwrap().is_err(),
            "sender must not send Envelope after failed iroh ChannelAuth"
        );
        fake_recipient.close().await;
    });

    let err = alice
        .submit_draft(
            &bob_agent_id,
            vec![Part::Text {
                text: "hello".to_string(),
            }],
            "req",
            peergent::util::now_ms(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&err, DaemonError::Protocol(msg) if msg.contains("channel authentication failed")),
        "unexpected error: {err:?}"
    );
    assert!(alice.messages(&bob_agent_id).unwrap().is_empty());
    recipient_task.await.unwrap();
}
