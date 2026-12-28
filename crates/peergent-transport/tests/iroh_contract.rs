mod common;

use std::time::Duration;

use common::{RecordingProxy, b64_id, ed25519_public, raw_endpoint, reserve_proxy, start_relay};
use peergent_core::EndpointDescriptor;
use peergent_transport::{IROH_ALPN, IrohConfig, IrohTransport, MAX_FRAME_LEN, TransportError};
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Ping {
    n: u32,
    text: String,
}

fn config(relay_url: &str, roots: &[Vec<u8>]) -> IrohConfig {
    IrohConfig::custom_relay(vec![relay_url.to_string()], roots.to_vec(), true)
}

#[tokio::test]
async fn iroh_relay_only_roundtrip_matches_identity_and_channel_binding() {
    let relay = start_relay(None).await;
    let seed_a = [7u8; 32];
    let seed_b = [9u8; 32];
    let a = IrohTransport::bind(&seed_a, config(&relay.relay_url, &relay.tls_roots_der))
        .await
        .unwrap();
    let b = IrohTransport::bind(&seed_b, config(&relay.relay_url, &relay.tls_roots_der))
        .await
        .unwrap();
    assert_eq!(a.endpoint_id_bytes(), ed25519_public(&seed_a));
    assert_eq!(b.endpoint_id_bytes(), ed25519_public(&seed_b));

    let desc_a = a.descriptor().unwrap();
    let desc_b = b.descriptor().unwrap();
    match &desc_a {
        EndpointDescriptor::Iroh {
            endpoint_id,
            relay_url,
            direct_addrs,
        } => {
            assert_eq!(endpoint_id, &b64_id(&ed25519_public(&seed_a)));
            assert_eq!(relay_url.as_deref(), Some(relay.relay_url.as_str()));
            assert!(direct_addrs.is_empty(), "relay-only has no direct addrs");
        }
        other => panic!("expected iroh descriptor, got {other:?}"),
    }
    let _ = desc_b;

    let server = tokio::spawn(async move {
        let mut conn = a.accept_timeout(Duration::from_secs(10)).await.unwrap();
        let remote = match conn.authenticated_peer() {
            peergent_transport::AuthenticatedPeer::IrohEd25519(key) => key,
            other => panic!("expected iroh auth, got {other:?}"),
        };
        let binding = conn.channel_binding();
        let ping: Ping = conn.recv_json().await.unwrap();
        conn.send_json(&Ping {
            n: ping.n + 1,
            text: format!("echo:{}", ping.text),
        })
        .await
        .unwrap();
        (a, remote, binding)
    });

    let mut client = b
        .connect(&desc_a, &ed25519_public(&seed_a), Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(
        client.authenticated_peer(),
        peergent_transport::AuthenticatedPeer::IrohEd25519(ed25519_public(&seed_a))
    );
    let client_binding = client.channel_binding();
    client
        .send_json(&Ping {
            n: 41,
            text: "hello".to_string(),
        })
        .await
        .unwrap();
    let reply: Ping = client.recv_json().await.unwrap();
    assert_eq!(
        reply,
        Ping {
            n: 42,
            text: "echo:hello".to_string()
        }
    );
    // The client is the last receiver: close so the server reply is not dropped.
    client.close();
    let (a, remote, server_binding) = server.await.unwrap();
    assert_eq!(remote, ed25519_public(&seed_b));
    assert_eq!(server_binding, client_binding);
    a.close().await;
    b.close().await;
}

#[tokio::test]
async fn iroh_channel_bindings_differ_between_connections() {
    let relay = start_relay(None).await;
    let a = IrohTransport::bind(&[1u8; 32], config(&relay.relay_url, &relay.tls_roots_der))
        .await
        .unwrap();
    let b = IrohTransport::bind(&[2u8; 32], config(&relay.relay_url, &relay.tls_roots_der))
        .await
        .unwrap();
    let desc_a = a.descriptor().unwrap();
    let expected_a = ed25519_public(&[1u8; 32]);
    let mut bindings = Vec::new();
    for _ in 0..2 {
        let (server_binding, client_binding) = tokio::join!(
            async {
                let mut conn = a.accept_timeout(Duration::from_secs(10)).await.unwrap();
                let binding = conn.channel_binding();
                let _: Ping = conn.recv_json().await.unwrap();
                conn.send_json(&Ping {
                    n: 1,
                    text: "ok".into(),
                })
                .await
                .unwrap();
                binding
            },
            async {
                let mut client = b
                    .connect(&desc_a, &expected_a, Duration::from_secs(10))
                    .await
                    .unwrap();
                client
                    .send_json(&Ping {
                        n: 0,
                        text: "hi".into(),
                    })
                    .await
                    .unwrap();
                let _: Ping = client.recv_json().await.unwrap();
                let binding = client.channel_binding();
                client.close();
                binding
            }
        );
        assert_eq!(client_binding, server_binding);
        bindings.push(client_binding);
    }
    assert_ne!(
        bindings[0], bindings[1],
        "each QUIC connection must yield a fresh channel binding"
    );
    a.close().await;
    b.close().await;
}

#[tokio::test]
async fn iroh_connect_rejects_wrong_identity_and_malformed_descriptors() {
    let relay = start_relay(None).await;
    let a = IrohTransport::bind(&[3u8; 32], config(&relay.relay_url, &relay.tls_roots_der))
        .await
        .unwrap();
    let desc = a.descriptor().unwrap();

    // Expected key differs from the descriptor's endpoint id: rejected before dialing.
    let err = a
        .connect(&desc, &ed25519_public(&[4u8; 32]), Duration::from_secs(2))
        .await
        .unwrap_err();
    assert!(matches!(err, TransportError::RemoteKeyMismatch));

    let bad_id = EndpointDescriptor::iroh("not-a-key", Some(relay.relay_url.clone()), vec![]);
    let err = a
        .connect(&bad_id, &ed25519_public(&[3u8; 32]), Duration::from_secs(2))
        .await
        .unwrap_err();
    assert!(matches!(err, TransportError::InvalidAddress(_)));

    let no_addr = EndpointDescriptor::iroh(b64_id(&ed25519_public(&[3u8; 32])), None, vec![]);
    let err = a
        .connect(
            &no_addr,
            &ed25519_public(&[3u8; 32]),
            Duration::from_secs(2),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, TransportError::InvalidAddress(_)));
    a.close().await;
}

#[tokio::test]
async fn iroh_frame_limit_is_enforced_and_oversize_receive_is_rejected() {
    let relay = start_relay(None).await;
    let server_seed = [5u8; 32];
    let server = IrohTransport::bind(&server_seed, config(&relay.relay_url, &relay.tls_roots_der))
        .await
        .unwrap();
    let expected = ed25519_public(&server_seed);

    let server_task = tokio::spawn(async move {
        let mut conn = server
            .accept_timeout(Duration::from_secs(10))
            .await
            .unwrap();
        let max_payload = conn.recv_bytes().await.unwrap();
        assert_eq!(max_payload.len(), MAX_FRAME_LEN);
        // Next frame claims MAX_FRAME_LEN+1 bytes: rejected before allocation/read.
        let err = conn.recv_bytes().await.unwrap_err();
        assert!(matches!(
            err,
            TransportError::MessageTooLarge { len, max }
                if len == MAX_FRAME_LEN + 1 && max == MAX_FRAME_LEN
        ));
        (server, conn)
    });

    // Raw client sends a max-size frame then only an oversized length header.
    let raw = raw_endpoint(&[6u8; 32], &relay.relay_url, &relay.tls_roots_der, true).await;
    let addr = iroh::EndpointAddr::from_parts(
        iroh::EndpointId::from_bytes(&expected).unwrap(),
        [iroh::TransportAddr::Relay(relay.relay_url.parse().unwrap())],
    );
    let conn = raw.connect(addr, IROH_ALPN).await.unwrap();
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    send.write_all(&(MAX_FRAME_LEN as u32).to_be_bytes())
        .await
        .unwrap();
    send.write_all(&vec![0xABu8; MAX_FRAME_LEN]).await.unwrap();
    send.write_all(&((MAX_FRAME_LEN + 1) as u32).to_be_bytes())
        .await
        .unwrap();
    let (_server, mut server_conn) = server_task.await.unwrap();
    // Sending an oversized frame is refused client-side by the transport API.
    let err = server_conn
        .send_bytes(&vec![0xCDu8; MAX_FRAME_LEN + 1])
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        TransportError::MessageTooLarge { len, max }
            if len == MAX_FRAME_LEN + 1 && max == MAX_FRAME_LEN
    ));
    server_conn.close();
    raw.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn iroh_accept_is_not_blocked_by_a_stalled_incoming_connection() {
    let relay = start_relay(None).await;
    let server_seed = [11u8; 32];
    let server = IrohTransport::bind(&server_seed, config(&relay.relay_url, &relay.tls_roots_der))
        .await
        .unwrap();
    let server_desc = server.descriptor().unwrap();
    let server_id = iroh::EndpointId::from_bytes(&ed25519_public(&server_seed)).unwrap();
    let server_addr = iroh::EndpointAddr::from_parts(
        server_id,
        [iroh::TransportAddr::Relay(relay.relay_url.parse().unwrap())],
    );

    let expected_server = ed25519_public(&server_seed);
    let (accepted, (stalled, _stalled_conn, client, mut conn, elapsed)) =
        tokio::join!(server.accept_timeout(Duration::from_secs(5)), async {
            // Stalled raw client: completes the QUIC handshake but never writes
            // to a bidirectional stream.
            let stalled =
                raw_endpoint(&[12u8; 32], &relay.relay_url, &relay.tls_roots_der, true).await;
            let stalled_conn = stalled.connect(server_addr, IROH_ALPN).await.unwrap();
            let client =
                IrohTransport::bind(&[13u8; 32], config(&relay.relay_url, &relay.tls_roots_der))
                    .await
                    .unwrap();
            let started = std::time::Instant::now();
            let mut conn = client
                .connect(&server_desc, &expected_server, Duration::from_secs(5))
                .await
                .unwrap();
            // QUIC only signals accept_bi to the server once the client writes.
            conn.send_json(&Ping {
                n: 1,
                text: "ok".into(),
            })
            .await
            .unwrap();
            (stalled, stalled_conn, client, conn, started.elapsed())
        });
    let mut accepted = accepted.unwrap();
    assert!(
        elapsed < Duration::from_secs(3),
        "legit iroh connection must not wait for the stalled one"
    );
    assert_eq!(
        accepted.authenticated_peer(),
        peergent_transport::AuthenticatedPeer::IrohEd25519(ed25519_public(&[13u8; 32]))
    );
    let ping: Ping = accepted.recv_json().await.unwrap();
    assert_eq!(ping.text, "ok");
    accepted
        .send_json(&Ping {
            n: 2,
            text: "ok".into(),
        })
        .await
        .unwrap();
    let reply: Ping = conn.recv_json().await.unwrap();
    assert_eq!(reply.n, 2);
    conn.close();
    accepted.close();
    stalled.close().await;
    client.close().await;
    server.close().await;
}

#[tokio::test]
async fn relay_path_carries_only_ciphertext() {
    let (proxy_listener, _proxy_addr, proxy_url) = reserve_proxy().await;
    // Relay authenticates clients against the advertised proxy URL while
    // binding its real TLS listener on a different port behind the proxy.
    let relay = start_relay(Some(proxy_url.clone())).await;
    let _proxy = RecordingProxy::start(proxy_listener, proxy_url.clone(), relay.https_addr);

    let cfg = config(&relay.relay_url, &relay.tls_roots_der);
    let a = IrohTransport::bind(&[21u8; 32], cfg.clone()).await.unwrap();
    let b = IrohTransport::bind(&[22u8; 32], cfg).await.unwrap();
    let desc_a = a.descriptor().unwrap();

    let marker = "PEERGENT-RELAY-PLAINTEXT-MARKER-7f3c9a";
    let server = tokio::spawn(async move {
        let mut conn = a.accept_timeout(Duration::from_secs(10)).await.unwrap();
        let ping: Ping = conn.recv_json().await.unwrap();
        assert_eq!(ping.text, marker);
        conn.send_json(&Ping {
            n: 2,
            text: format!("reply:{marker}"),
        })
        .await
        .unwrap();
        a
    });
    let mut client = b
        .connect(
            &desc_a,
            &ed25519_public(&[21u8; 32]),
            Duration::from_secs(10),
        )
        .await
        .unwrap();
    client
        .send_json(&Ping {
            n: 1,
            text: marker.to_string(),
        })
        .await
        .unwrap();
    let reply: Ping = client.recv_json().await.unwrap();
    assert_eq!(reply.text, format!("reply:{marker}"));
    client.close();
    let a = server.await.unwrap();

    let captured = _proxy.captured.lock().await;
    assert!(
        !captured.is_empty(),
        "proxy must have observed relay traffic"
    );
    assert!(
        !captured
            .windows(marker.len())
            .any(|window| window == marker.as_bytes()),
        "plaintext marker leaked to the relay path ({} bytes observed)",
        captured.len()
    );
    drop(captured);
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn iroh_serves_concurrent_connections_without_dropping_later_ones() {
    let relay = start_relay(None).await;
    let server_seed = [41u8; 32];
    let server = IrohTransport::bind(&server_seed, config(&relay.relay_url, &relay.tls_roots_der))
        .await
        .unwrap();
    let desc = server.descriptor().unwrap();
    let expected_server = ed25519_public(&server_seed);
    let relay_url = relay.relay_url.clone();
    let roots = relay.tls_roots_der.clone();

    let (sent_tx, mut sent_rx) = tokio::sync::mpsc::channel::<()>(2);
    let spawn_client = |seed: [u8; 32], n: u32, text: &'static str| {
        let desc = desc.clone();
        let relay_url = relay_url.clone();
        let roots = roots.clone();
        let sent_tx = sent_tx.clone();
        tokio::spawn(async move {
            let client = IrohTransport::bind(&seed, config(&relay_url, &roots))
                .await
                .unwrap();
            let mut conn = client
                .connect(&desc, &expected_server, Duration::from_secs(5))
                .await
                .unwrap();
            conn.send_json(&Ping {
                n,
                text: text.to_string(),
            })
            .await
            .unwrap();
            // Signal once the first frame is written (server accept_bi can now
            // complete and queue the connection, before any accept() call).
            let _ = sent_tx.send(()).await;
            let reply: Ping = conn.recv_json().await.unwrap();
            // Last receiver closes; keep the endpoint alive in the tuple.
            conn.close();
            (client, reply)
        })
    };
    let t1 = spawn_client([42u8; 32], 1, "one");
    let t2 = spawn_client([43u8; 32], 2, "two");
    drop(sent_tx);
    // Wait until both clients wrote their first frame; deterministic evidence
    // that both connections were accepted and queued before we consume them.
    tokio::time::timeout(Duration::from_secs(5), async {
        sent_rx.recv().await.expect("client 1 sent");
        sent_rx.recv().await.expect("client 2 sent");
    })
    .await
    .expect("both clients must connect and send without accept() being called");
    // Give both server accept tasks a moment to push into the queue (the
    // frames are already in flight; accept_timeout would also wait for them).
    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut accepted = Vec::new();
    for _ in 0..2 {
        let mut conn = server
            .accept_timeout(Duration::from_secs(5))
            .await
            .expect("both concurrent connections must be queued and accepted");
        let ping: Ping = conn.recv_json().await.unwrap();
        conn.send_json(&Ping {
            n: ping.n + 10,
            text: format!("echo:{}", ping.text),
        })
        .await
        .unwrap();
        accepted.push(conn);
    }
    let (c1, r1) = t1.await.unwrap();
    let (c2, r2) = t2.await.unwrap();
    let mut texts = vec![r1.text, r2.text];
    texts.sort();
    assert_eq!(texts, vec!["echo:one".to_string(), "echo:two".to_string()]);
    for conn in accepted {
        conn.close();
    }
    c1.close().await;
    c2.close().await;
    server.close().await;
}

#[tokio::test]
async fn iroh_rejects_classical_tls_group_and_old_alpn() {
    use common::{classical_only_provider, raw_endpoint_with};

    let relay = start_relay(None).await;
    let relay_cfg = config(&relay.relay_url, &relay.tls_roots_der);
    let client_seed = [21u8; 32];
    let client = IrohTransport::bind(&client_seed, relay_cfg.clone())
        .await
        .unwrap();

    // 1) Classical-only raw server (ALPN /3): the peergent dialer must reject
    //    the negotiated classical group after the TLS handshake.
    let classical_seed = [22u8; 32];
    let classical = raw_endpoint_with(
        &classical_seed,
        &relay.relay_url,
        &relay.tls_roots_der,
        true,
        IROH_ALPN,
        Some(classical_only_provider()),
    )
    .await;
    let classical_server = tokio::spawn(async move {
        if let Ok(Some(incoming)) =
            tokio::time::timeout(Duration::from_secs(3), classical.accept()).await
        {
            let _ = tokio::time::timeout(Duration::from_secs(2), incoming).await;
        }
        classical
    });
    let classical_desc = EndpointDescriptor::iroh(
        b64_id(&ed25519_public(&classical_seed)),
        Some(relay.relay_url.clone()),
        vec![],
    );
    let err = client
        .connect(
            &classical_desc,
            &ed25519_public(&classical_seed),
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&err, TransportError::Protocol(msg) if msg.contains("did not negotiate X25519MLKEM768")),
        "unexpected error: {err:?}"
    );
    let classical = classical_server.await.unwrap();
    classical.close().await;

    // 2) Classical-only raw client dialing the peergent server with ALPN /3:
    //    the server accept loop rejects it before any stream/data is accepted.
    let server_seed = [23u8; 32];
    let server = IrohTransport::bind(&server_seed, relay_cfg.clone())
        .await
        .unwrap();
    let server_addr = iroh::EndpointAddr::from_parts(
        iroh::EndpointId::from_bytes(&ed25519_public(&server_seed)).unwrap(),
        [iroh::TransportAddr::Relay(relay.relay_url.parse().unwrap())],
    );
    let classical_client = raw_endpoint_with(
        &[24u8; 32],
        &relay.relay_url,
        &relay.tls_roots_der,
        true,
        IROH_ALPN,
        Some(classical_only_provider()),
    )
    .await;
    if let Ok(conn) = classical_client.connect(server_addr, IROH_ALPN).await {
        let _ = conn.open_bi().await;
    }
    let accepted = server.accept_timeout(Duration::from_millis(800)).await;
    assert!(
        matches!(accepted, Err(TransportError::Timeout)),
        "classical-only client must not be accepted: {accepted:?}"
    );
    classical_client.close().await;
    server.close().await;

    // 3) Old ALPN /1 raw server: the peergent dialer cannot negotiate the old
    //    ALPN and never falls back.
    let old_seed = [25u8; 32];
    let old = raw_endpoint_with(
        &old_seed,
        &relay.relay_url,
        &relay.tls_roots_der,
        true,
        b"peergent/transport/1",
        None,
    )
    .await;
    let old_server = tokio::spawn(async move {
        if let Ok(Some(incoming)) = tokio::time::timeout(Duration::from_secs(2), old.accept()).await
        {
            let _ = tokio::time::timeout(Duration::from_secs(2), incoming).await;
        }
        old
    });
    let old_desc = EndpointDescriptor::iroh(
        b64_id(&ed25519_public(&old_seed)),
        Some(relay.relay_url.clone()),
        vec![],
    );
    let err = client
        .connect(
            &old_desc,
            &ed25519_public(&old_seed),
            Duration::from_secs(3),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            TransportError::Iroh(_) | TransportError::Protocol(_) | TransportError::Timeout
        ),
        "unexpected old-ALPN error: {err:?}"
    );
    let old = old_server.await.unwrap();
    old.close().await;
    client.close().await;
}
