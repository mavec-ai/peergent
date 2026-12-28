use std::time::Duration;

use peergent_transport::{
    AuthenticatedPeer, ExpectedTcpPeer, MAX_FRAME_LEN, NoiseListener, NoiseStaticKeys,
    TransportError, TransportKind, TransportListener, connect_tcp,
};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Ping {
    n: u32,
    text: String,
}

fn keys(x_seed: u8, kem_seed: u8) -> NoiseStaticKeys {
    NoiseStaticKeys::new(&[x_seed; 32], &[kem_seed; 64])
}

#[test]
fn noise_static_keys_debug_redacts_secrets() {
    let keys = keys(7, 70);
    let debug = format!("{keys:?}");
    assert!(debug.contains("NoiseStaticKeys"));
    assert!(!debug.contains("[7, 7, 7"));
    assert!(!debug.contains("[70, 70"));
    let peer = keys.expected_peer();
    assert_eq!(peer.x25519, keys.x25519_public());
    assert_eq!(peer.ml_kem.as_ref(), &keys.ml_kem_public());
}

#[tokio::test]
async fn loopback_roundtrip_pins_hybrid_keys_and_matches_handshake_hash() {
    let server_keys = keys(7, 70);
    let client_keys = keys(9, 90);
    let expected_server = server_keys.expected_peer();
    let expected_client = client_keys.expected_peer();
    let listener = NoiseListener::bind("127.0.0.1:0", &server_keys)
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let mut conn = listener
            .accept_timeout(Duration::from_secs(3))
            .await
            .unwrap();
        let remote_x = conn.remote_static_x25519();
        let remote_kem = conn.remote_static_ml_kem();
        let hash = conn.handshake_hash();
        let peer = conn.authenticated_peer();
        let ping: Ping = conn.recv_json().await.unwrap();
        conn.send_json(&Ping {
            n: ping.n + 1,
            text: format!("echo:{}", ping.text),
        })
        .await
        .unwrap();
        (remote_x, remote_kem, hash, peer)
    });

    let mut client = connect_tcp(addr, &client_keys, &expected_server, Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(client.remote_static_x25519(), expected_server.x25519);
    assert_eq!(
        client.remote_static_ml_kem(),
        *expected_server.ml_kem.as_ref()
    );
    assert_eq!(
        client.authenticated_peer(),
        AuthenticatedPeer::NoiseHybrid {
            x25519: expected_server.x25519,
            ml_kem: expected_server.ml_kem.clone(),
        }
    );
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

    let (server_remote_x, server_remote_kem, server_hash, server_peer) = server.await.unwrap();
    assert_eq!(server_remote_x, expected_client.x25519);
    assert_eq!(server_remote_kem, *expected_client.ml_kem.as_ref());
    assert_eq!(
        server_peer,
        AuthenticatedPeer::NoiseHybrid {
            x25519: expected_client.x25519,
            ml_kem: expected_client.ml_kem.clone(),
        }
    );
    assert_eq!(server_hash, client.handshake_hash());
}

#[tokio::test]
async fn sequential_handshakes_use_fresh_ephemerals() {
    let server_keys = keys(7, 70);
    let client_keys = keys(9, 90);
    let expected_server = server_keys.expected_peer();
    let listener = NoiseListener::bind("127.0.0.1:0", &server_keys)
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut hashes = Vec::new();
        for _ in 0..2 {
            let conn = listener.accept().await.unwrap();
            hashes.push(conn.handshake_hash());
        }
        hashes
    });
    let first = connect_tcp(addr, &client_keys, &expected_server, Duration::from_secs(3))
        .await
        .unwrap();
    let second = connect_tcp(addr, &client_keys, &expected_server, Duration::from_secs(3))
        .await
        .unwrap();
    let hashes = server.await.unwrap();
    assert_ne!(first.handshake_hash(), second.handshake_hash());
    assert_eq!(hashes[0], first.handshake_hash());
    assert_eq!(hashes[1], second.handshake_hash());
}

#[tokio::test]
async fn wrong_expected_x25519_or_ml_kem_key_is_rejected() {
    let server_keys = keys(7, 70);
    let client_keys = keys(9, 90);
    let listener = NoiseListener::bind("127.0.0.1:0", &server_keys)
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let expected = server_keys.expected_peer();
    // Run the responder handshake for each attempt; the client aborts after
    // msg2 on mismatch, so the responder observes a failed/truncated handshake.
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let _ = listener.accept_timeout(Duration::from_secs(3)).await;
        }
    });

    // Wrong pinned X25519 key.
    let mut bad_x = expected.clone();
    bad_x.x25519[0] ^= 0x01;
    let err = connect_tcp(addr, &client_keys, &bad_x, Duration::from_secs(2))
        .await
        .unwrap_err();
    assert!(matches!(err, TransportError::RemoteKeyMismatch));

    // Wrong pinned ML-KEM key (X25519 correct): must also fail before msg3.
    let mut bad_kem = expected.clone();
    let mut kem = *bad_kem.ml_kem;
    kem[0] ^= 0x01;
    bad_kem = ExpectedTcpPeer::new(bad_kem.x25519, kem);
    let err = connect_tcp(addr, &client_keys, &bad_kem, Duration::from_secs(2))
        .await
        .unwrap_err();
    assert!(matches!(err, TransportError::RemoteKeyMismatch));
    server.await.unwrap();
}

#[tokio::test]
async fn frame_size_limit_is_enforced_on_send_and_receive() {
    let server_keys = keys(3, 30);
    let client_keys = keys(5, 50);
    let expected = server_keys.expected_peer();
    let listener = NoiseListener::bind("127.0.0.1:0", &server_keys)
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut conn = listener.accept().await.unwrap();
        let first = conn.recv_bytes().await.unwrap();
        assert_eq!(first.len(), MAX_FRAME_LEN);
        // A second (oversized) frame must never arrive.
        conn.recv_bytes().await
    });

    let mut client = connect_tcp(addr, &client_keys, &expected, Duration::from_secs(3))
        .await
        .unwrap();
    let max_payload = vec![0xABu8; MAX_FRAME_LEN];
    client.send_bytes(&max_payload).await.unwrap();
    let err = client
        .send_bytes(&vec![0xCDu8; MAX_FRAME_LEN + 1])
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        TransportError::MessageTooLarge {
            len,
            max
        } if len == MAX_FRAME_LEN + 1 && max == MAX_FRAME_LEN
    ));
    drop(client);
    let result = server.await.unwrap();
    assert!(result.is_err(), "oversized frame must not be sent");
}

#[tokio::test]
async fn stalled_handshake_times_out() {
    let server_keys = keys(7, 70);
    let listener = NoiseListener::bind("127.0.0.1:0", &server_keys)
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let _stalled = TcpStream::connect(addr).await.unwrap();

    let err = listener
        .accept_timeout(Duration::from_millis(120))
        .await
        .unwrap_err();
    assert!(matches!(err, TransportError::Timeout));
}

#[tokio::test]
async fn malformed_handshake_frames_are_rejected_before_allocation() {
    let server_keys = keys(7, 70);
    let listener = NoiseListener::bind("127.0.0.1:0", &server_keys)
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();

    // Zero-length handshake frame.
    let mut zero = TcpStream::connect(addr).await.unwrap();
    zero.write_all(&0u32.to_be_bytes()).await.unwrap();
    let err = listener.accept().await.unwrap_err();
    assert!(
        matches!(&err, TransportError::Protocol(msg) if msg.contains("invalid handshake frame length 0")),
        "unexpected error: {err:?}"
    );
    drop(zero);

    // Oversize handshake frame length is rejected without allocating it.
    let mut big = TcpStream::connect(addr).await.unwrap();
    big.write_all(&(65_536u32).to_be_bytes()).await.unwrap();
    let err = listener.accept().await.unwrap_err();
    assert!(
        matches!(&err, TransportError::Protocol(msg) if msg.contains("invalid handshake frame length 65536")),
        "unexpected error: {err:?}"
    );
    drop(big);
}

#[tokio::test]
async fn v2_like_noise_frame_is_rejected_and_never_reaches_application_data() {
    // A v2 `Noise_XX_25519` peer starts with a 2-byte length prefix (0x0020)
    // followed by its 32-byte e key. The first four bytes become an invalid
    // v3 4-byte frame length (0x0020ffff here) and are rejected immediately.
    let raw = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = raw.local_addr().unwrap();
    let raw_task = tokio::spawn(async move {
        let (mut stream, _) = raw.accept().await.unwrap();
        let mut msg1_len = [0u8; 4];
        stream.read_exact(&mut msg1_len).await.unwrap();
        let len = u32::from_be_bytes(msg1_len) as usize;
        let mut msg1 = vec![0u8; len];
        stream.read_exact(&mut msg1).await.unwrap();
        // v2 responder-style first frame: u16 length 32 + e pub starting 0xff 0xff.
        let mut v2_frame = vec![0x00, 0x20, 0xff, 0xff];
        v2_frame.extend_from_slice(&[0xaa; 44]);
        let _ = stream.write_all(&v2_frame).await;
        // Client must abort before sending msg3; observe EOF/reset shortly.
        let mut buf = [0u8; 3200];
        let read = tokio::time::timeout(Duration::from_millis(500), stream.read(&mut buf)).await;
        matches!(read, Ok(Ok(0)) | Ok(Err(_)) | Err(_))
    });

    let client_keys = keys(9, 90);
    let expected = keys(7, 70).expected_peer();
    let err = connect_tcp(addr, &client_keys, &expected, Duration::from_secs(2))
        .await
        .unwrap_err();
    assert!(
        matches!(&err, TransportError::Protocol(msg) if msg.contains("invalid handshake frame length")),
        "unexpected error: {err:?}"
    );
    let _ = raw_task.await.unwrap();
}

#[tokio::test]
async fn random_garbage_handshake_frame_is_rejected_without_panic() {
    let server_keys = keys(7, 70);
    let listener = NoiseListener::bind("127.0.0.1:0", &server_keys)
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let mut garbage = TcpStream::connect(addr).await.unwrap();
    let payload = vec![0x5au8; 1216];
    garbage
        .write_all(&(payload.len() as u32).to_be_bytes())
        .await
        .unwrap();
    garbage.write_all(&payload).await.unwrap();
    // Random bytes can look like a structurally valid msg1; in that case the
    // responder waits for msg3 until the bounded timeout. Either a typed
    // Noise error or a bounded timeout (no panic/crash) is acceptable.
    let err = listener
        .accept_timeout(Duration::from_millis(500))
        .await
        .unwrap_err();
    assert!(
        matches!(err, TransportError::Noise(_) | TransportError::Timeout),
        "unexpected: {err:?}"
    );
}

#[tokio::test]
async fn unified_listener_tcp_handshakes_are_concurrent() {
    let server_keys = keys(7, 70);
    let client_keys = keys(9, 90);
    let expected_server = server_keys.expected_peer();
    let expected_client = client_keys.expected_peer();
    let listener = TransportListener::bind_tcp("127.0.0.1:0", None, &server_keys)
        .await
        .unwrap();
    let addr = listener.tcp_local_addr().unwrap();

    // One TCP client connects and stalls the Noise handshake.
    let _stalled = TcpStream::connect(addr).await.unwrap();

    // A second legitimate client must still complete its handshake promptly.
    let (server_conn, client) = tokio::join!(
        listener.accept_timeout(Duration::from_secs(3)),
        connect_tcp(addr, &client_keys, &expected_server, Duration::from_secs(3))
    );
    let server_conn = server_conn.unwrap();
    let client = client.unwrap();
    assert_eq!(server_conn.transport(), TransportKind::Tcp);
    assert_eq!(
        server_conn.authenticated_peer(),
        AuthenticatedPeer::NoiseHybrid {
            x25519: expected_client.x25519,
            ml_kem: expected_client.ml_kem,
        }
    );
    assert_eq!(client.remote_static_x25519(), expected_server.x25519);
}

#[tokio::test]
async fn unified_listener_serves_concurrent_tcp_connections_in_order() {
    let server_keys = keys(7, 70);
    let client_a = keys(9, 90);
    let client_b = keys(10, 100);
    let expected_server = server_keys.expected_peer();
    let expected_a = client_a.expected_peer();
    let expected_b = client_b.expected_peer();
    let listener = TransportListener::bind_tcp("127.0.0.1:0", None, &server_keys)
        .await
        .unwrap();
    let addr = listener.tcp_local_addr().unwrap();

    // Both clients complete their handshakes concurrently *before* any
    // accept() call: the persistent accept loop queues both connections.
    let (c1, c2) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(
            connect_tcp(addr, &client_a, &expected_server, Duration::from_secs(3)),
            connect_tcp(addr, &client_b, &expected_server, Duration::from_secs(3)),
        )
    })
    .await
    .expect("both handshakes must complete without waiting for accept()");
    let c1 = c1.expect("client 1 handshake");
    let c2 = c2.expect("client 2 handshake");
    assert_eq!(c1.remote_static_x25519(), expected_server.x25519);
    assert_eq!(c2.remote_static_x25519(), expected_server.x25519);

    let a1 = listener
        .accept_timeout(Duration::from_secs(3))
        .await
        .expect("first concurrent connection accepted");
    let a2 = listener
        .accept_timeout(Duration::from_secs(3))
        .await
        .expect("second concurrent connection must be queued, not dropped");
    assert_eq!(a1.transport(), TransportKind::Tcp);
    assert_eq!(a2.transport(), TransportKind::Tcp);

    let peers = [a1.authenticated_peer(), a2.authenticated_peer()];
    assert!(peers.contains(&AuthenticatedPeer::NoiseHybrid {
        x25519: expected_a.x25519,
        ml_kem: expected_a.ml_kem,
    }));
    assert!(peers.contains(&AuthenticatedPeer::NoiseHybrid {
        x25519: expected_b.x25519,
        ml_kem: expected_b.ml_kem,
    }));
}

#[test]
fn seeded_malformed_handshake_frames_never_panic() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        let mut x = state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        state = x;
        x
    };
    for _ in 0..300 {
        let len = (next() as usize) % 4096;
        let mut data: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        let _ = peergent_transport::noise::fuzz_read_responder_handshake(&data);
        // Also feed raw payload bytes whose first 4 bytes look like a length
        // prefix into the production responder handshake reader. (The 4-byte
        // TCP framing layer itself is covered by the framing/nonce tests above.)
        if len >= 4 {
            data[..4].copy_from_slice(&((len - 4) as u32).to_be_bytes());
            let _ = peergent_transport::noise::fuzz_read_responder_handshake(&data);
        }
    }
    // Explicit empty/oversize bounds reject before parsing.
    assert!(peergent_transport::noise::fuzz_read_responder_handshake(&[]).is_err());
    assert!(peergent_transport::noise::fuzz_read_responder_handshake(&vec![0u8; 65_536]).is_err());
}
