use std::time::Duration;

use peergent_transport::{
    MAX_FRAME_LEN, NoiseListener, TransportError, TransportListener, connect_tcp,
};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Ping {
    n: u32,
    text: String,
}

fn public_key(secret: &[u8; 32]) -> [u8; 32] {
    let secret = x25519_dalek::StaticSecret::from(*secret);
    x25519_dalek::PublicKey::from(&secret).to_bytes()
}

#[tokio::test]
async fn loopback_roundtrip_pins_keys_and_matches_handshake_hash() {
    let server_secret = [7u8; 32];
    let client_secret = [9u8; 32];
    let listener = NoiseListener::bind("127.0.0.1:0", &server_secret)
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let mut conn = listener
            .accept_timeout(Duration::from_secs(3))
            .await
            .unwrap();
        let remote = conn.remote_static();
        let hash = conn.handshake_hash();
        let ping: Ping = conn.recv_json().await.unwrap();
        conn.send_json(&Ping {
            n: ping.n + 1,
            text: format!("echo:{}", ping.text),
        })
        .await
        .unwrap();
        (remote, hash)
    });

    let mut client = connect_tcp(
        addr,
        &client_secret,
        &public_key(&server_secret),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(client.remote_static(), public_key(&server_secret));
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

    let (server_remote, server_hash) = server.await.unwrap();
    assert_eq!(server_remote, public_key(&client_secret));
    assert_eq!(server_hash, client.handshake_hash());
}

#[tokio::test]
async fn wrong_expected_remote_key_is_rejected() {
    let listener = NoiseListener::bind("127.0.0.1:0", &[7u8; 32])
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = listener.accept_timeout(Duration::from_secs(2)).await;
    });

    let err = connect_tcp(addr, &[9u8; 32], &[42u8; 32], Duration::from_secs(2))
        .await
        .unwrap_err();
    assert!(matches!(err, TransportError::RemoteKeyMismatch));
    server.abort();
}

#[tokio::test]
async fn frame_size_limit_is_enforced_on_send_and_receive() {
    let listener = NoiseListener::bind("127.0.0.1:0", &[3u8; 32])
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut conn = listener.accept().await.unwrap();
        let first = conn.recv_bytes().await.unwrap();
        assert_eq!(first.len(), MAX_FRAME_LEN);
        // A second frame should never arrive.
        conn.recv_bytes().await
    });

    let mut client = connect_tcp(
        addr,
        &[5u8; 32],
        &public_key(&[3u8; 32]),
        Duration::from_secs(3),
    )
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
    let listener = NoiseListener::bind("127.0.0.1:0", &[7u8; 32])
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
async fn unified_listener_tcp_handshakes_are_concurrent() {
    use tokio::net::TcpStream;

    let server_secret = [7u8; 32];
    let client_secret = [9u8; 32];
    let listener = TransportListener::bind_tcp("127.0.0.1:0", None, &server_secret)
        .await
        .unwrap();
    let addr = listener.tcp_local_addr().unwrap();

    // One TCP client connects and stalls the Noise handshake.
    let _stalled = TcpStream::connect(addr).await.unwrap();

    // A second legitimate client must still complete its handshake promptly.
    let expected_server = public_key(&server_secret);
    let (server_conn, client) = tokio::join!(
        listener.accept_timeout(Duration::from_secs(3)),
        connect_tcp(
            addr,
            &client_secret,
            &expected_server,
            Duration::from_secs(3)
        )
    );
    let server_conn = server_conn.unwrap();
    let client = client.unwrap();
    assert_eq!(
        server_conn.transport(),
        peergent_transport::TransportKind::Tcp
    );
    assert_eq!(
        server_conn.authenticated_peer(),
        peergent_transport::AuthenticatedPeer::NoiseX25519(public_key(&client_secret))
    );
    assert_eq!(client.remote_static(), public_key(&server_secret));
}

#[tokio::test]
async fn unified_listener_serves_concurrent_tcp_connections_in_order() {
    use peergent_transport::{AuthenticatedPeer, TransportKind};

    let server_secret = [7u8; 32];
    let expected_server = public_key(&server_secret);
    let listener = TransportListener::bind_tcp("127.0.0.1:0", None, &server_secret)
        .await
        .unwrap();
    let addr = listener.tcp_local_addr().unwrap();

    // Both clients complete their handshakes concurrently *before* any
    // accept() call: the persistent accept loop queues both connections.
    let (c1, c2) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(
            connect_tcp(addr, &[9u8; 32], &expected_server, Duration::from_secs(3)),
            connect_tcp(addr, &[10u8; 32], &expected_server, Duration::from_secs(3)),
        )
    })
    .await
    .expect("both handshakes must complete without waiting for accept()");
    let c1 = c1.expect("client 1 handshake");
    let c2 = c2.expect("client 2 handshake");
    assert_eq!(c1.remote_static(), expected_server);
    assert_eq!(c2.remote_static(), expected_server);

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
    assert!(peers.contains(&AuthenticatedPeer::NoiseX25519(public_key(&[9u8; 32]))));
    assert!(peers.contains(&AuthenticatedPeer::NoiseX25519(public_key(&[10u8; 32]))));
}
