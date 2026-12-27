use std::time::Duration;

use serde::{Deserialize, Serialize};
use tensord_transport::{MAX_FRAME_LEN, SecureListener, TransportError, connect};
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
    let listener = SecureListener::bind("127.0.0.1:0", &server_secret)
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

    let mut client = connect(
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
    let listener = SecureListener::bind("127.0.0.1:0", &[7u8; 32])
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = listener.accept_timeout(Duration::from_secs(2)).await;
    });

    let err = connect(addr, &[9u8; 32], &[42u8; 32], Duration::from_secs(2))
        .await
        .unwrap_err();
    assert!(matches!(err, TransportError::RemoteKeyMismatch));
    server.abort();
}

#[tokio::test]
async fn frame_size_limit_is_enforced_on_send_and_receive() {
    let listener = SecureListener::bind("127.0.0.1:0", &[3u8; 32])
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

    let mut client = connect(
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
    let listener = SecureListener::bind("127.0.0.1:0", &[7u8; 32])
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
