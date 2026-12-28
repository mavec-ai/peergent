//! Release-mode transport performance measurements (ignored by default).
//!
//! Run: `cargo test --release -p peergent-transport --test perf_v3 -- --ignored --nocapture`

mod common;

use std::time::{Duration, Instant};

use peergent_transport::{IrohConfig, IrohTransport, NoiseListener, NoiseStaticKeys, connect_tcp};
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "release-mode performance measurement"]
async fn measure_tcp_hybrid_noise_handshake_performance() {
    const N: u32 = 20;
    let server_keys = NoiseStaticKeys::new(&[7u8; 32], &[70u8; 64]);
    let client_keys = NoiseStaticKeys::new(&[9u8; 32], &[90u8; 64]);
    let expected_server = server_keys.expected_peer();
    let listener = NoiseListener::bind("127.0.0.1:0", &server_keys)
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for _ in 0..N {
            let mut conn = listener
                .accept_timeout(Duration::from_secs(5))
                .await
                .unwrap();
            let ping: serde_json::Value = conn.recv_json().await.unwrap();
            conn.send_json(&json!({"echo": ping["n"]})).await.unwrap();
        }
    });

    let start = Instant::now();
    for _ in 0..N {
        let mut conn = connect_tcp(addr, &client_keys, &expected_server, Duration::from_secs(5))
            .await
            .unwrap();
        conn.send_json(&json!({"n": 1})).await.unwrap();
        let reply: serde_json::Value = conn.recv_json().await.unwrap();
        assert_eq!(reply["echo"], 1);
    }
    let elapsed = start.elapsed();
    let avg = elapsed.as_secs_f64() * 1000.0 / f64::from(N);
    server.await.unwrap();
    println!(
        "TCP hybridXX handshake + 2 JSON frames ({N} sequential loopback): {elapsed:?} total, {avg:.3} ms/conn"
    );
    if !cfg!(debug_assertions) {
        assert!(avg < 1000.0, "hybrid TCP handshake too slow: {avg} ms");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "release-mode performance measurement"]
async fn measure_iroh_local_relay_handshake_performance() {
    const N: u32 = 5;
    let relay = common::start_relay(None).await;
    let cfg = IrohConfig::custom_relay(
        vec![relay.relay_url.clone()],
        relay.tls_roots_der.clone(),
        true,
    );
    let seed_a = [7u8; 32];
    let seed_b = [9u8; 32];
    let a = IrohTransport::bind(&seed_a, cfg.clone()).await.unwrap();
    let b = IrohTransport::bind(&seed_b, cfg).await.unwrap();
    let desc_a = a.descriptor().unwrap();
    let expected_a = common::ed25519_public(&seed_a);

    let server = tokio::spawn(async move {
        for _ in 0..N {
            let mut conn = a.accept_timeout(Duration::from_secs(10)).await.unwrap();
            let ping: serde_json::Value = conn.recv_json().await.unwrap();
            conn.send_json(&json!({"echo": ping["n"]})).await.unwrap();
        }
        a
    });

    let start = Instant::now();
    for _ in 0..N {
        let mut conn = b
            .connect(&desc_a, &expected_a, Duration::from_secs(10))
            .await
            .unwrap();
        conn.send_json(&json!({"n": 1})).await.unwrap();
        let reply: serde_json::Value = conn.recv_json().await.unwrap();
        assert_eq!(reply["echo"], 1);
        conn.close();
    }
    let elapsed = start.elapsed();
    let avg = elapsed.as_secs_f64() * 1000.0 / f64::from(N);
    let a = server.await.unwrap();
    a.close().await;
    b.close().await;
    println!(
        "iroh local-relay hybrid-TLS connection + 2 JSON frames ({N} sequential): {elapsed:?} total, {avg:.3} ms/conn"
    );
    if !cfg!(debug_assertions) {
        assert!(avg < 2000.0, "iroh local handshake too slow: {avg} ms");
    }
}
