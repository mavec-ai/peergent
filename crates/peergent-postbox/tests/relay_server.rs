use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use peergent_crypto::b64url_encode;
use peergent_postbox::{
    POSTBOX_CLOCK_SKEW_MS, POSTBOX_MAX_REQUEST_FRAME_BYTES, POSTBOX_MAX_RESPONSE_FRAME_BYTES,
    POSTBOX_MAX_TTL_MS, PostboxApi, PostboxClientConfig, PostboxEndpoint, PostboxError,
    PostboxErrorCode, PostboxQueue, PostboxRecord, PostboxRequest, PostboxResponse, PostboxServer,
    PostboxServerConfig, TcpPostboxClient, read_frame,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn rec(route: u8, deposit: u8, expires_at_ms: u64, fill: u8) -> PostboxRecord {
    PostboxRecord {
        v: 1,
        routing_id: b64url_encode([route; 16]),
        deposit_id: b64url_encode([deposit; 16]),
        expires_at_ms,
        ephemeral_pub: b64url_encode([3u8; 32]),
        nonce: b64url_encode([4u8; 24]),
        ciphertext: b64url_encode(vec![fill; 32]),
    }
}

fn rid(byte: u8) -> String {
    b64url_encode([byte; 16])
}

fn did(byte: u8) -> String {
    b64url_encode([byte; 16])
}

fn cfg() -> PostboxServerConfig {
    PostboxServerConfig::default()
}

#[test]
fn queue_deposit_fetch_ack_idempotency_and_tombstones() {
    let queue = PostboxQueue::new(cfg());
    let now = 1_000_000;
    let expires = now + POSTBOX_MAX_TTL_MS;
    let r1 = rec(1, 1, expires, 0xAA);
    let r1_conflict = rec(1, 1, expires, 0xBB);
    let r2 = rec(1, 2, expires, 0xCC);

    assert!(!queue.deposit(&r1, now).unwrap().duplicate);
    assert!(queue.deposit(&r1, now).unwrap().duplicate);
    assert_eq!(
        queue.deposit(&r1_conflict, now),
        Err(PostboxErrorCode::Conflict)
    );
    assert!(!queue.deposit(&r2, now).unwrap().duplicate);

    // Fetch does not delete and preserves insertion order across repeated calls.
    assert_eq!(
        queue.fetch(&[rid(1)], now).unwrap(),
        vec![r1.clone(), r2.clone()]
    );
    assert_eq!(
        queue.fetch(&[rid(1)], now).unwrap(),
        vec![r1.clone(), r2.clone()]
    );
    // Dedupes repeated routing IDs and returns empty for unknown mailboxes.
    assert_eq!(
        queue.fetch(&[rid(1), rid(1)], now).unwrap(),
        vec![r1.clone(), r2.clone()]
    );
    assert!(queue.fetch(&[rid(9)], now).unwrap().is_empty());
    assert!(queue.fetch(&[], now).unwrap().is_empty());

    // Ack deletes, creates a positive tombstone, and is idempotent.
    assert_eq!(queue.ack(&rid(1), &[did(1)], now).unwrap(), 1);
    assert_eq!(queue.fetch(&[rid(1)], now).unwrap(), vec![r2.clone()]);
    assert_eq!(queue.stats().records, 1);
    assert_eq!(queue.stats().tombstones, 1);
    assert!(queue.deposit(&r1, now).unwrap().duplicate);
    assert_eq!(
        queue.deposit(&r1_conflict, now),
        Err(PostboxErrorCode::Conflict)
    );
    assert_eq!(queue.fetch(&[rid(1)], now).unwrap(), vec![r2.clone()]);
    // Known/unknown deposit IDs in one ack; duplicate IDs are processed once.
    assert_eq!(queue.ack(&rid(1), &[did(2), did(2)], now).unwrap(), 1);
    assert_eq!(queue.ack(&rid(1), &[did(1)], now).unwrap(), 0);
    assert_eq!(queue.ack(&rid(1), &[did(2)], now).unwrap(), 0);
    assert!(queue.fetch(&[rid(1)], now).unwrap().is_empty());
    assert_eq!(queue.stats().records, 0);
    assert_eq!(queue.stats().mailboxes, 0);
    // Positive tombstone was not downgraded by the repeated ack.
    assert_eq!(
        queue.deposit(&r1_conflict, now),
        Err(PostboxErrorCode::Conflict)
    );

    // Ack-before-deposit creates a negative tombstone that swallows the late
    // deposit as a duplicate no-op without storing it.
    let queue2 = PostboxQueue::new(cfg());
    assert_eq!(queue2.ack(&rid(2), &[did(9)], now).unwrap(), 0);
    assert_eq!(queue2.stats().tombstones, 1);
    let late = rec(2, 9, expires, 0xDD);
    let late_other = rec(2, 9, expires, 0xEE);
    assert!(queue2.deposit(&late, now).unwrap().duplicate);
    assert!(queue2.deposit(&late_other, now).unwrap().duplicate);
    assert!(queue2.fetch(&[rid(2)], now).unwrap().is_empty());
    assert_eq!(queue2.stats().records, 0);
}

#[test]
fn queue_fetch_caps_at_eight_in_request_then_insertion_order() {
    let mut config = cfg();
    config.max_records_per_mailbox = 10;
    let queue = PostboxQueue::new(config);
    let now = 1_000;
    let expires = now + POSTBOX_MAX_TTL_MS;
    for d in 1..=5u8 {
        queue.deposit(&rec(1, d, expires, d), now).unwrap();
        queue
            .deposit(&rec(2, 10 + d, expires, 10 + d), now)
            .unwrap();
    }

    let first = queue.fetch(&[rid(2), rid(1)], now).unwrap();
    assert_eq!(first.len(), 8);
    assert_eq!(
        first
            .iter()
            .map(|r| r.deposit_id.clone())
            .collect::<Vec<_>>(),
        vec![
            did(11),
            did(12),
            did(13),
            did(14),
            did(15),
            did(1),
            did(2),
            did(3)
        ]
    );

    assert_eq!(queue.fetch(&[rid(1)], now).unwrap().len(), 5);
    let capped = queue.fetch(&[rid(1), rid(2)], now).unwrap();
    assert_eq!(capped.len(), 8);
    assert_eq!(capped[4].deposit_id, did(5));
    assert_eq!(capped[5].deposit_id, did(11));
    assert_eq!(capped[7].deposit_id, did(13));

    // Ack the first three records of mailbox 1; next fetch sees the remaining.
    assert_eq!(
        queue.ack(&rid(1), &[did(1), did(2), did(3)], now).unwrap(),
        3
    );
    let remaining = queue.fetch(&[rid(1)], now).unwrap();
    assert_eq!(
        remaining
            .iter()
            .map(|r| r.deposit_id.clone())
            .collect::<Vec<_>>(),
        vec![did(4), did(5)]
    );

    // Fetch bounds.
    let nine_ids = vec![rid(1); 9];
    assert_eq!(
        queue.fetch(&nine_ids, now),
        Err(PostboxErrorCode::TooManyRoutingIds)
    );
    assert_eq!(
        queue.fetch(&["bad".to_string()], now),
        Err(PostboxErrorCode::InvalidRequest)
    );
    assert_eq!(
        queue.ack(&rid(1), &vec![did(1); 65], now),
        Err(PostboxErrorCode::InvalidRequest)
    );
    assert_eq!(
        queue.ack("bad", &[did(1)], now),
        Err(PostboxErrorCode::InvalidRequest)
    );
    assert_eq!(
        queue.ack(&rid(1), &["bad".to_string()], now),
        Err(PostboxErrorCode::InvalidRequest)
    );
}

#[test]
fn queue_expiry_purges_records_and_tombstones_and_rejects_expired_deposits() {
    let queue = PostboxQueue::new(cfg());
    let now = 1_000;
    let short = rec(1, 1, now + 100, 0);
    assert!(!queue.deposit(&short, now).unwrap().duplicate);
    assert_eq!(queue.fetch(&[rid(1)], now + 99).unwrap().len(), 1);
    assert!(queue.fetch(&[rid(1)], now + 100).unwrap().is_empty());
    let stats = queue.stats();
    assert_eq!((stats.records, stats.bytes, stats.mailboxes), (0, 0, 0));
    assert_eq!(
        queue.deposit(&short, now + 100),
        Err(PostboxErrorCode::Expired)
    );
    assert_eq!(
        queue.deposit(&rec(2, 1, now, 0), now),
        Err(PostboxErrorCode::Expired)
    );
    // Upper bound: now + TTL + skew is accepted, +1 ms is invalid.
    let max_expiry = now + POSTBOX_MAX_TTL_MS + POSTBOX_CLOCK_SKEW_MS;
    assert!(
        !queue
            .deposit(&rec(3, 1, max_expiry, 0), now)
            .unwrap()
            .duplicate
    );
    assert_eq!(
        queue.deposit(&rec(4, 1, max_expiry + 1, 0), now),
        Err(PostboxErrorCode::InvalidRecord)
    );

    // Positive tombstone expires with the record.
    let queue2 = PostboxQueue::new(cfg());
    queue2.deposit(&rec(1, 1, now + 100, 0), now).unwrap();
    assert_eq!(queue2.ack(&rid(1), &[did(1)], now).unwrap(), 1);
    assert_eq!(queue2.stats().tombstones, 1);
    queue2.fetch(&[rid(1)], now + 100).unwrap();
    assert_eq!(queue2.stats().tombstones, 0);

    // Negative tombstone lasts now + TTL + skew, then expires and allows a
    // fresh, still-valid deposit through.
    let queue3 = PostboxQueue::new(cfg());
    assert_eq!(queue3.ack(&rid(5), &[did(5)], now).unwrap(), 0);
    let neg_expiry = now + POSTBOX_MAX_TTL_MS + POSTBOX_CLOCK_SKEW_MS;
    let before_expiry = neg_expiry - 1;
    let valid_max_expiry = before_expiry + POSTBOX_MAX_TTL_MS + POSTBOX_CLOCK_SKEW_MS;
    let late = rec(5, 5, valid_max_expiry, 0x55);
    assert!(queue3.deposit(&late, before_expiry).unwrap().duplicate);
    assert!(queue3.fetch(&[rid(5)], before_expiry).unwrap().is_empty());
    // At neg_expiry the tombstone is purged before deposit validation.
    let fresh = rec(
        5,
        6,
        neg_expiry + POSTBOX_MAX_TTL_MS + POSTBOX_CLOCK_SKEW_MS,
        0x66,
    );
    assert!(!queue3.deposit(&fresh, neg_expiry).unwrap().duplicate);
    assert_eq!(queue3.fetch(&[rid(5)], neg_expiry).unwrap(), vec![fresh]);
}

#[test]
fn queue_enforces_every_quota_bound_before_insertion() {
    let now = 1_000;
    let expires = now + POSTBOX_MAX_TTL_MS;

    // Per-mailbox record quota.
    let mut config = cfg();
    config.max_records_per_mailbox = 2;
    let q = PostboxQueue::new(config);
    q.deposit(&rec(1, 1, expires, 0), now).unwrap();
    q.deposit(&rec(1, 2, expires, 0), now).unwrap();
    assert_eq!(
        q.deposit(&rec(1, 3, expires, 0), now),
        Err(PostboxErrorCode::QuotaExceeded)
    );
    assert_eq!(q.stats().records, 2);

    // Per-mailbox byte quota (each ciphertext is 32 bytes).
    let mut config = cfg();
    config.max_bytes_per_mailbox = 63;
    let q = PostboxQueue::new(config);
    q.deposit(&rec(1, 1, expires, 0), now).unwrap();
    assert_eq!(
        q.deposit(&rec(1, 2, expires, 0), now),
        Err(PostboxErrorCode::QuotaExceeded)
    );
    let mut config = cfg();
    config.max_bytes_per_mailbox = 64;
    let q = PostboxQueue::new(config);
    q.deposit(&rec(1, 1, expires, 0), now).unwrap();
    q.deposit(&rec(1, 2, expires, 0), now).unwrap();
    assert_eq!(q.stats().bytes, 64);

    // Global record quota and freeing by ack.
    let mut config = cfg();
    config.max_total_records = 2;
    let q = PostboxQueue::new(config);
    q.deposit(&rec(1, 1, expires, 0), now).unwrap();
    q.deposit(&rec(2, 1, expires, 0), now).unwrap();
    assert_eq!(
        q.deposit(&rec(3, 1, expires, 0), now),
        Err(PostboxErrorCode::QuotaExceeded)
    );
    assert_eq!(q.ack(&rid(1), &[did(1)], now).unwrap(), 1);
    q.deposit(&rec(3, 1, expires, 0), now).unwrap();

    // Global byte quota.
    let mut config = cfg();
    config.max_total_bytes = 63;
    let q = PostboxQueue::new(config);
    q.deposit(&rec(1, 1, expires, 0), now).unwrap();
    assert_eq!(
        q.deposit(&rec(2, 1, expires, 0), now),
        Err(PostboxErrorCode::QuotaExceeded)
    );

    // Routing-ID mailbox quota, freed when a mailbox becomes empty.
    let mut config = cfg();
    config.max_routing_ids = 2;
    config.max_records_per_mailbox = 4;
    config.max_total_records = 10;
    config.max_total_bytes = 1024 * 1024;
    let q = PostboxQueue::new(config);
    q.deposit(&rec(1, 1, expires, 0), now).unwrap();
    q.deposit(&rec(2, 1, expires, 0), now).unwrap();
    assert_eq!(
        q.deposit(&rec(3, 1, expires, 0), now),
        Err(PostboxErrorCode::QuotaExceeded)
    );
    assert_eq!(q.ack(&rid(1), &[did(1)], now).unwrap(), 1);
    q.deposit(&rec(3, 1, expires, 0), now).unwrap();
    q.deposit(&rec(3, 2, expires, 0), now).unwrap();
    assert_eq!(
        q.deposit(&rec(4, 1, expires, 0), now),
        Err(PostboxErrorCode::QuotaExceeded)
    );

    // Expired rows are purged before quota is checked.
    let mut config = cfg();
    config.max_records_per_mailbox = 1;
    let q = PostboxQueue::new(config);
    q.deposit(&rec(1, 1, now + 100, 0), now).unwrap();
    q.deposit(&rec(1, 2, now + 1_000, 0), now + 100).unwrap();
    assert_eq!(q.stats().records, 1);
}

#[test]
fn queue_tombstone_cap_evicts_earliest_expiring() {
    let mut config = cfg();
    config.max_tombstones = 2;
    let queue = PostboxQueue::new(config);
    let now = 1_000;
    let r1 = rec(1, 1, 2_000, 1);
    let r2 = rec(1, 2, 3_000, 2);
    let r3 = rec(1, 3, 4_000, 3);
    for r in [&r1, &r2, &r3] {
        queue.deposit(r, now).unwrap();
    }
    assert_eq!(queue.ack(&rid(1), &[did(1)], now).unwrap(), 1);
    assert_eq!(queue.ack(&rid(1), &[did(2)], now).unwrap(), 1);
    assert_eq!(queue.stats().tombstones, 2);
    assert_eq!(queue.ack(&rid(1), &[did(3)], now).unwrap(), 1);
    assert_eq!(queue.stats().tombstones, 2);

    // r1's tombstone (earliest expiry) was evicted, so an identical redeposit
    // is accepted again; r2/r3 remain tombstoned.
    assert!(!queue.deposit(&r1, now).unwrap().duplicate);
    assert_eq!(queue.fetch(&[rid(1)], now).unwrap(), vec![r1]);
    assert!(queue.deposit(&r2, now).unwrap().duplicate);
    assert!(queue.deposit(&r3, now).unwrap().duplicate);
}

#[test]
fn queue_handle_request_wraps_errors_and_versions() {
    let queue = PostboxQueue::new(cfg());
    let now = 1_000;
    let expires = now + POSTBOX_MAX_TTL_MS;
    let good = rec(1, 1, expires, 0);

    assert_eq!(
        queue.handle_request(
            &PostboxRequest::Fetch {
                v: 2,
                routing_ids: vec![],
            },
            now
        ),
        PostboxResponse::Error {
            v: 1,
            code: PostboxErrorCode::UnsupportedVersion
        }
    );
    assert_eq!(
        queue.handle_request(
            &PostboxRequest::Fetch {
                v: 1,
                routing_ids: vec!["bad".to_string()],
            },
            now
        ),
        PostboxResponse::Error {
            v: 1,
            code: PostboxErrorCode::InvalidRequest
        }
    );
    assert_eq!(
        queue.handle_request(
            &PostboxRequest::Fetch {
                v: 1,
                routing_ids: vec![rid(1); 9],
            },
            now
        ),
        PostboxResponse::Error {
            v: 1,
            code: PostboxErrorCode::TooManyRoutingIds
        }
    );
    assert_eq!(
        queue.handle_request(
            &PostboxRequest::Ack {
                v: 1,
                routing_id: rid(1),
                deposit_ids: vec![did(1); 65],
            },
            now
        ),
        PostboxResponse::Error {
            v: 1,
            code: PostboxErrorCode::InvalidRequest
        }
    );
    assert_eq!(
        queue.handle_request(
            &PostboxRequest::Deposit {
                v: 1,
                record: rec(1, 1, now, 0),
            },
            now
        ),
        PostboxResponse::Error {
            v: 1,
            code: PostboxErrorCode::Expired
        }
    );
    assert_eq!(
        queue.handle_request(
            &PostboxRequest::Deposit {
                v: 1,
                record: good.clone(),
            },
            now
        ),
        PostboxResponse::Deposited {
            v: 1,
            duplicate: false
        }
    );
    assert_eq!(
        queue.handle_request(
            &PostboxRequest::Ack {
                v: 1,
                routing_id: rid(1),
                deposit_ids: vec![did(1)],
            },
            now
        ),
        PostboxResponse::Acked { v: 1, deleted: 1 }
    );
}

fn endpoint_for(addr: SocketAddr) -> PostboxEndpoint {
    PostboxEndpoint::parse(&format!("tcp://{addr}")).unwrap()
}

async fn raw_exchange(addr: SocketAddr, payload: &[u8]) -> PostboxResponse {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut bytes = (payload.len() as u32).to_be_bytes().to_vec();
    bytes.extend_from_slice(payload);
    stream.write_all(&bytes).await.unwrap();
    stream.flush().await.unwrap();
    let frame = read_frame(&mut stream, POSTBOX_MAX_RESPONSE_FRAME_BYTES)
        .await
        .unwrap();
    serde_json::from_slice(&frame).unwrap()
}

#[tokio::test]
async fn server_client_roundtrip_validation_and_bad_clients() {
    let clock = Arc::new(AtomicU64::new(1_000_000));
    let clock_handle = Arc::clone(&clock);
    let mut config = cfg();
    config.max_records_per_mailbox = 2;
    config.io_timeout_ms = 500;
    let server = PostboxServer::start_with_clock(
        "127.0.0.1:0",
        config,
        Arc::new(move || clock_handle.load(Ordering::SeqCst)),
    )
    .await
    .unwrap();
    let addr = server.local_addr();
    let client = TcpPostboxClient::new(
        endpoint_for(addr),
        PostboxClientConfig {
            io_timeout_ms: 1_000,
        },
    );
    let now = 1_000_000;
    let expires = now + 600_000;
    let r1 = rec(1, 1, expires, 0x11);
    let r1_conflict = rec(1, 1, expires, 0x12);
    let r2 = rec(1, 2, expires, 0x21);

    assert!(!client.deposit(&r1).await.unwrap().duplicate);
    assert!(client.deposit(&r1).await.unwrap().duplicate);
    let err = client.deposit(&r1_conflict).await.unwrap_err();
    assert_eq!(err, PostboxError::Server(PostboxErrorCode::Conflict));
    assert!(!err.is_retryable());
    assert!(!client.deposit(&r2).await.unwrap().duplicate);
    let err = client.deposit(&rec(1, 3, expires, 0x31)).await.unwrap_err();
    assert_eq!(err, PostboxError::Server(PostboxErrorCode::QuotaExceeded));
    assert!(err.is_retryable());

    assert_eq!(
        client.fetch(&[rid(1)]).await.unwrap(),
        vec![r1.clone(), r2.clone()]
    );
    assert!(client.fetch(&[rid(9)]).await.unwrap().is_empty());
    assert_eq!(client.ack(&rid(1), &[did(1)]).await.unwrap(), 1);
    assert_eq!(client.ack(&rid(1), &[did(1)]).await.unwrap(), 0);
    assert!(client.deposit(&r1).await.unwrap().duplicate);
    assert_eq!(
        client.deposit(&r1_conflict).await.unwrap_err(),
        PostboxError::Server(PostboxErrorCode::Conflict)
    );
    assert_eq!(client.fetch(&[rid(1)]).await.unwrap(), vec![r2.clone()]);

    // Local client validation rejects unsupported records/requests before any network IO.
    let mut bad_version = rec(2, 1, expires, 0);
    bad_version.v = 2;
    assert_eq!(
        client.deposit(&bad_version).await.unwrap_err(),
        PostboxError::Server(PostboxErrorCode::UnsupportedVersion)
    );
    assert_eq!(
        client.fetch(&vec![rid(1); 9]).await.unwrap_err(),
        PostboxError::Server(PostboxErrorCode::TooManyRoutingIds)
    );
    assert_eq!(
        client.ack(&rid(1), &vec![did(1); 65]).await.unwrap_err(),
        PostboxError::Server(PostboxErrorCode::InvalidRequest)
    );

    // Server-side version and malformed-frame errors.
    let v2 = raw_exchange(
        addr,
        br#"{"op":"fetch","v":2,"routing_ids":[],"future":true}"#,
    )
    .await;
    assert_eq!(
        v2,
        PostboxResponse::Error {
            v: 1,
            code: PostboxErrorCode::UnsupportedVersion
        }
    );
    let v2_deposit = serde_json::to_vec(&serde_json::json!({
        "op": "deposit",
        "v": 1,
        "record": bad_version,
    }))
    .unwrap();
    assert_eq!(
        raw_exchange(addr, &v2_deposit).await,
        PostboxResponse::Error {
            v: 1,
            code: PostboxErrorCode::UnsupportedVersion
        }
    );
    for payload in [
        b"not json".as_slice(),
        br#"{"op":"fetch","v":1,"routing_ids":[],"extra":1}"#,
        br#"{"op":"nope","v":1}"#,
        br#"{"op":"fetch","v":"1","routing_ids":[]}"#,
        br#"[1,2,3]"#,
    ] {
        assert_eq!(
            raw_exchange(addr, payload).await,
            PostboxResponse::Error {
                v: 1,
                code: PostboxErrorCode::InvalidRequest
            },
            "payload {:?}",
            String::from_utf8_lossy(payload)
        );
    }

    // Oversized request frame length prefix gets a typed error and the server continues.
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(&((POSTBOX_MAX_REQUEST_FRAME_BYTES + 1) as u32).to_be_bytes())
        .await
        .unwrap();
    let frame = read_frame(&mut stream, POSTBOX_MAX_RESPONSE_FRAME_BYTES)
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<PostboxResponse>(&frame).unwrap(),
        PostboxResponse::Error {
            v: 1,
            code: PostboxErrorCode::InvalidRequest
        }
    );

    // Half-open request is closed after the IO timeout and never blocks others.
    let mut half = TcpStream::connect(addr).await.unwrap();
    half.write_all(&[0, 0, 0, 10, b'{']).await.unwrap();
    half.flush().await.unwrap();
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(2), half.read(&mut byte))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, 0, "server must close timed-out half-open request");

    // Server continues serving after bad clients.
    assert!(
        !client
            .deposit(&rec(4, 1, expires, 0x41))
            .await
            .unwrap()
            .duplicate
    );

    // Manual clock advances: expired records vanish and expired deposits are rejected.
    clock.store(now + 700_000, Ordering::SeqCst);
    assert!(client.fetch(&[rid(1)]).await.unwrap().is_empty());
    assert_eq!(
        client
            .deposit(&rec(5, 1, now + 600_000, 0x51))
            .await
            .unwrap_err(),
        PostboxError::Server(PostboxErrorCode::Expired)
    );
    assert!(
        !client
            .deposit(&rec(5, 1, now + 1_300_000, 0x51))
            .await
            .unwrap()
            .duplicate
    );

    server.shutdown().await;
    let err = client
        .deposit(&rec(6, 1, now + 1_300_000, 0x61))
        .await
        .unwrap_err();
    assert!(
        err.is_retryable(),
        "closed relay should be retryable, got {err:?}"
    );
    assert!(matches!(
        err,
        PostboxError::Io | PostboxError::Timeout | PostboxError::ConnectionClosed
    ));
}

#[tokio::test]
async fn server_bounds_connections_and_times_out_hanging_relays() {
    let mut config = cfg();
    config.max_connections = 2;
    config.io_timeout_ms = 300;
    let server = PostboxServer::start("127.0.0.1:0", config).await.unwrap();
    let addr = server.local_addr();
    let client = TcpPostboxClient::new(
        endpoint_for(addr),
        PostboxClientConfig {
            io_timeout_ms: 1_000,
        },
    );
    let expires = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + POSTBOX_MAX_TTL_MS;

    // Occupy both connection permits with silent clients.
    let slow1 = TcpStream::connect(addr).await.unwrap();
    let slow2 = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let err = client.deposit(&rec(1, 1, expires, 0)).await.unwrap_err();
    assert!(
        matches!(err, PostboxError::ConnectionClosed | PostboxError::Io),
        "excess connection should be dropped, got {err:?}"
    );

    // Releasing one permit lets a normal client through while the other is held.
    drop(slow1);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !client
            .deposit(&rec(1, 1, expires, 0))
            .await
            .unwrap()
            .duplicate
    );
    drop(slow2);
    server.shutdown().await;

    // Hanging TCP server (accepts, never responds): total deadline bounds the call.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hang_addr = listener.local_addr().unwrap();
    let hang_task = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            if let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        }
    });
    let hanging_client = TcpPostboxClient::new(
        endpoint_for(hang_addr),
        PostboxClientConfig { io_timeout_ms: 100 },
    );
    let started = tokio::time::Instant::now();
    let err = hanging_client
        .deposit(&rec(2, 1, expires, 0))
        .await
        .unwrap_err();
    assert_eq!(err, PostboxError::Timeout);
    assert!(err.is_retryable());
    assert!(started.elapsed() < Duration::from_secs(1));
    hang_task.abort();

    // Closed port maps to a retryable transport error.
    let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = tmp.local_addr().unwrap();
    drop(tmp);
    let closed_client = TcpPostboxClient::new(
        endpoint_for(closed_addr),
        PostboxClientConfig { io_timeout_ms: 300 },
    );
    let err = closed_client
        .deposit(&rec(3, 1, expires, 0))
        .await
        .unwrap_err();
    assert!(err.is_retryable());
    assert!(matches!(err, PostboxError::Io | PostboxError::Timeout));
}

enum MockReply {
    Frame(Vec<u8>),
    PrefixOnly(u32),
}

async fn spawn_mock(reply: MockReply) -> (PostboxEndpoint, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let endpoint = endpoint_for(addr);
    let task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let _ = read_frame(&mut stream, POSTBOX_MAX_REQUEST_FRAME_BYTES).await;
            match reply {
                MockReply::Frame(payload) => {
                    let _ = stream
                        .write_all(&(payload.len() as u32).to_be_bytes())
                        .await;
                    let _ = stream.write_all(&payload).await;
                }
                MockReply::PrefixOnly(len) => {
                    let _ = stream.write_all(&len.to_be_bytes()).await;
                }
            }
            let _ = stream.flush().await;
        }
    });
    (endpoint, task)
}

fn fetched(records: Vec<PostboxRecord>) -> Vec<u8> {
    serde_json::to_vec(&PostboxResponse::Fetched { v: 1, records }).unwrap()
}

fn client_for(endpoint: PostboxEndpoint) -> TcpPostboxClient {
    TcpPostboxClient::new(endpoint, PostboxClientConfig { io_timeout_ms: 500 })
}

fn test_record(expires: u64) -> PostboxRecord {
    rec(1, 1, expires, 0)
}

#[tokio::test]
async fn client_rejects_malformed_or_oversized_responses_as_protocol_errors() {
    let now = 10_000;
    let expires = now + POSTBOX_MAX_TTL_MS;

    // Too many records in a fetch response.
    let nine = (0..9u8).map(|i| rec(1, 20 + i, expires, i)).collect();
    let (endpoint, task) = spawn_mock(MockReply::Frame(fetched(nine))).await;
    assert_eq!(
        client_for(endpoint).fetch(&[rid(1)]).await.unwrap_err(),
        PostboxError::Protocol
    );
    task.await.unwrap();

    // Duplicate deposit IDs across records.
    let duplicate = vec![
        rec(1, 1, expires, 0),
        PostboxRecord {
            routing_id: rid(2),
            ..rec(1, 1, expires, 0)
        },
    ];
    let (endpoint, task) = spawn_mock(MockReply::Frame(fetched(duplicate))).await;
    assert_eq!(
        client_for(endpoint)
            .fetch(&[rid(1), rid(2)])
            .await
            .unwrap_err(),
        PostboxError::Protocol
    );
    task.await.unwrap();

    // Malformed records: bad nonce length, oversize ciphertext, wrong version.
    let mut bad_nonce = rec(1, 1, expires, 0);
    bad_nonce.nonce = b64url_encode([4u8; 23]);
    let mut oversize = rec(1, 2, expires, 0);
    oversize.ciphertext = b64url_encode(vec![0u8; 65_553]);
    let mut bad_version = rec(1, 3, expires, 0);
    bad_version.v = 2;
    for record in [bad_nonce, oversize, bad_version] {
        let (endpoint, task) = spawn_mock(MockReply::Frame(fetched(vec![record]))).await;
        assert_eq!(
            client_for(endpoint).fetch(&[rid(1)]).await.unwrap_err(),
            PostboxError::Protocol
        );
        task.await.unwrap();
    }

    // Wrong response version, unknown fields, wrong variant, unknown enum code.
    for payload in [
        br#"{"status":"deposited","v":2,"duplicate":false}"#.to_vec(),
        br#"{"status":"deposited","v":1,"duplicate":false,"extra":1}"#.to_vec(),
        br#"{"status":"acked","v":1,"deleted":0}"#.to_vec(),
        br#"{"status":"deposited","v":1}"#.to_vec(),
    ] {
        let (endpoint, task) = spawn_mock(MockReply::Frame(payload)).await;
        assert_eq!(
            client_for(endpoint)
                .deposit(&test_record(expires))
                .await
                .unwrap_err(),
            PostboxError::Protocol
        );
        task.await.unwrap();
    }
    let error_v2 = serde_json::to_vec(&PostboxResponse::Error {
        v: 2,
        code: PostboxErrorCode::QuotaExceeded,
    })
    .unwrap();
    let (endpoint, task) = spawn_mock(MockReply::Frame(error_v2)).await;
    assert_eq!(
        client_for(endpoint).fetch(&[rid(1)]).await.unwrap_err(),
        PostboxError::Protocol
    );
    task.await.unwrap();

    // Error responses with v1 map to typed Server(code) errors.
    for (code, expected_retryable) in [
        (PostboxErrorCode::QuotaExceeded, true),
        (PostboxErrorCode::InternalError, true),
        (PostboxErrorCode::Conflict, false),
        (PostboxErrorCode::InvalidRecord, false),
        (PostboxErrorCode::TooManyRoutingIds, false),
        (PostboxErrorCode::Expired, false),
    ] {
        let payload = serde_json::to_vec(&PostboxResponse::Error { v: 1, code }).unwrap();
        let (endpoint, task) = spawn_mock(MockReply::Frame(payload)).await;
        let err = client_for(endpoint)
            .deposit(&test_record(expires))
            .await
            .unwrap_err();
        assert_eq!(err, PostboxError::Server(code));
        assert_eq!(err.is_retryable(), expected_retryable, "{code:?}");
        task.await.unwrap();
    }

    // Ack count larger than requested IDs is a protocol violation; equal is ok.
    let (endpoint, task) = spawn_mock(MockReply::Frame(
        serde_json::to_vec(&PostboxResponse::Acked { v: 1, deleted: 2 }).unwrap(),
    ))
    .await;
    assert_eq!(
        client_for(endpoint)
            .ack(&rid(1), &[did(1)])
            .await
            .unwrap_err(),
        PostboxError::Protocol
    );
    task.await.unwrap();
    let (endpoint, task) = spawn_mock(MockReply::Frame(
        serde_json::to_vec(&PostboxResponse::Acked { v: 1, deleted: 1 }).unwrap(),
    ))
    .await;
    assert_eq!(
        client_for(endpoint).ack(&rid(1), &[did(1)]).await.unwrap(),
        1
    );
    task.await.unwrap();

    // Response frame length prefix above 1 MiB fails fast without body allocation.
    let (endpoint, task) = spawn_mock(MockReply::PrefixOnly(
        (POSTBOX_MAX_RESPONSE_FRAME_BYTES + 1) as u32,
    ))
    .await;
    let err = client_for(endpoint).fetch(&[rid(1)]).await.unwrap_err();
    assert_eq!(err, PostboxError::FrameTooLarge);
    assert!(!err.is_retryable());
    task.await.unwrap();

    // Malformed JSON frame is Protocol.
    let (endpoint, task) = spawn_mock(MockReply::Frame(b"not json".to_vec())).await;
    assert_eq!(
        client_for(endpoint).fetch(&[rid(1)]).await.unwrap_err(),
        PostboxError::Protocol
    );
    task.await.unwrap();
}
