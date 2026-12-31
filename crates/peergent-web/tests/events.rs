mod support;

use std::time::Duration;

use peergent::{Daemon, PairingHost, TransportListener, util::now_ms};
use peergent_core::TrustPreset;
use support::{HttpReq, Session, TestApp};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

async fn pair_for_events(
    app: &TestApp,
) -> (Daemon, PairingHost, TransportListener, tempfile::TempDir) {
    let bob_dir = tempfile::tempdir().unwrap();
    let bob = Daemon::init(bob_dir.path(), "Bob", "events-passphrase").unwrap();
    let host = PairingHost::start(&app.daemon, "127.0.0.1:0", "Alice", 60_000, now_ms(), false)
        .await
        .unwrap();
    let code = host.invite_code().to_string();
    let listener = bob.secure_listener("127.0.0.1:0").await.unwrap();
    let addr = listener.tcp_local_addr().unwrap().to_string();
    let (host_result, join_result) = tokio::join!(
        host.wait_for_peer(|_| true),
        bob.join_invite(&code, &addr, |_| true)
    );
    host_result.unwrap();
    join_result.unwrap();
    (bob, host, listener, bob_dir)
}

struct SseConn {
    stream: TcpStream,
    buffer: String,
    head: String,
}

impl SseConn {
    async fn connect(app: &TestApp, req: &HttpReq) -> Self {
        let mut stream = TcpStream::connect(app.addr).await.unwrap();
        let mut text = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            req.path, app.host
        );
        if let Some(origin) = &req.origin {
            text.push_str(&format!("Origin: {origin}\r\n"));
        }
        for (name, value) in &req.headers {
            text.push_str(&format!("{name}: {value}\r\n"));
        }
        if let Some(site) = req
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("Sec-Fetch-Site"))
            .map(|(_, value)| value.as_str())
        {
            let _ = site;
        }
        text.push_str("\r\n");
        stream.write_all(text.as_bytes()).await.unwrap();
        let mut buffer = String::new();
        let head_end = loop {
            let mut chunk = [0u8; 1024];
            let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
                .await
                .expect("header read timeout")
                .unwrap();
            assert!(read > 0, "connection closed before headers");
            buffer.push_str(&String::from_utf8_lossy(&chunk[..read]));
            if let Some(index) = buffer.find("\r\n\r\n") {
                break index;
            }
        };
        let head = buffer[..head_end].to_string();
        let buffer = buffer[head_end + 4..].to_string();
        Self {
            stream,
            buffer,
            head,
        }
    }

    fn status(&self) -> u16 {
        self.head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap()
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().skip(1).find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name).then(|| value.trim())
        })
    }

    async fn read_until(&mut self, needle: &str, timeout_ms: u64) -> String {
        if self.buffer.contains(needle) {
            return self.buffer.clone();
        }
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                panic!("timed out waiting for {needle:?}; buffer={:?}", self.buffer);
            }
            let mut chunk = [0u8; 1024];
            let read = tokio::time::timeout(remaining, self.stream.read(&mut chunk))
                .await
                .unwrap_or_else(|_| {
                    panic!("timed out waiting for {needle:?}; buffer={:?}", self.buffer)
                })
                .unwrap();
            assert!(
                read > 0,
                "stream closed while waiting for {needle:?}; buffer={:?}",
                self.buffer
            );
            self.buffer
                .push_str(&String::from_utf8_lossy(&chunk[..read]));
            if self.buffer.contains(needle) {
                return self.buffer.clone();
            }
        }
    }

    async fn read_to_eof(&mut self, timeout_ms: u64) -> String {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                panic!("stream did not close; buffer={:?}", self.buffer);
            }
            let mut chunk = [0u8; 1024];
            let read = tokio::time::timeout(remaining, self.stream.read(&mut chunk))
                .await
                .expect("eof timeout")
                .unwrap();
            if read == 0 {
                return self.buffer.clone();
            }
            self.buffer
                .push_str(&String::from_utf8_lossy(&chunk[..read]));
        }
    }
}

fn sse_req(app: &TestApp, session: &Session) -> HttpReq {
    let mut req = app.base_req("GET", "/api/events").content_type(None);
    req.origin = Some(app.origin.clone());
    req.headers
        .push(("Cookie".to_string(), session.cookie_header.clone()));
    req
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sse_auth_ready_change_keepalive_and_expiry() {
    let app = TestApp::start_with(|options| {
        options.event_poll_ms = 40;
        options.sse_keepalive_ms = 60;
    })
    .await;
    let session = app.bootstrap().await;

    // Unauthenticated and cross-origin SSE are rejected before streaming.
    let unauth = app
        .send(app.base_req("GET", "/api/events").content_type(None))
        .await;
    assert_eq!(unauth.status, 401);
    assert_eq!(unauth.error_code(), "unauthenticated");

    let cross_origin = app
        .send(
            app.authed_req(&session, "GET", "/api/events")
                .content_type(None)
                .origin("http://evil.example"),
        )
        .await;
    assert_eq!(cross_origin.status, 403);
    assert_eq!(cross_origin.error_code(), "forbidden_origin");

    let cross_site = app
        .send(
            app.authed_req(&session, "GET", "/api/events")
                .content_type(None)
                .header("Sec-Fetch-Site", "cross-site"),
        )
        .await;
    assert_eq!(cross_site.status, 403);
    assert_eq!(cross_site.error_code(), "fetch_metadata_rejected");

    // Valid stream: headers + ready event with revision only.
    let mut stream = SseConn::connect(&app, &sse_req(&app, &session)).await;
    assert_eq!(stream.status(), 200);
    assert!(
        stream
            .header("content-type")
            .unwrap()
            .starts_with("text/event-stream")
    );
    assert_eq!(stream.header("cache-control"), Some("no-store"));
    assert_eq!(stream.header("x-accel-buffering"), Some("no"));
    assert!(stream.header("content-security-policy").is_some());
    let ready = stream.read_until("event: ready", 3_000).await;
    assert!(ready.contains("\"revision\":"));
    assert!(!ready.contains(&session.csrf));
    assert!(!ready.contains(&session.cookie_header));

    // External daemon audit write (pair + set_preset) is detected by the O(1) poller.
    let (bob, _host, _listener, _bob_dir) = pair_for_events(&app).await;
    app.daemon
        .set_preset(bob.agent_id(), TrustPreset::Collaborator, now_ms())
        .unwrap();
    let changed = stream.read_until("event: change", 3_000).await;
    assert!(changed.contains("\"revision\":"));
    assert!(changed.contains("\"atMs\":"));
    assert!(!changed.contains(&session.csrf));
    assert!(!changed.contains(&session.cookie_header));
    assert!(!changed.contains(&session.cookie_header.split('=').nth(1).unwrap().to_string()));

    // Keepalive comment arrives on the short test interval.
    let kept = stream.read_until(": keepalive", 3_000).await;
    assert!(kept.contains(": keepalive"));

    // SSE change payloads never include pairing invite secrets.
    let mut invite_stream = SseConn::connect(&app, &sse_req(&app, &session)).await;
    assert_eq!(invite_stream.status(), 200);
    invite_stream.read_until("event: ready", 3_000).await;
    let host_response = app
        .send(
            app.authed_req(&session, "POST", "/api/pairing/host")
                .body_json(&serde_json::json!({})),
        )
        .await;
    assert_eq!(host_response.status, 201);
    let host_body = host_response.json();
    let invite_link = host_body["session"]["inviteLink"]
        .as_str()
        .unwrap()
        .to_string();
    let host_session_id = host_body["session"]["sessionId"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(invite_link.starts_with("peergent://pair#"));
    let invite_changed = invite_stream.read_until("event: change", 3_000).await;
    assert!(!invite_changed.contains("peergent://pair"));
    assert!(!invite_changed.contains("prg3."));
    assert!(!invite_changed.contains(&invite_link));
    let cancel = app
        .send(
            app.authed_req(
                &session,
                "POST",
                &format!("/api/pairing/sessions/{host_session_id}/cancel"),
            )
            .body_json(&serde_json::json!({})),
        )
        .await;
    assert_eq!(cancel.status, 200);

    // Logout closes the live stream at the next validity check.
    let logout = app
        .send(
            app.authed_req(&session, "POST", "/api/auth/logout")
                .body_json(&serde_json::json!({})),
        )
        .await;
    assert_eq!(logout.status, 200);
    stream.read_to_eof(3_000).await;

    // Idle expiry closes a live stream even without logout.
    let short = TestApp::start_with(|options| {
        options.session_idle_ms = 150;
        options.session_absolute_ms = 5_000;
        options.sse_keepalive_ms = 30;
        options.event_poll_ms = 30;
    })
    .await;
    let short_session = short.bootstrap().await;
    let mut expiring = SseConn::connect(&short, &sse_req(&short, &short_session)).await;
    assert_eq!(expiring.status(), 200);
    expiring.read_until("event: ready", 3_000).await;
    expiring.read_to_eof(2_000).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_closes_open_sse_stream_and_returns_promptly() {
    let app = TestApp::start_with(|options| {
        options.sse_keepalive_ms = 5_000;
    })
    .await;
    let session = app.bootstrap().await;
    let mut stream = SseConn::connect(&app, &sse_req(&app, &session)).await;
    assert_eq!(stream.status(), 200);
    stream.read_until("event: ready", 3_000).await;

    // With an SSE stream still open, graceful shutdown must not hang on the
    // long-lived response: the stream closes and the server task joins quickly.
    tokio::time::timeout(Duration::from_secs(3), app.shutdown())
        .await
        .expect("server shutdown must not hang while an SSE stream is open");
    stream.read_to_eof(2_000).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sse_logout_prevents_later_change_events() {
    let app = TestApp::start_with(|options| {
        options.event_poll_ms = 30;
        options.sse_keepalive_ms = 5_000;
    })
    .await;
    let session = app.bootstrap().await;
    let mut stream = SseConn::connect(&app, &sse_req(&app, &session)).await;
    assert_eq!(stream.status(), 200);
    stream.read_until("event: ready", 3_000).await;

    let logout = app
        .send(
            app.authed_req(&session, "POST", "/api/auth/logout")
                .body_json(&serde_json::json!({})),
        )
        .await;
    assert_eq!(logout.status, 200);
    // A later external write bumps the revision; the logged-out stream must not
    // receive a change event and must close promptly.
    let (bob, _host, _listener, _bob_dir) = pair_for_events(&app).await;
    app.daemon
        .set_preset(bob.agent_id(), TrustPreset::Collaborator, now_ms())
        .unwrap();
    let tail = stream.read_to_eof(2_000).await;
    assert!(
        !tail.contains("event: change"),
        "logged-out stream received change event: {tail:?}"
    );
}
