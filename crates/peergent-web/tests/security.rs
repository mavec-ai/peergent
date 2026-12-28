mod support;

use peergent_web::{WebError, WebOptions, WebServer};
use serde_json::json;
use support::{HttpReq, TestApp};

#[tokio::test]
async fn bind_must_be_loopback_and_public_url_must_be_clean_https() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = peergent::Daemon::init(dir.path(), "Alice", support::PASS).unwrap();

    for bind in ["0.0.0.0:0", "192.168.1.10:0", "127.0.0.2:0", "[::]:0"] {
        let err = WebServer::bind(daemon.clone(), WebOptions::new(bind.parse().unwrap()))
            .await
            .err()
            .expect("non-loopback bind must fail");
        assert!(matches!(err, WebError::InvalidBind(_)), "{bind}: {err:?}");
    }

    for bad in [
        "http://peergent.example",
        "https://user:pass@peergent.example",
        "https://peergent.example/path",
        "https://peergent.example/?q=1",
        "https://peergent.example/#frag",
        "https://peergent.example.",
        "https://localhost",
        "https://localhost:8443",
        "https://foo.localhost",
        "https://127.0.0.1",
        "https://127.0.0.1:8443",
        "https://[::1]:8443",
        "https://[::ffff:127.0.0.1]",
        "https://[::ffff:7f00:1]:8443",
    ] {
        let mut options = WebOptions::new("127.0.0.1:0".parse().unwrap());
        options.public_url = Some(url::Url::parse(bad).unwrap());
        let err = WebServer::bind(daemon.clone(), options)
            .await
            .err()
            .expect("invalid public url must fail");
        assert!(
            matches!(err, WebError::InvalidPublicUrl(_)),
            "{bad}: {err:?}"
        );
    }

    let options = WebOptions::new("127.0.0.1:0".parse().unwrap())
        .with_public_url(url::Url::parse("https://peergent.example").unwrap());
    let server = WebServer::bind(daemon, options).await.unwrap();
    assert!(
        server
            .bootstrap_url()
            .starts_with("https://peergent.example/#bootstrap=")
    );
    server.shutdown().await;
}

#[tokio::test]
async fn default_loopback_headers_static_and_api_404() {
    let app = TestApp::start().await;

    let index = app.send(app.base_req("GET", "/").content_type(None)).await;
    assert_eq!(index.status, 200);
    assert!(
        index
            .header("content-type")
            .unwrap()
            .starts_with("text/html")
    );
    let csp = index.header("content-security-policy").unwrap();
    for directive in [
        "default-src 'none'",
        "script-src 'self'",
        "style-src 'self'",
        "style-src-attr 'unsafe-inline'",
        "connect-src 'self'",
        "frame-ancestors 'none'",
        "object-src 'none'",
    ] {
        assert!(csp.contains(directive), "missing CSP directive {directive}");
    }
    assert_eq!(index.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(index.header("referrer-policy"), Some("no-referrer"));
    assert_eq!(index.header("x-frame-options"), Some("DENY"));
    assert_eq!(
        index.header("cross-origin-opener-policy"),
        Some("same-origin")
    );
    assert_eq!(
        index.header("cross-origin-resource-policy"),
        Some("same-origin")
    );
    assert!(
        index
            .header("permissions-policy")
            .unwrap()
            .contains("camera=()")
    );
    assert_eq!(index.header("cache-control"), Some("no-cache"));
    assert!(index.header("strict-transport-security").is_none());
    assert!(index.header("access-control-allow-origin").is_none());
    if peergent_web::has_real_assets() {
        assert!(index.body_text().contains("data-peergent-ui=\"1\""));
    } else {
        assert!(index.body_text().contains("data-peergent-fallback=\"1\""));
    }

    // SPA fallback for non-API routes, no traversal.
    let spa = app
        .send(
            app.base_req("GET", "/connections/prg_demo")
                .content_type(None),
        )
        .await;
    assert_eq!(spa.status, 200);
    assert!(spa.body_text().contains("<html"));
    let traversal = app
        .send(
            app.base_req("GET", "/assets/../index.html")
                .content_type(None),
        )
        .await;
    assert_eq!(traversal.status, 404);
    let missing_asset = app
        .send(app.base_req("GET", "/assets/missing.js").content_type(None))
        .await;
    assert_eq!(missing_asset.status, 404);
    assert_eq!(
        missing_asset.header("cache-control"),
        Some("public, max-age=31536000, immutable")
    );

    // Unauthenticated API (known or unknown) is 401; authenticated unknown API is JSON 404.
    let unauth = app.send(app.base_req("GET", "/api/does-not-exist")).await;
    assert_eq!(unauth.status, 401);
    assert_eq!(unauth.error_code(), "unauthenticated");
    assert!(!unauth.body_text().contains("application/json"));

    let session = app.bootstrap().await;
    let auth_404 = app
        .send(app.authed_req(&session, "GET", "/api/does-not-exist"))
        .await;
    assert_eq!(auth_404.status, 404);
    assert_eq!(auth_404.error_code(), "not_found");
    assert_eq!(auth_404.header("cache-control"), Some("no-store"));

    let options = app
        .send(app.base_req("OPTIONS", "/api/session").content_type(None))
        .await;
    assert_eq!(options.status, 405);
    assert!(options.header("access-control-allow-origin").is_none());
    assert!(options.header("access-control-allow-methods").is_none());
    assert_eq!(options.error_code(), "method_not_allowed");
}

#[tokio::test]
async fn host_allowlist_loopback_and_public() {
    let app = TestApp::start().await;
    let port = app.addr.port();

    for host in [
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        format!("[::1]:{port}"),
        format!("LOCALHOST:{port}"),
    ] {
        let response = app
            .send(
                app.base_req("GET", "/")
                    .host(host.clone())
                    .content_type(None),
            )
            .await;
        assert_eq!(response.status, 200, "host {host}");
    }
    for bad in [
        "evil.example".to_string(),
        format!("evil.example:{port}"),
        format!("127.0.0.1:{}", port + 1),
        format!("localhost.:{port}"),
        format!("user@localhost:{port}"),
        "localhost:0".to_string(),
        "".to_string(),
    ] {
        let response = app
            .send(
                app.base_req("GET", "/")
                    .host(bad.clone())
                    .content_type(None),
            )
            .await;
        assert_eq!(response.status, 421, "host {bad:?}");
        assert_eq!(response.error_code(), "misdirected_request");
    }
    let missing = app
        .send(app.base_req("GET", "/").no_host().content_type(None))
        .await;
    assert!(missing.status == 400 || missing.status == 421);

    let public = TestApp::start_public("https://peergent.example").await;
    for good in [
        "peergent.example",
        "peergent.example:443",
        "PEERGENT.example",
    ] {
        let response = public
            .send(public.base_req("GET", "/").host(good).content_type(None))
            .await;
        assert_eq!(response.status, 200, "public host {good}");
    }
    let loopback_host = format!("127.0.0.1:{}", public.addr.port());
    let response = public
        .send(
            public
                .base_req("GET", "/")
                .host(loopback_host)
                .content_type(None),
        )
        .await;
    assert_eq!(response.status, 421);
    let response = public
        .send(
            public
                .base_req("GET", "/")
                .host("peergent.example:8443")
                .content_type(None),
        )
        .await;
    assert_eq!(response.status, 421);
}

#[tokio::test]
async fn bootstrap_token_origin_json_cookie_and_reissue() {
    let app = TestApp::start().await;
    let port = app.addr.port();
    let origin = app.origin.clone();

    let wrong = app
        .send(
            app.base_req("POST", "/api/auth/bootstrap")
                .origin(origin.clone())
                .body_json(&json!({"token": "wrong"})),
        )
        .await;
    assert_eq!(wrong.status, 401);
    assert_eq!(wrong.error_code(), "invalid_bootstrap");
    assert!(wrong.headers_all("set-cookie").is_empty());
    assert_eq!(wrong.header("cache-control"), Some("no-store"));

    // Origin, fetch metadata and JSON content-type enforcement on bootstrap.
    let req = app
        .base_req("POST", "/api/auth/bootstrap")
        .no_origin()
        .body_json(&json!({"token": app.token}));
    let response = app.send(req).await;
    assert_eq!(response.status, 403);
    assert_eq!(response.error_code(), "forbidden_origin");

    let req = app
        .base_req("POST", "/api/auth/bootstrap")
        .origin("http://evil.example")
        .body_json(&json!({"token": app.token}));
    let response = app.send(req).await;
    assert_eq!(response.status, 403);
    assert_eq!(response.error_code(), "forbidden_origin");

    let req = app
        .base_req("POST", "/api/auth/bootstrap")
        .origin(origin.clone())
        .header("Sec-Fetch-Site", "cross-site")
        .body_json(&json!({"token": app.token}));
    let response = app.send(req).await;
    assert_eq!(response.status, 403);
    assert_eq!(response.error_code(), "fetch_metadata_rejected");

    let req = app
        .base_req("POST", "/api/auth/bootstrap")
        .origin(origin.clone())
        .content_type(Some("text/plain"))
        .body_json(&json!({"token": app.token}));
    let response = app.send(req).await;
    assert_eq!(response.status, 415);
    assert_eq!(response.error_code(), "unsupported_media_type");

    let req = app
        .base_req("POST", "/api/auth/bootstrap")
        .origin(origin.clone())
        .body_raw("{not json");
    let response = app.send(req).await;
    assert_eq!(response.status, 400);
    assert_eq!(response.error_code(), "invalid_json");

    let req = app
        .base_req("POST", "/api/auth/bootstrap")
        .origin(origin.clone())
        .body_json(&json!({"token": app.token, "extra": true}));
    let response = app.send(req).await;
    assert_eq!(response.status, 400);
    assert_eq!(response.error_code(), "invalid_request");

    let ok = app
        .send(
            app.base_req("POST", "/api/auth/bootstrap")
                .origin(origin.clone())
                .header("Sec-Fetch-Site", "same-origin")
                .body_json(&json!({"token": app.token})),
        )
        .await;
    assert_eq!(ok.status, 200);
    let body = ok.json();
    assert_eq!(body["agentId"], app.daemon.agent_id());
    assert_eq!(body["displayName"], "Alice");
    assert_eq!(body["protocolVersion"], 3);
    assert!(body["csrfToken"].as_str().unwrap().len() >= 40);
    let cookie = ok.header("set-cookie").unwrap();
    assert!(cookie.starts_with("peergent_session="));
    assert!(cookie.contains("HttpOnly"));
    assert!(cookie.contains("SameSite=Strict"));
    assert!(cookie.contains("Path=/"));
    assert!(cookie.contains("Max-Age=86400"));
    assert!(!cookie.contains("Secure"));
    assert!(!cookie.contains("Domain="));

    // Single-use: replaying the same token fails and sets no cookie.
    let replay = app
        .send(
            app.base_req("POST", "/api/auth/bootstrap")
                .origin(origin.clone())
                .body_json(&json!({"token": app.token})),
        )
        .await;
    assert_eq!(replay.status, 401);
    assert_eq!(replay.error_code(), "invalid_bootstrap");
    assert!(replay.headers_all("set-cookie").is_empty());

    // Reissue invalidates the old token and works once.
    let token2 = app.server().reissue_bootstrap_link();
    let (origin2, token2) = support::split_bootstrap_url(&token2);
    assert_eq!(origin2, app.origin);
    let replay_old = app
        .send(
            app.base_req("POST", "/api/auth/bootstrap")
                .origin(origin.clone())
                .body_json(&json!({"token": app.token})),
        )
        .await;
    assert_eq!(replay_old.status, 401);
    let ok2 = app.bootstrap_token(&token2).await;
    let session = app.send(app.authed_req(&ok2, "GET", "/api/session")).await;
    assert_eq!(session.status, 200);
    assert_eq!(session.json()["csrfToken"], ok2.csrf);

    // Public URL mode uses __Host- cookie, Secure and HSTS; loopback Host is rejected.
    let public = TestApp::start_public("https://peergent.example").await;
    assert!(
        public
            .server()
            .bootstrap_url()
            .starts_with("https://peergent.example/#bootstrap=")
    );
    let boot = public
        .send(
            public
                .base_req("POST", "/api/auth/bootstrap")
                .origin("https://peergent.example".to_string())
                .body_json(&json!({"token": public.token})),
        )
        .await;
    assert_eq!(boot.status, 200);
    let cookie = boot.header("set-cookie").unwrap();
    assert!(cookie.starts_with("__Host-peergent_session="));
    assert!(cookie.contains("Secure"));
    assert!(cookie.contains("Max-Age=86400"));
    assert_eq!(
        boot.header("strict-transport-security"),
        Some("max-age=31536000")
    );
    assert!(port > 0);
}

#[tokio::test]
async fn bootstrap_failure_rate_limit_and_reissue_reset() {
    let app = TestApp::start().await;
    for _ in 0..10 {
        let response = app
            .send(
                app.base_req("POST", "/api/auth/bootstrap")
                    .origin(app.origin.clone())
                    .body_json(&json!({"token": "wrong"})),
            )
            .await;
        assert_eq!(response.status, 401);
    }
    // Even the real token is refused with 429 while the failure window is exhausted.
    let limited = app
        .send(
            app.base_req("POST", "/api/auth/bootstrap")
                .origin(app.origin.clone())
                .body_json(&json!({"token": app.token})),
        )
        .await;
    assert_eq!(limited.status, 429);
    assert_eq!(limited.error_code(), "rate_limited");
    assert_eq!(limited.header("retry-after"), Some("60"));

    // Reissuing a fresh link resets the failure window and works.
    let fresh = app.fresh_token();
    let session = app.bootstrap_token(&fresh).await;
    let check = app
        .send(app.authed_req(&session, "GET", "/api/session"))
        .await;
    assert_eq!(check.status, 200);
}

#[tokio::test]
async fn session_validation_logout_eviction_and_expiry() {
    let app = TestApp::start().await;
    let unauth = app.base_req("GET", "/api/session").content_type(None);
    let response = app.send(unauth).await;
    assert_eq!(response.status, 401);
    assert_eq!(response.error_code(), "unauthenticated");
    let cleared = response.header("set-cookie").unwrap();
    assert!(cleared.starts_with("peergent_session=;"));
    assert!(cleared.contains("Max-Age=0"));

    let tampered = app
        .base_req("GET", "/api/session")
        .content_type(None)
        .header("Cookie", "peergent_session=tampered-token");
    let response = app.send(tampered).await;
    assert_eq!(response.status, 401);
    assert!(response.header("set-cookie").unwrap().contains("Max-Age=0"));

    let session = app.bootstrap().await;
    // Logout requires CSRF; missing/wrong leave the session alive.
    let missing = app
        .send(
            app.authed_req(&session, "POST", "/api/auth/logout")
                .no_csrf()
                .body_json(&json!({})),
        )
        .await;
    assert_eq!(missing.status, 403);
    assert_eq!(missing.error_code(), "csrf_missing");
    let wrong = app
        .send(
            app.authed_req(&session, "POST", "/api/auth/logout")
                .csrf("wrong")
                .body_json(&json!({})),
        )
        .await;
    assert_eq!(wrong.status, 403);
    assert_eq!(wrong.error_code(), "csrf_mismatch");
    let still = app
        .send(app.authed_req(&session, "GET", "/api/session"))
        .await;
    assert_eq!(still.status, 200);

    let logout = app
        .send(
            app.authed_req(&session, "POST", "/api/auth/logout")
                .body_json(&json!({})),
        )
        .await;
    assert_eq!(logout.status, 200);
    assert!(logout.header("set-cookie").unwrap().contains("Max-Age=0"));
    let after = app
        .send(app.authed_req(&session, "GET", "/api/session"))
        .await;
    assert_eq!(after.status, 401);

    // Max 8 sessions: creating a 9th evicts the oldest.
    let first_token = app.fresh_token();
    let first = app.bootstrap_token(&first_token).await;
    let mut last = first.cookie_header.clone();
    for _ in 0..8 {
        let token = app.fresh_token();
        let session = app.bootstrap_token(&token).await;
        last = session.cookie_header.clone();
    }
    let evicted = app
        .send(app.authed_req(&first, "GET", "/api/session"))
        .await;
    assert_eq!(evicted.status, 401);
    let newest = app
        .base_req("GET", "/api/session")
        .content_type(None)
        .header("Cookie", last);
    assert_eq!(app.send(newest).await.status, 200);

    // Idle expiry.
    let short_idle = TestApp::start_with(|options| {
        options.session_idle_ms = 80;
        options.session_absolute_ms = 5_000;
    })
    .await;
    let session = short_idle.bootstrap().await;
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    let expired = short_idle
        .send(short_idle.authed_req(&session, "GET", "/api/session"))
        .await;
    assert_eq!(expired.status, 401);

    // Absolute expiry even with a longer idle window.
    let short_abs = TestApp::start_with(|options| {
        options.session_idle_ms = 5_000;
        options.session_absolute_ms = 80;
    })
    .await;
    let session = short_abs.bootstrap().await;
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    let expired = short_abs
        .send(short_abs.authed_req(&session, "GET", "/api/session"))
        .await;
    assert_eq!(expired.status, 401);
}

#[tokio::test]
async fn csrf_origin_fetch_metadata_and_content_type_matrix() {
    let app = TestApp::start().await;
    let session = app.bootstrap().await;
    let origin = app.origin.clone();

    let no_session = app
        .send(
            app.base_req("POST", "/api/auth/logout")
                .origin(origin.clone())
                .csrf(session.csrf.clone())
                .body_json(&json!({})),
        )
        .await;
    assert_eq!(no_session.status, 401);

    let cases: Vec<(HttpReq, u16, &str)> = vec![
        (
            app.authed_req(&session, "POST", "/api/auth/logout")
                .no_origin()
                .body_json(&json!({})),
            403,
            "forbidden_origin",
        ),
        (
            app.authed_req(&session, "POST", "/api/auth/logout")
                .origin("http://evil.example")
                .body_json(&json!({})),
            403,
            "forbidden_origin",
        ),
        (
            app.authed_req(&session, "POST", "/api/auth/logout")
                .header("Sec-Fetch-Site", "cross-site")
                .body_json(&json!({})),
            403,
            "fetch_metadata_rejected",
        ),
        (
            app.authed_req(&session, "POST", "/api/auth/logout")
                .header("Sec-Fetch-Site", "same-site")
                .body_json(&json!({})),
            403,
            "fetch_metadata_rejected",
        ),
        (
            app.authed_req(&session, "POST", "/api/auth/logout")
                .content_type(Some("text/plain"))
                .body_json(&json!({})),
            415,
            "unsupported_media_type",
        ),
        (
            app.authed_req(&session, "POST", "/api/auth/logout")
                .content_type(None)
                .body_json(&json!({})),
            415,
            "unsupported_media_type",
        ),
        (
            app.authed_req(&session, "POST", "/api/auth/logout")
                .no_csrf()
                .body_json(&json!({})),
            403,
            "csrf_missing",
        ),
        (
            app.authed_req(&session, "POST", "/api/auth/logout")
                .csrf("not-the-token")
                .body_json(&json!({})),
            403,
            "csrf_mismatch",
        ),
    ];
    for (req, status, code) in cases {
        let response = app.send(req).await;
        assert_eq!(response.status, status, "expected {code}");
        assert_eq!(response.error_code(), code);
        assert!(response.header("content-security-policy").is_some());
    }

    // same-origin Sec-Fetch-Site passes; DELETE without a body needs no content-type.
    let delete = app
        .authed_req(&session, "DELETE", "/api/does-not-exist")
        .content_type(None)
        .header("Sec-Fetch-Site", "same-origin")
        .body_raw(""); // force no Content-Length header; still body None? body_raw sets Some("")
    let response = app.send(delete).await;
    assert_eq!(response.status, 404);
    assert_eq!(response.error_code(), "not_found");
}

#[tokio::test]
async fn json_body_limit_enforced() {
    let app = TestApp::start().await;
    let padding = "a".repeat(70 * 1024);
    let body = format!(r#"{{"token":"{padding}"}}"#);
    let response = app
        .send(
            app.base_req("POST", "/api/auth/bootstrap")
                .origin(app.origin.clone())
                .body_raw(body),
        )
        .await;
    assert_eq!(response.status, 413);
    assert_eq!(response.error_code(), "payload_too_large");
    assert!(response.header("content-security-policy").is_some());
}

#[tokio::test]
async fn wrong_method_on_defined_routes_returns_json_envelope_with_security_headers() {
    let app = TestApp::start().await;
    let session = app.bootstrap().await;

    // Authenticated wrong method on a GET route.
    let response = app
        .send(
            app.authed_req(&session, "POST", "/api/status")
                .body_json(&json!({})),
        )
        .await;
    assert_eq!(response.status, 405);
    assert_eq!(response.error_code(), "method_not_allowed");
    assert!(
        response
            .header("content-security-policy")
            .unwrap()
            .contains("default-src 'none'")
    );
    assert_eq!(response.header("cache-control"), Some("no-store"));

    // Wrong method on the bootstrap route (unauthenticated route).
    let response = app
        .send(
            app.base_req("GET", "/api/auth/bootstrap")
                .content_type(None),
        )
        .await;
    assert_eq!(response.status, 405);
    assert_eq!(response.error_code(), "method_not_allowed");
    assert!(response.header("x-content-type-options").is_some());

    // Wrong method on a mutation route (authenticated with valid CSRF).
    let response = app
        .send(
            app.authed_req(&session, "GET", "/api/peers/prg_missing/pause")
                .body_json(&json!({})),
        )
        .await;
    assert_eq!(response.status, 405);
    assert_eq!(response.error_code(), "method_not_allowed");
}
