mod support;

use support::TestApp;

#[tokio::test]
async fn fallback_build_serves_fallback_marker_not_real_ui() {
    if peergent_web::has_real_assets() {
        if std::env::var("PEERGENT_REQUIRE_FALLBACK").as_deref() == Ok("1") {
            panic!(
                "PEERGENT_REQUIRE_FALLBACK=1 but real assets were embedded; build with PEERGENT_WEB_FORCE_FALLBACK=1 and a separate target dir"
            );
        }
        return;
    }
    let app = TestApp::start().await;
    let index = app.send(app.base_req("GET", "/").content_type(None)).await;
    assert_eq!(index.status, 200);
    let body = index.body_text();
    assert!(body.contains("data-peergent-fallback=\"1\""));
    assert!(!body.contains("data-peergent-ui=\"1\""));
}
