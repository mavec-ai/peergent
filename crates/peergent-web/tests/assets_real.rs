mod support;

use support::TestApp;

#[tokio::test]
async fn real_build_serves_built_ui_marker_and_hashed_assets() {
    if !peergent_web::has_real_assets() {
        if std::env::var("PEERGENT_REQUIRE_REAL").as_deref() == Ok("1") {
            panic!(
                "PEERGENT_REQUIRE_REAL=1 but fallback assets were embedded; run `bun run build` in web/ and rebuild without fallback env vars"
            );
        }
        return;
    }
    let app = TestApp::start().await;
    let index = app.send(app.base_req("GET", "/").content_type(None)).await;
    assert_eq!(index.status, 200);
    let html = index.body_text();
    assert!(html.contains("data-peergent-ui=\"1\""));
    assert!(!html.contains("data-peergent-fallback"));
    let script_path = html
        .split("src=\"")
        .skip(1)
        .find_map(|chunk| {
            let end = chunk.find('"')?;
            let path = &chunk[..end];
            path.starts_with("/assets/").then(|| path.to_string())
        })
        .expect("built index must reference a hashed JS asset");
    let asset = app
        .send(app.base_req("GET", &script_path).content_type(None))
        .await;
    assert_eq!(asset.status, 200);
    assert!(
        asset
            .header("content-type")
            .unwrap()
            .starts_with("text/javascript")
    );
    assert_eq!(
        asset.header("cache-control"),
        Some("public, max-age=31536000, immutable")
    );
    assert_eq!(asset.header("x-content-type-options"), Some("nosniff"));
    assert!(asset.header("content-security-policy").is_some());
    assert!(!asset.body.is_empty());
    let deep = app
        .send(
            app.base_req("GET", "/connections/prg_demo")
                .content_type(None),
        )
        .await;
    assert_eq!(deep.status, 200);
    assert!(deep.body_text().contains("data-peergent-ui=\"1\""));
}
