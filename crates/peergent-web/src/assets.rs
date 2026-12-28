use std::sync::Arc;

use axum::{
    extract::{Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};

use crate::{WebState, error::ApiError};

include!(concat!(env!("OUT_DIR"), "/assets.rs"));

pub fn get(path: &str) -> Option<(&'static str, &'static [u8])> {
    ASSETS
        .iter()
        .find(|(asset_path, _, _)| *asset_path == path)
        .map(|(_, mime, bytes)| (*mime, *bytes))
}

pub fn index_bytes() -> &'static [u8] {
    get("index.html").map(|(_, bytes)| bytes).unwrap_or(&[])
}

pub async fn fallback_handler(State(_state): State<Arc<WebState>>, request: Request) -> Response {
    let method = request.method().clone();
    let path = request.uri().path();
    if path == "/api" || path.starts_with("/api/") {
        return ApiError::new(StatusCode::NOT_FOUND, "not_found", "Not found.").into_response();
    }
    if method != Method::GET && method != Method::HEAD {
        return ApiError::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
            "Method not allowed.",
        )
        .into_response();
    }
    let raw_path = path.trim_start_matches('/');
    if raw_path.contains("..") || raw_path.contains('\\') {
        return (StatusCode::NOT_FOUND, "Not found").into_response();
    }
    let (rel_path, bytes, mime) = if raw_path.is_empty() {
        ("index.html", index_bytes(), mime_index())
    } else if let Some((mime, bytes)) = get(raw_path) {
        (raw_path, bytes, mime)
    } else if raw_path.starts_with("assets/") {
        return (StatusCode::NOT_FOUND, "Not found").into_response();
    } else {
        ("index.html", index_bytes(), mime_index())
    };
    let _ = rel_path;
    let body = if method == Method::HEAD {
        Vec::new()
    } else {
        bytes.to_vec()
    };
    let mut response = (StatusCode::OK, body).into_response();
    if let Ok(value) = HeaderValue::from_str(mime) {
        response.headers_mut().insert(header::CONTENT_TYPE, value);
    }
    response
}

fn mime_index() -> &'static str {
    get("index.html")
        .map(|(mime, _)| mime)
        .unwrap_or("text/html; charset=utf-8")
}
