#![allow(dead_code)]

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    time::Duration,
};

use peergent::Daemon;
use peergent_web::{RunningWebServer, WebOptions, WebServer};
use serde_json::Value;
use tempfile::TempDir;
use url::Url;

pub const PASS: &str = "web-test-passphrase";

pub struct TestApp {
    pub dir: TempDir,
    pub daemon: Daemon,
    server: Option<RunningWebServer>,
    pub addr: SocketAddr,
    pub origin: String,
    pub host: String,
    pub public_mode: bool,
    pub token: String,
}

impl TestApp {
    pub async fn start() -> Self {
        Self::start_named_with("Alice", |_| {}).await
    }

    pub async fn start_named(name: &str) -> Self {
        Self::start_named_with(name, |_| {}).await
    }

    pub async fn start_with(mutate: impl FnOnce(&mut WebOptions)) -> Self {
        Self::start_named_with("Alice", mutate).await
    }

    pub async fn start_named_with(name: &str, mutate: impl FnOnce(&mut WebOptions)) -> Self {
        Self::start_with_daemon_options_and_name(name, mutate, peergent::DaemonOptions::tcp_only())
            .await
    }

    pub async fn start_with_daemon_options(
        mutate: impl FnOnce(&mut WebOptions),
        daemon_options: peergent::DaemonOptions,
    ) -> Self {
        Self::start_with_daemon_options_and_name("Alice", mutate, daemon_options).await
    }

    async fn start_with_daemon_options_and_name(
        name: &str,
        mutate: impl FnOnce(&mut WebOptions),
        daemon_options: peergent::DaemonOptions,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let daemon = Daemon::init_with_options(dir.path(), name, PASS, daemon_options).unwrap();
        let mut options = WebOptions::new("127.0.0.1:0".parse().unwrap());
        mutate(&mut options);
        let server = WebServer::bind(daemon.clone(), options).await.unwrap();
        let addr = server.local_addr();
        let bootstrap_url = server.bootstrap_url().to_string();
        let (origin, token) = split_bootstrap_url(&bootstrap_url);
        let host = origin
            .strip_prefix("http://")
            .or_else(|| origin.strip_prefix("https://"))
            .unwrap()
            .to_string();
        Self {
            dir,
            daemon,
            server: Some(server),
            addr,
            origin,
            host,
            public_mode: bootstrap_url.starts_with("https://"),
            token,
        }
    }

    pub fn server(&self) -> &RunningWebServer {
        self.server.as_ref().expect("web server still running")
    }

    /// Consume the app and gracefully stop its web server (used by shutdown tests).
    pub async fn shutdown(mut self) {
        if let Some(server) = self.server.take() {
            server.shutdown().await;
        }
    }

    pub async fn start_public(public_url: &str) -> Self {
        let parsed = Url::parse(public_url).unwrap();
        Self::start_with(|options| {
            options.public_url = Some(parsed);
        })
        .await
    }

    pub fn base_req(&self, method: &str, path: &str) -> HttpReq {
        let mut req = HttpReq::new(method, path);
        req.host = Some(self.host.clone());
        req.content_type = Some("application/json".to_string());
        req
    }

    pub fn authed_req(&self, session: &Session, method: &str, path: &str) -> HttpReq {
        let mut req = self.base_req(method, path);
        req.origin = Some(self.origin.clone());
        req.csrf = Some(session.csrf.clone());
        req.headers
            .push(("Cookie".to_string(), session.cookie_header.clone()));
        req
    }

    pub async fn send(&self, req: HttpReq) -> RawResponse {
        let addr = self.addr;
        tokio::task::spawn_blocking(move || raw_request(addr, &req))
            .await
            .unwrap()
    }

    pub async fn bootstrap(&self) -> Session {
        self.bootstrap_token(&self.token).await
    }

    pub async fn bootstrap_token(&self, token: &str) -> Session {
        let req = self
            .base_req("POST", "/api/auth/bootstrap")
            .origin(self.origin.clone())
            .body_json(&serde_json::json!({"token": token}));
        let response = self.send(req).await;
        assert_eq!(
            response.status,
            200,
            "bootstrap failed: {}",
            response.body_text()
        );
        let set_cookie = response
            .header("set-cookie")
            .expect("bootstrap must set cookie")
            .to_string();
        let cookie_header = set_cookie.split(';').next().unwrap().to_string();
        let body = response.json();
        Session {
            cookie_header,
            csrf: body["csrfToken"].as_str().unwrap().to_string(),
        }
    }

    pub fn fresh_token(&self) -> String {
        let url = self.server().reissue_bootstrap_link();
        split_bootstrap_url(&url).1
    }
}

pub struct Session {
    pub cookie_header: String,
    pub csrf: String,
}

pub fn split_bootstrap_url(url: &str) -> (String, String) {
    let (origin, token) = url
        .split_once("/#bootstrap=")
        .expect("bootstrap url format");
    (origin.to_string(), token.to_string())
}

#[derive(Debug, Clone)]
pub struct HttpReq {
    pub method: String,
    pub path: String,
    pub host: Option<String>,
    pub origin: Option<String>,
    pub csrf: Option<String>,
    pub content_type: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
}

impl HttpReq {
    pub fn new(method: &str, path: &str) -> Self {
        Self {
            method: method.to_string(),
            path: path.to_string(),
            host: None,
            origin: None,
            csrf: None,
            content_type: None,
            headers: Vec::new(),
            body: None,
        }
    }

    pub fn host(mut self, host: impl Into<String>) -> Self {
        self.host = Some(host.into());
        self
    }

    pub fn no_host(mut self) -> Self {
        self.host = None;
        self
    }

    pub fn origin(mut self, origin: impl Into<String>) -> Self {
        self.origin = Some(origin.into());
        self
    }

    pub fn no_origin(mut self) -> Self {
        self.origin = None;
        self
    }

    pub fn csrf(mut self, csrf: impl Into<String>) -> Self {
        self.csrf = Some(csrf.into());
        self
    }

    pub fn no_csrf(mut self) -> Self {
        self.csrf = None;
        self
    }

    pub fn content_type(mut self, value: Option<&str>) -> Self {
        self.content_type = value.map(str::to_string);
        self
    }

    pub fn header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_string(), value.into()));
        self
    }

    pub fn body_json(mut self, value: &Value) -> Self {
        self.body = Some(serde_json::to_string(value).unwrap());
        self
    }

    pub fn body_raw(mut self, value: impl Into<String>) -> Self {
        self.body = Some(value.into());
        self
    }
}

#[derive(Debug, Clone)]
pub struct RawResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl RawResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn headers_all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
            .collect()
    }

    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }

    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|err| panic!("response body is not JSON ({err}): {}", self.body_text()))
    }

    pub fn error_code(&self) -> String {
        self.json()["error"]["code"]
            .as_str()
            .unwrap_or("")
            .to_string()
    }
}

pub fn raw_request(addr: SocketAddr, req: &HttpReq) -> RawResponse {
    let mut stream = TcpStream::connect(addr).expect("connect web server");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let body = req.body.as_deref().unwrap_or("");
    let mut text = format!("{} {} HTTP/1.1\r\n", req.method, req.path);
    if let Some(host) = &req.host {
        text.push_str(&format!("Host: {host}\r\n"));
    }
    text.push_str("Connection: close\r\n");
    if let Some(origin) = &req.origin {
        text.push_str(&format!("Origin: {origin}\r\n"));
    }
    if let Some(csrf) = &req.csrf {
        text.push_str(&format!("X-Peergent-CSRF: {csrf}\r\n"));
    }
    if let Some(content_type) = &req.content_type {
        text.push_str(&format!("Content-Type: {content_type}\r\n"));
    }
    for (name, value) in &req.headers {
        text.push_str(&format!("{name}: {value}\r\n"));
    }
    if req.body.is_some() {
        text.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    text.push_str("\r\n");
    text.push_str(body);
    stream.write_all(text.as_bytes()).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("http response separator");
    let head = String::from_utf8_lossy(&raw[..split]);
    let body = raw[split + 4..].to_vec();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .unwrap();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    RawResponse {
        status,
        headers,
        body,
    }
}
