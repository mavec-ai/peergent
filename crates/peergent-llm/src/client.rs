use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use serde_json::{Value, json};
use url::{Host, Url};

use crate::error::LlmError;

/// Sampling temperature used for every OpenAI-compatible request.
pub const CHAT_TEMPERATURE: u32 = 0;

/// A single chat completion request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatRequest {
    pub system: String,
    pub user: String,
    pub max_tokens: u32,
}

/// Synchronous model interface. Implementations must be safe to share across
/// threads; the daemon calls them from blocking contexts only.
pub trait ChatModel: Send + Sync {
    fn complete(&self, request: &ChatRequest) -> Result<String, LlmError>;
}

/// Timeouts applied to every OpenAI-compatible HTTP call.
#[derive(Debug, Clone, Copy)]
pub struct ChatTimeouts {
    pub connect: Duration,
    pub read: Duration,
    pub write: Duration,
    pub overall: Duration,
}

impl Default for ChatTimeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(5),
            read: Duration::from_secs(30),
            write: Duration::from_secs(10),
            overall: Duration::from_secs(45),
        }
    }
}

/// Blocking client for any OpenAI-compatible `/chat/completions` endpoint
/// (OpenAI, OpenRouter, Ollama `/v1`, vLLM, llama.cpp server, …).
pub struct OpenAiCompatClient {
    base_url: String,
    api_key: Option<String>,
    model: String,
    agent: ureq::Agent,
    extra_headers: Vec<(String, String)>,
}

impl OpenAiCompatClient {
    /// Create a client with default timeouts. `base_url` must be HTTPS unless
    /// it targets a loopback host.
    pub fn new(
        base_url: impl Into<String>,
        api_key: Option<String>,
        model: impl Into<String>,
    ) -> Result<Self, LlmError> {
        Self::with_timeouts(base_url, api_key, model, ChatTimeouts::default())
    }

    /// Create a client with custom timeouts.
    pub fn with_timeouts(
        base_url: impl Into<String>,
        api_key: Option<String>,
        model: impl Into<String>,
        timeouts: ChatTimeouts,
    ) -> Result<Self, LlmError> {
        let base_url = base_url.into();
        validate_base_url(&base_url)?;
        let model = model.into();
        if model.trim().is_empty() {
            return Err(LlmError::InvalidEndpoint(
                "model must not be empty".to_string(),
            ));
        }
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .try_proxy_from_env(false)
            .timeout_connect(timeouts.connect)
            .timeout_read(timeouts.read)
            .timeout_write(timeouts.write)
            .timeout(timeouts.overall)
            .build();
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            api_key,
            model,
            agent,
            extra_headers: Vec::new(),
        })
    }

    /// Attach validated extra request headers (e.g. provider routing/session
    /// headers). Values are never logged or included in errors.
    pub fn with_extra_headers(mut self, headers: Vec<(String, String)>) -> Result<Self, LlmError> {
        validate_extra_headers(&headers)?;
        self.extra_headers = headers;
        Ok(self)
    }

    /// The configured model name.
    pub fn model(&self) -> &str {
        &self.model
    }
}

impl ChatModel for OpenAiCompatClient {
    fn complete(&self, request: &ChatRequest) -> Result<String, LlmError> {
        let url = format!("{}/chat/completions", self.base_url);
        let body = json!({
            "model": self.model,
            "messages": [
                {"role": "system", "content": request.system},
                {"role": "user", "content": request.user}
            ],
            "temperature": CHAT_TEMPERATURE,
            "max_tokens": request.max_tokens,
            "stream": false
        });
        let mut builder = self
            .agent
            .post(&url)
            .set("Content-Type", "application/json")
            .set("Accept", "application/json");
        if let Some(api_key) = &self.api_key {
            builder = builder.set("Authorization", &format!("Bearer {api_key}"));
        }
        for (name, value) in &self.extra_headers {
            builder = builder.set(name, value);
        }
        let response = match builder.send_json(body) {
            Ok(response) => response,
            Err(ureq::Error::Status(status, response)) => {
                let body = response.into_string().unwrap_or_default();
                let body = scrub_secrets(&body, &self.api_key, &self.extra_headers);
                return Err(LlmError::Http {
                    status,
                    body: truncate(&body, 512),
                });
            }
            Err(ureq::Error::Transport(transport)) => {
                let message = transport.to_string();
                let lower = message.to_ascii_lowercase();
                if lower.contains("timed out") || lower.contains("timeout") {
                    return Err(LlmError::Timeout);
                }
                return Err(LlmError::Transport(message));
            }
        };
        let status = response.status();
        if !(200..300).contains(&status) {
            let body = response.into_string().unwrap_or_default();
            let body = scrub_secrets(&body, &self.api_key, &self.extra_headers);
            return Err(LlmError::Http {
                status,
                body: truncate(&body, 512),
            });
        }
        let value: Value = response
            .into_json()
            .map_err(|e| LlmError::InvalidJson(e.to_string()))?;
        let content = value
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|choices| choices.first())
            .and_then(|choice| choice.get("message"))
            .and_then(|message| message.get("content"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                LlmError::UnexpectedResponse(
                    "response is missing choices[0].message.content".to_string(),
                )
            })?;
        Ok(content.to_string())
    }
}

fn scrub_secrets(
    body: &str,
    api_key: &Option<String>,
    extra_headers: &[(String, String)],
) -> String {
    let mut scrubbed = body.to_string();
    let mut secrets: Vec<&str> = extra_headers
        .iter()
        .map(|(_, value)| value.as_str())
        .filter(|value| !value.is_empty())
        .collect();
    if let Some(key) = api_key.as_deref()
        && !key.is_empty()
    {
        secrets.push(key);
    }
    for secret in secrets {
        if scrubbed.contains(secret) {
            scrubbed = scrubbed.replace(secret, "[redacted]");
        }
        // Also scrub the JSON-escaped form if the provider echoed it escaped.
        let escaped = serde_json::to_string(secret).unwrap_or_default();
        let escaped = escaped.trim_matches('"');
        if !escaped.is_empty() && escaped != secret && scrubbed.contains(escaped) {
            scrubbed = scrubbed.replace(escaped, "[redacted]");
        }
    }
    scrubbed
}

fn truncate(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        return value.to_string();
    }
    let truncated: String = value.chars().take(max).collect();
    format!("{truncated}…")
}

fn validate_base_url(base_url: &str) -> Result<(), LlmError> {
    let raw = base_url.trim();
    if raw.is_empty() || raw.chars().any(char::is_whitespace) {
        return Err(LlmError::InvalidEndpoint(
            "base URL must be non-empty and contain no whitespace".to_string(),
        ));
    }
    let parsed = Url::parse(raw).map_err(|_| {
        LlmError::InvalidEndpoint(
            "URL must start with https:// (or http:// for loopback)".to_string(),
        )
    })?;
    match parsed.scheme() {
        "https" => {}
        "http" => {
            let loopback = match parsed.host() {
                Some(Host::Domain("localhost")) => true,
                Some(Host::Ipv4(ip)) => ip == Ipv4Addr::LOCALHOST,
                Some(Host::Ipv6(ip)) => ip == Ipv6Addr::LOCALHOST,
                _ => false,
            };
            if !loopback {
                return Err(LlmError::InvalidEndpoint(
                    "plain http is only allowed for loopback hosts; use https".to_string(),
                ));
            }
        }
        _ => {
            return Err(LlmError::InvalidEndpoint(
                "URL must start with https:// (or http:// for loopback)".to_string(),
            ));
        }
    }
    if parsed.host().is_none() {
        return Err(LlmError::InvalidEndpoint("URL has no host".to_string()));
    }
    Ok(())
}

pub fn validate_extra_headers(headers: &[(String, String)]) -> Result<(), LlmError> {
    if headers.len() > 16 {
        return Err(LlmError::InvalidEndpoint(
            "too many extra headers (max 16)".to_string(),
        ));
    }
    let mut total = 0usize;
    for (name, value) in headers {
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(LlmError::InvalidEndpoint(
                "extra header name must be ASCII letters/digits/hyphen".to_string(),
            ));
        }
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "authorization" | "host" | "content-length" | "content-type" | "connection"
        ) {
            return Err(LlmError::InvalidEndpoint(format!(
                "extra header '{name}' is reserved"
            )));
        }
        if value
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b == 0 || b < 0x20 || b == 0x7f)
        {
            return Err(LlmError::InvalidEndpoint(
                "extra header value contains control characters".to_string(),
            ));
        }
        total += name.len() + value.len();
    }
    if total > 8192 {
        return Err(LlmError::InvalidEndpoint(
            "extra headers exceed 8192 bytes".to_string(),
        ));
    }
    Ok(())
}
