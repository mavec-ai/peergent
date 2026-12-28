use std::{collections::HashMap, sync::Mutex};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};

use crate::security::AccessPolicy;

const BOOTSTRAP_RATE_WINDOW_MS: u64 = 60_000;
const BOOTSTRAP_RATE_MAX_FAILURES: usize = 10;
const MAX_SESSIONS: usize = 8;

/// Authenticated session context inserted into request extensions.
#[derive(Debug, Clone)]
pub struct AuthContext {
    pub session_key: String,
    pub csrf_token: String,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone)]
struct BootstrapToken {
    token_hash: String,
    expires_at_ms: u64,
}

#[derive(Debug, Clone)]
struct Session {
    csrf_token: String,
    created_at_ms: u64,
    last_seen_ms: u64,
    /// Monotonic issue order; breaks same-millisecond ties during eviction.
    issued_seq: u64,
}

#[derive(Debug, Default)]
struct AuthInner {
    bootstrap: Option<BootstrapToken>,
    rate_window_start_ms: u64,
    rate_failures: usize,
    sessions: HashMap<String, Session>,
    next_session_seq: u64,
}

/// Server-side bootstrap/session/CSRF state.
pub struct AuthState {
    inner: Mutex<AuthInner>,
    bootstrap_ttl_ms: u64,
    session_idle_ms: u64,
    session_absolute_ms: u64,
    public_mode: bool,
}

pub struct SessionIssue {
    pub raw_token: String,
    pub csrf_token: String,
    pub expires_at_ms: u64,
}

impl AuthState {
    pub fn new(
        policy: &AccessPolicy,
        bootstrap_ttl_ms: u64,
        session_idle_ms: u64,
        session_absolute_ms: u64,
    ) -> Self {
        Self {
            inner: Mutex::new(AuthInner::default()),
            bootstrap_ttl_ms,
            session_idle_ms,
            session_absolute_ms,
            public_mode: policy.public_mode(),
        }
    }

    pub fn cookie_name(&self) -> &'static str {
        cookie_name(self.public_mode)
    }

    /// Mint a fresh unconsumed bootstrap token, invalidating any previous one.
    /// The raw token is returned once; only its SHA-256 hash is stored.
    pub fn issue_bootstrap(&self, now: u64) -> String {
        let token = random_token();
        let token_hash = hash_token(&token);
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.bootstrap = Some(BootstrapToken {
            token_hash,
            expires_at_ms: now.saturating_add(self.bootstrap_ttl_ms),
        });
        inner.rate_failures = 0;
        inner.rate_window_start_ms = 0;
        token
    }

    fn window_rate_limited(inner: &mut AuthInner, now: u64) -> bool {
        if inner.rate_failures == 0 {
            return false;
        }
        if now.saturating_sub(inner.rate_window_start_ms) >= BOOTSTRAP_RATE_WINDOW_MS {
            inner.rate_failures = 0;
            inner.rate_window_start_ms = 0;
            return false;
        }
        inner.rate_failures >= BOOTSTRAP_RATE_MAX_FAILURES
    }

    fn record_failure(inner: &mut AuthInner, now: u64) {
        if inner.rate_failures == 0
            || now.saturating_sub(inner.rate_window_start_ms) >= BOOTSTRAP_RATE_WINDOW_MS
        {
            inner.rate_window_start_ms = now;
            inner.rate_failures = 0;
        }
        inner.rate_failures = inner.rate_failures.saturating_add(1);
    }

    /// Check and atomically consume the current bootstrap token.
    /// Returns `Err(RateLimited)` when the failure window is exhausted.
    pub fn consume_bootstrap(&self, token: &str, now: u64) -> Result<(), BootstrapAttemptError> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if Self::window_rate_limited(&mut inner, now) {
            return Err(BootstrapAttemptError::RateLimited);
        }
        let provided_hash = hash_token(token);
        let valid = inner.bootstrap.as_ref().is_some_and(|current| {
            now < current.expires_at_ms
                && constant_time_eq(current.token_hash.as_bytes(), provided_hash.as_bytes())
        });
        if valid {
            inner.bootstrap = None;
            inner.rate_failures = 0;
            inner.rate_window_start_ms = 0;
            Ok(())
        } else {
            Self::record_failure(&mut inner, now);
            Err(BootstrapAttemptError::Invalid)
        }
    }

    pub fn create_session(&self, now: u64) -> SessionIssue {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let expired: Vec<String> = inner
            .sessions
            .iter()
            .filter(|(_, session)| self.session_expired(session, now))
            .map(|(key, _)| key.clone())
            .collect();
        for key in expired {
            inner.sessions.remove(&key);
        }
        while inner.sessions.len() >= MAX_SESSIONS {
            let oldest = inner
                .sessions
                .iter()
                .min_by_key(|(_, session)| (session.last_seen_ms, session.issued_seq))
                .map(|(key, _)| key.clone());
            match oldest {
                Some(key) => {
                    inner.sessions.remove(&key);
                }
                None => break,
            }
        }
        let raw_token = random_token();
        let csrf_token = random_token();
        let key = hash_token(&raw_token);
        let issued_seq = inner.next_session_seq;
        inner.next_session_seq = inner.next_session_seq.wrapping_add(1);
        inner.sessions.insert(
            key,
            Session {
                csrf_token: csrf_token.clone(),
                created_at_ms: now,
                last_seen_ms: now,
                issued_seq,
            },
        );
        SessionIssue {
            raw_token,
            csrf_token,
            expires_at_ms: self.compute_expiry(now, now),
        }
    }

    fn compute_expiry(&self, created_at_ms: u64, last_seen_ms: u64) -> u64 {
        let idle_expiry = last_seen_ms.saturating_add(self.session_idle_ms);
        let absolute_expiry = created_at_ms.saturating_add(self.session_absolute_ms);
        idle_expiry.min(absolute_expiry)
    }

    fn session_expired(&self, session: &Session, now: u64) -> bool {
        now >= self.compute_expiry(session.created_at_ms, session.last_seen_ms)
    }

    /// Validate a raw session cookie. `touch` refreshes the idle timer for normal
    /// API requests; SSE uses `touch = false` so streams close at idle expiry.
    pub fn validate_session(&self, raw_token: &str, now: u64, touch: bool) -> Option<AuthContext> {
        let key = hash_token(raw_token);
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let expired = inner
            .sessions
            .get(&key)
            .is_some_and(|session| self.session_expired(session, now));
        if expired {
            inner.sessions.remove(&key);
            return None;
        }
        let session = inner.sessions.get_mut(&key)?;
        if touch {
            session.last_seen_ms = now;
        }
        let expires_at_ms = self.compute_expiry(session.created_at_ms, session.last_seen_ms);
        Some(AuthContext {
            session_key: key,
            csrf_token: session.csrf_token.clone(),
            expires_at_ms,
        })
    }

    pub fn remove_session(&self, session_key: &str) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.sessions.remove(session_key);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootstrapAttemptError {
    Invalid,
    RateLimited,
}

pub fn cookie_name(public_mode: bool) -> &'static str {
    if public_mode {
        "__Host-peergent_session"
    } else {
        "peergent_session"
    }
}

pub fn session_cookie_header(raw_token: &str, public_mode: bool, max_age_secs: u64) -> String {
    let mut header = format!(
        "{}={raw_token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age_secs}",
        cookie_name(public_mode)
    );
    if public_mode {
        header.push_str("; Secure");
    }
    header
}

pub fn clear_cookie_header(public_mode: bool) -> String {
    let mut header = format!(
        "{}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0",
        cookie_name(public_mode)
    );
    if public_mode {
        header.push_str("; Secure");
    }
    header
}

/// Parse a single cookie value by exact name from a Cookie header.
pub fn parse_cookie(header: &str, name: &str) -> Option<String> {
    for part in header.split(';') {
        let part = part.trim();
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        if key.trim() == name {
            let value = value.trim();
            if !value.is_empty() && value.len() <= 256 && !value.contains([';', ' ']) {
                return Some(value.to_string());
            }
        }
    }
    None
}

pub fn random_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn hash_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = (a.len() ^ b.len()) as u8;
    for index in 0..max_len {
        let left = a.get(index).copied().unwrap_or(0);
        let right = b.get(index).copied().unwrap_or(0);
        diff |= left ^ right;
    }
    diff == 0
}

pub fn csrf_matches(expected: &str, provided: &str) -> bool {
    constant_time_eq(expected.as_bytes(), provided.as_bytes())
}

// Minimal local hex encoder so the crate does not need another dependency.
mod hex {
    pub fn encode(bytes: impl AsRef<[u8]>) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let bytes = bytes.as_ref();
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            out.push(DIGITS[(byte >> 4) as usize] as char);
            out.push(DIGITS[(byte & 0x0f) as usize] as char);
        }
        out
    }
}
