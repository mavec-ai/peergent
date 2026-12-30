//! Strict bounded JSON framing for the daemon/worker Unix socket protocol.

use std::{
    fmt,
    io::{Read, Write},
};

use peergent_core::{ConnectorAction, is_valid_account_handle};
use serde_json::{Value, json};

use crate::error::{ConnectorError, ConnectorErrorCode, ConnectorResult};

pub const PROTOCOL_VERSION: u8 = 1;
pub const MAX_FRAME_BYTES: usize = 64 * 1024;
pub const TOKEN_HEX_LEN: usize = 64;
pub const MAX_ACTION_ID_CHARS: usize = 64;

#[derive(Clone, PartialEq, Eq)]
pub enum Request {
    Ping {
        token: String,
    },
    Plan {
        token: String,
        account_handle: String,
        action: ConnectorAction,
    },
    Execute {
        token: String,
        account_handle: String,
        action_id: String,
        planned_hash: String,
    },
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ping { .. } => f.write_str("Request::Ping(<redacted>)"),
            Self::Plan {
                account_handle,
                action,
                ..
            } => f
                .debug_struct("Request::Plan")
                .field("account_handle", account_handle)
                .field("action", action)
                .field("token", &"<redacted>")
                .finish(),
            Self::Execute {
                account_handle,
                action_id,
                planned_hash,
                ..
            } => f
                .debug_struct("Request::Execute")
                .field("account_handle", account_handle)
                .field("action_id", action_id)
                .field("planned_hash", planned_hash)
                .field("token", &"<redacted>")
                .finish(),
        }
    }
}

impl Request {
    pub fn token(&self) -> &str {
        match self {
            Self::Ping { token } | Self::Plan { token, .. } | Self::Execute { token, .. } => token,
        }
    }

    pub fn to_value(&self) -> Value {
        match self {
            Self::Ping { token } => json!({"v": PROTOCOL_VERSION, "op": "ping", "token": token}),
            Self::Plan {
                token,
                account_handle,
                action,
            } => json!({
                "v": PROTOCOL_VERSION,
                "op": "plan",
                "token": token,
                "account_handle": account_handle,
                "action": action,
            }),
            Self::Execute {
                token,
                account_handle,
                action_id,
                planned_hash,
            } => json!({
                "v": PROTOCOL_VERSION,
                "op": "execute",
                "token": token,
                "account_handle": account_handle,
                "action_id": action_id,
                "planned_hash": planned_hash,
            }),
        }
    }

    pub fn from_value(value: Value) -> ConnectorResult<Self> {
        let obj = value
            .as_object()
            .ok_or_else(|| ConnectorError::new(ConnectorErrorCode::WorkerProtocolError))?;
        let v = obj
            .get("v")
            .and_then(Value::as_u64)
            .ok_or_else(|| ConnectorError::new(ConnectorErrorCode::WorkerProtocolError))?;
        if v != u64::from(PROTOCOL_VERSION) {
            return Err(ConnectorError::new(ConnectorErrorCode::WorkerProtocolError));
        }
        let op = obj
            .get("op")
            .and_then(Value::as_str)
            .ok_or_else(|| ConnectorError::new(ConnectorErrorCode::WorkerProtocolError))?;
        let token = obj
            .get("token")
            .and_then(Value::as_str)
            .ok_or_else(|| ConnectorError::new(ConnectorErrorCode::WorkerProtocolError))?
            .to_string();
        let allowed: &[&str] = match op {
            "ping" => &["v", "op", "token"],
            "plan" => &["v", "op", "token", "account_handle", "action"],
            "execute" => &[
                "v",
                "op",
                "token",
                "account_handle",
                "action_id",
                "planned_hash",
            ],
            _ => return Err(ConnectorError::new(ConnectorErrorCode::WorkerProtocolError)),
        };
        if obj.keys().any(|key| !allowed.contains(&key.as_str())) {
            return Err(ConnectorError::new(ConnectorErrorCode::WorkerProtocolError));
        }
        match op {
            "ping" => Ok(Self::Ping { token }),
            "plan" => {
                let account_handle = obj
                    .get("account_handle")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ConnectorError::new(ConnectorErrorCode::WorkerProtocolError))?
                    .to_string();
                if !is_valid_account_handle(&account_handle) {
                    return Err(ConnectorError::new(ConnectorErrorCode::InvalidAction));
                }
                let action: ConnectorAction =
                    serde_json::from_value(obj.get("action").cloned().ok_or_else(|| {
                        ConnectorError::new(ConnectorErrorCode::WorkerProtocolError)
                    })?)
                    .map_err(|_| ConnectorError::new(ConnectorErrorCode::InvalidAction))?;
                Ok(Self::Plan {
                    token,
                    account_handle,
                    action,
                })
            }
            "execute" => {
                let account_handle = obj
                    .get("account_handle")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ConnectorError::new(ConnectorErrorCode::WorkerProtocolError))?
                    .to_string();
                let action_id = obj
                    .get("action_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ConnectorError::new(ConnectorErrorCode::WorkerProtocolError))?
                    .to_string();
                let planned_hash = obj
                    .get("planned_hash")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ConnectorError::new(ConnectorErrorCode::WorkerProtocolError))?
                    .to_string();
                if !is_valid_account_handle(&account_handle)
                    || !action_id.starts_with("act_")
                    || action_id.len() != 36
                    || planned_hash.len() != 71
                    || !planned_hash.starts_with("sha256:")
                {
                    return Err(ConnectorError::new(ConnectorErrorCode::InvalidAction));
                }
                Ok(Self::Execute {
                    token,
                    account_handle,
                    action_id,
                    planned_hash,
                })
            }
            _ => unreachable!(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireSlot {
    pub start_ms: u64,
    pub end_ms: u64,
    pub busy: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    Pong {
        version: u8,
        accounts: usize,
    },
    Planned {
        action_id: String,
        planned_hash: String,
        expires_at_ms: u64,
    },
    Executed {
        slots: Vec<WireSlot>,
    },
    Error {
        code: ConnectorErrorCode,
    },
}

impl Response {
    pub fn to_value(&self) -> Value {
        match self {
            Self::Pong { version, accounts } => json!({
                "v": PROTOCOL_VERSION, "ok": true, "version": version, "accounts": accounts
            }),
            Self::Planned {
                action_id,
                planned_hash,
                expires_at_ms,
            } => json!({
                "v": PROTOCOL_VERSION, "ok": true, "version": PROTOCOL_VERSION,
                "action_id": action_id, "planned_hash": planned_hash,
                "expires_at_ms": expires_at_ms
            }),
            Self::Executed { slots } => json!({
                "v": PROTOCOL_VERSION, "ok": true, "version": PROTOCOL_VERSION,
                "slots": slots.iter().map(|s| json!({
                    "start_ms": s.start_ms, "end_ms": s.end_ms, "busy": s.busy
                })).collect::<Vec<_>>()
            }),
            Self::Error { code } => json!({
                "v": PROTOCOL_VERSION, "ok": false, "code": code.as_str(), "message": code.message()
            }),
        }
    }

    pub fn from_value(value: Value) -> ConnectorResult<Self> {
        let obj = value
            .as_object()
            .ok_or_else(|| ConnectorError::new(ConnectorErrorCode::WorkerProtocolError))?;
        if obj.get("v").and_then(Value::as_u64) != Some(u64::from(PROTOCOL_VERSION)) {
            return Err(ConnectorError::new(ConnectorErrorCode::WorkerProtocolError));
        }
        let ok = obj
            .get("ok")
            .and_then(Value::as_bool)
            .ok_or_else(|| ConnectorError::new(ConnectorErrorCode::WorkerProtocolError))?;
        if !ok {
            if obj.len() != 4
                || !obj.contains_key("v")
                || !obj.contains_key("ok")
                || !obj.contains_key("code")
                || !obj.contains_key("message")
            {
                return Err(ConnectorError::new(ConnectorErrorCode::WorkerProtocolError));
            }
            let code = obj
                .get("code")
                .and_then(Value::as_str)
                .and_then(ConnectorErrorCode::parse)
                .ok_or_else(|| ConnectorError::new(ConnectorErrorCode::WorkerProtocolError))?;
            return Ok(Self::Error { code });
        }
        if obj.get("version").and_then(Value::as_u64) != Some(u64::from(PROTOCOL_VERSION)) {
            return Err(ConnectorError::new(ConnectorErrorCode::WorkerProtocolError));
        }
        if let Some(accounts) = obj.get("accounts") {
            if obj.len() != 4 || obj.contains_key("slots") || obj.contains_key("action_id") {
                return Err(ConnectorError::new(ConnectorErrorCode::WorkerProtocolError));
            }
            let accounts = accounts
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .ok_or_else(|| ConnectorError::new(ConnectorErrorCode::WorkerProtocolError))?;
            return Ok(Self::Pong {
                version: PROTOCOL_VERSION,
                accounts,
            });
        }
        if obj.contains_key("action_id") {
            if obj.len() != 6 {
                return Err(ConnectorError::new(ConnectorErrorCode::WorkerProtocolError));
            }
            let action_id = obj
                .get("action_id")
                .and_then(Value::as_str)
                .filter(|id| id.starts_with("act_") && id.len() == 36)
                .ok_or_else(|| ConnectorError::new(ConnectorErrorCode::WorkerProtocolError))?
                .to_string();
            let planned_hash = obj
                .get("planned_hash")
                .and_then(Value::as_str)
                .filter(|h| h.starts_with("sha256:") && h.len() == 71)
                .ok_or_else(|| ConnectorError::new(ConnectorErrorCode::WorkerProtocolError))?
                .to_string();
            let expires_at_ms = obj
                .get("expires_at_ms")
                .and_then(Value::as_u64)
                .ok_or_else(|| ConnectorError::new(ConnectorErrorCode::WorkerProtocolError))?;
            return Ok(Self::Planned {
                action_id,
                planned_hash,
                expires_at_ms,
            });
        }
        if let Some(slots) = obj.get("slots") {
            if obj.len() != 4 {
                return Err(ConnectorError::new(ConnectorErrorCode::WorkerProtocolError));
            }
            let raw = slots
                .as_array()
                .ok_or_else(|| ConnectorError::new(ConnectorErrorCode::WorkerProtocolError))?;
            if raw.len() > 256 {
                return Err(ConnectorError::new(ConnectorErrorCode::WorkerProtocolError));
            }
            let mut out = Vec::with_capacity(raw.len());
            for item in raw {
                let map = item
                    .as_object()
                    .filter(|m| {
                        m.len() == 3
                            && m.contains_key("start_ms")
                            && m.contains_key("end_ms")
                            && m.contains_key("busy")
                    })
                    .ok_or_else(|| ConnectorError::new(ConnectorErrorCode::WorkerProtocolError))?;
                let start_ms = map
                    .get("start_ms")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| ConnectorError::new(ConnectorErrorCode::WorkerProtocolError))?;
                let end_ms = map
                    .get("end_ms")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| ConnectorError::new(ConnectorErrorCode::WorkerProtocolError))?;
                let busy = map
                    .get("busy")
                    .and_then(Value::as_bool)
                    .ok_or_else(|| ConnectorError::new(ConnectorErrorCode::WorkerProtocolError))?;
                if end_ms <= start_ms {
                    return Err(ConnectorError::new(ConnectorErrorCode::WorkerProtocolError));
                }
                out.push(WireSlot {
                    start_ms,
                    end_ms,
                    busy,
                });
            }
            return Ok(Self::Executed { slots: out });
        }
        Err(ConnectorError::new(ConnectorErrorCode::WorkerProtocolError))
    }
}

fn map_io_error(err: std::io::Error) -> ConnectorError {
    if matches!(
        err.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ) {
        ConnectorError::new(ConnectorErrorCode::WorkerTimeout)
    } else {
        ConnectorError::new(ConnectorErrorCode::WorkerProtocolError)
    }
}

pub fn write_frame<W: Write>(writer: &mut W, value: &Value) -> ConnectorResult<()> {
    let bytes = serde_json::to_vec(value)
        .map_err(|_| ConnectorError::new(ConnectorErrorCode::WorkerProtocolError))?;
    if bytes.is_empty() || bytes.len() > MAX_FRAME_BYTES {
        return Err(ConnectorError::new(ConnectorErrorCode::WorkerProtocolError));
    }
    let len = u32::try_from(bytes.len())
        .map_err(|_| ConnectorError::new(ConnectorErrorCode::WorkerProtocolError))?;
    writer
        .write_all(&len.to_be_bytes())
        .and_then(|_| writer.write_all(&bytes))
        .and_then(|_| writer.flush())
        .map_err(map_io_error)
}

pub fn read_frame<R: Read>(reader: &mut R) -> ConnectorResult<Value> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).map_err(map_io_error)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(ConnectorError::new(ConnectorErrorCode::WorkerProtocolError));
    }
    let mut bytes = vec![0u8; len];
    reader.read_exact(&mut bytes).map_err(map_io_error)?;
    serde_json::from_slice(&bytes)
        .map_err(|_| ConnectorError::new(ConnectorErrorCode::WorkerProtocolError))
}

pub fn valid_token_format(token: &str) -> bool {
    token.len() == TOKEN_HEX_LEN
        && token
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub fn valid_planned_hash(hash: &str) -> bool {
    hash.len() == 71
        && hash.starts_with("sha256:")
        && hash[7..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub fn valid_worker_action_id(id: &str) -> bool {
    id.len() == 36
        && id.starts_with("act_")
        && id[4..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
