//! Minimal OpenCode HOME staging and read-only credential store inspection.
//!
//! OpenCode v2 stores credentials in `opencode.db` (`credential` table); legacy
//! v1 installs may still have `auth.json`. Staging reads the authoritative v2
//! SQLite database read-only (never copying the multi-GB database), selects only
//! the configured API-key providers, and writes a tiny legacy-format
//! `auth.json` plus a minimal `opencode.json` into the ephemeral workspace HOME
//! so OpenCode v2 imports exactly those credentials. OAuth credentials are
//! refused explicitly; a stale legacy file is never preferred over an existing
//! v2 database.

use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde::Serialize;

use crate::error::AcpError;

/// Default OpenCode Go provider id staged from the credential store.
pub const DEFAULT_AUTH_PROVIDER: &str = "opencode-go";
/// Default exact egress host for the OpenCode Go provider.
pub const DEFAULT_OPENCODE_HOST: &str = "opencode.ai";
/// Maximum number of provider ids accepted in one configuration.
pub const MAX_AUTH_PROVIDERS: usize = 8;
/// Maximum bytes accepted from legacy `auth.json` or `opencode.json`.
pub const MAX_OPENCODE_CONFIG_BYTES: u64 = 64 * 1024;
/// Maximum length of one staged credential value (e.g. an API key).
pub const MAX_CREDENTIAL_VALUE_BYTES: usize = 16 * 1024;
/// Maximum bytes parsed from one SQLite credential JSON value.
pub const MAX_CREDENTIAL_JSON_BYTES: usize = 64 * 1024;
/// Read-only SQLite busy timeout; fail closed when locked.
pub const CREDENTIAL_DB_BUSY_TIMEOUT: Duration = Duration::from_millis(750);

/// Metadata returned after staging an ephemeral OpenCode HOME.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedAuthInfo {
    /// Closed source label (`opencode_v2_db` or `legacy_auth_json`).
    pub source: &'static str,
    /// Providers staged (API-key entries only).
    pub providers: Vec<String>,
    /// Optional model written into the minimal `opencode.json`.
    pub model: Option<String>,
}

/// Read-only credential-store summary for `peergent doctor` (never contains keys).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CredentialStoreInfo {
    /// `opencode_v2_db`, `legacy_auth_json`, or `missing`.
    pub kind: String,
    /// Host path inspected (no secrets).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Configured providers with usable API-key credentials.
    pub providers_found: Vec<String>,
    /// Configured providers stored as OAuth (unsupported in Phase 1).
    pub oauth_providers: Vec<String>,
    /// Configured providers not present in the store.
    pub missing_providers: Vec<String>,
    /// Closed error code if the store exists but cannot be read/parsed (never
    /// contains credential values).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Parse a comma-separated provider list strictly (1..=8 lowercase ids).
pub fn parse_auth_providers_env(raw: &str) -> Result<Vec<String>, String> {
    let mut providers = Vec::new();
    for part in raw.split(',') {
        let provider = part.trim();
        if provider.is_empty() {
            return Err("provider list contains an empty entry".to_string());
        }
        if provider.len() > 64
            || !provider
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        {
            return Err(format!(
                "invalid provider id '{provider}' (use 1..=64 chars of [a-z0-9._-])"
            ));
        }
        if !providers.iter().any(|existing| existing == provider) {
            if providers.len() >= MAX_AUTH_PROVIDERS {
                return Err(format!(
                    "at most {MAX_AUTH_PROVIDERS} auth providers are supported"
                ));
            }
            providers.push(provider.to_string());
        }
    }
    if providers.is_empty() {
        return Err("at least one auth provider is required".to_string());
    }
    Ok(providers)
}

fn validate_provider_slice(providers: &[String]) -> Result<Vec<String>, String> {
    if providers.is_empty() {
        return Err("at least one auth provider is required".to_string());
    }
    if providers.len() > MAX_AUTH_PROVIDERS {
        return Err(format!(
            "at most {MAX_AUTH_PROVIDERS} auth providers are supported"
        ));
    }
    let raw = providers.join(",");
    parse_auth_providers_env(&raw)
}

/// Validate a model string (`provider/model` style; bounded ASCII safe chars).
pub fn validate_model_string(raw: &str) -> Result<String, String> {
    let model = raw.trim();
    if model.is_empty() || model.len() > 128 {
        return Err("model must be 1..=128 characters".to_string());
    }
    if !model
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._:/-".contains(&b))
    {
        return Err("model contains invalid characters".to_string());
    }
    if model.starts_with('/')
        || model.ends_with('/')
        || model.contains("//")
        || model.starts_with('.')
        || model.ends_with('.')
    {
        return Err("model has invalid provider/model formatting".to_string());
    }
    Ok(model.to_string())
}

/// Validate an explicitly configured model against the staged providers.
pub fn validate_model_for_providers(raw: &str, providers: &[String]) -> Result<String, String> {
    let model = validate_model_string(raw)?;
    if let Some((provider, _rest)) = model.split_once('/')
        && !providers.iter().any(|candidate| candidate == provider)
    {
        return Err(format!(
            "model provider '{provider}' is not in the configured auth providers ({})",
            providers.join(",")
        ));
    }
    Ok(model)
}

/// Resolve allowed hosts from the optional env value and selected providers.
///
/// `None` means the env var was unset: only the default single OpenCode Go
/// provider gets the exact safe default (`opencode.ai`); every other provider
/// requires an explicit allowlist. `Some("")` is an explicit deny-all list.
pub fn resolve_allowed_hosts_env(
    raw: Option<&str>,
    providers: &[String],
) -> Result<Vec<String>, String> {
    match raw {
        Some(raw) => peergent_sandbox::parse_allowed_hosts(raw).map_err(|err| err.to_string()),
        None if providers.len() == 1 && providers[0] == DEFAULT_AUTH_PROVIDER => {
            Ok(vec![DEFAULT_OPENCODE_HOST.to_string()])
        }
        None => Err(format!(
            "PEERGENT_ACP_ALLOWED_HOSTS must be set explicitly when using providers: {}",
            providers.join(",")
        )),
    }
}

fn host_data_dir() -> Result<PathBuf, AcpError> {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME")
        && !xdg.is_empty()
    {
        let path = PathBuf::from(xdg);
        if !path.is_absolute() {
            return Err(AcpError::AuthStaging(
                "XDG_DATA_HOME must be an absolute path for credential staging".to_string(),
            ));
        }
        return Ok(path);
    }
    let home = std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AcpError::AuthStaging("HOME is not set".to_string()))?;
    Ok(PathBuf::from(home).join(".local").join("share"))
}

fn host_config_path() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        let path = PathBuf::from(xdg);
        if path.is_absolute() {
            return Some(path.join("opencode").join("opencode.json"));
        }
    }
    let home = std::env::var_os("HOME").filter(|value| !value.is_empty())?;
    Some(
        PathBuf::from(home)
            .join(".config")
            .join("opencode")
            .join("opencode.json"),
    )
}

fn metadata_regular(path: &Path) -> Result<fs::Metadata, AcpError> {
    let meta = fs::metadata(path)
        .map_err(|_| AcpError::AuthStaging("credential store is missing".to_string()))?;
    if !meta.is_file() {
        return Err(AcpError::AuthStaging(
            "credential store is not a regular file".to_string(),
        ));
    }
    Ok(meta)
}

fn read_bounded_file(path: &Path, max_bytes: u64, label: &str) -> Result<Vec<u8>, AcpError> {
    let meta = metadata_regular(path)?;
    if meta.len() == 0 || meta.len() > max_bytes {
        return Err(AcpError::AuthStaging(format!(
            "{label} has an invalid size"
        )));
    }
    let file =
        File::open(path).map_err(|_| AcpError::AuthStaging(format!("{label} is unreadable")))?;
    let mut data = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(|_| AcpError::AuthStaging(format!("{label} is unreadable")))?;
    if data.len() as u64 > max_bytes {
        return Err(AcpError::AuthStaging(format!(
            "{label} exceeds the size limit"
        )));
    }
    Ok(data)
}

fn parse_legacy_auth_json(
    data: &[u8],
    providers: &[String],
    for_diagnostic: bool,
) -> Result<(BTreeMap<String, String>, Vec<String>), AcpError> {
    let value: serde_json::Value = serde_json::from_slice(data)
        .map_err(|_| AcpError::AuthStaging("auth.json is not valid JSON".to_string()))?;
    let object = value
        .as_object()
        .ok_or_else(|| AcpError::AuthStaging("auth.json must be a JSON object".to_string()))?;
    let mut keys = BTreeMap::new();
    let mut oauth = Vec::new();
    for provider in providers {
        let Some(entry) = object.get(provider) else {
            if for_diagnostic {
                continue;
            }
            return Err(AcpError::AuthStaging(format!(
                "credential_provider_missing: {provider} (run `opencode auth login`)"
            )));
        };
        let entry = entry.as_object().ok_or_else(|| {
            AcpError::AuthStaging(format!("invalid credential entry for provider {provider}"))
        })?;
        let kind = entry
            .get("type")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        match kind {
            "api" | "key" => {
                if entry
                    .iter()
                    .any(|(key, value)| key != "type" && key != "key" && !value.is_null())
                {
                    return Err(AcpError::AuthStaging(format!(
                        "credential_metadata_unsupported: {provider} (metadata-free API-key credential required)"
                    )));
                }
                let key = entry
                    .get("key")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        AcpError::AuthStaging(format!("missing API key for provider {provider}"))
                    })?;
                if key.is_empty() || key.len() > MAX_CREDENTIAL_VALUE_BYTES || key.contains('\0') {
                    return Err(AcpError::AuthStaging(format!(
                        "invalid API key for provider {provider}"
                    )));
                }
                if for_diagnostic {
                    keys.insert(provider.clone(), String::new());
                } else {
                    keys.insert(provider.clone(), key.to_string());
                }
            }
            "oauth" => {
                if for_diagnostic {
                    oauth.push(provider.clone());
                } else {
                    return Err(AcpError::AuthStaging(format!(
                        "credential_oauth_unsupported: {provider} (use an API-key credential)"
                    )));
                }
            }
            _ => {
                if for_diagnostic {
                    continue;
                }
                return Err(AcpError::AuthStaging(format!(
                    "unsupported credential type for provider {provider}"
                )));
            }
        }
    }
    Ok((keys, oauth))
}

fn open_credential_db(path: &Path) -> Result<Connection, AcpError> {
    let _ = metadata_regular(path)?;
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| {
        AcpError::AuthStaging(
            "credential_store_unavailable: cannot open opencode.db read-only".to_string(),
        )
    })?;
    conn.busy_timeout(CREDENTIAL_DB_BUSY_TIMEOUT).map_err(|_| {
        AcpError::AuthStaging("credential_store_unavailable: busy_timeout failed".to_string())
    })?;
    Ok(conn)
}

fn parse_v2_credential_value(
    provider: &str,
    raw: &str,
    for_diagnostic: bool,
) -> Result<Option<String>, AcpError> {
    let value: serde_json::Value = serde_json::from_str(raw).map_err(|_| {
        AcpError::AuthStaging("credential_store_unreadable: invalid credential JSON".to_string())
    })?;
    let object = value.as_object().ok_or_else(|| {
        AcpError::AuthStaging(
            "credential_store_unreadable: credential is not an object".to_string(),
        )
    })?;
    let kind = object
        .get("type")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    match kind {
        "key" => {
            if object
                .iter()
                .any(|(key, value)| key != "type" && key != "key" && !value.is_null())
            {
                return Err(AcpError::AuthStaging(format!(
                    "credential_metadata_unsupported: {provider} (metadata-free API-key credential required)"
                )));
            }
            let key = object
                .get("key")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    AcpError::AuthStaging(format!(
                        "credential_store_unreadable: missing key for {provider}"
                    ))
                })?;
            if key.is_empty() || key.len() > MAX_CREDENTIAL_VALUE_BYTES || key.contains('\0') {
                return Err(AcpError::AuthStaging(format!(
                    "credential_store_unreadable: invalid key for {provider}"
                )));
            }
            if for_diagnostic {
                Ok(None)
            } else {
                Ok(Some(key.to_string()))
            }
        }
        "oauth" => {
            if for_diagnostic {
                Ok(None)
            } else {
                Err(AcpError::AuthStaging(format!(
                    "credential_oauth_unsupported: {provider} (use an API-key credential)"
                )))
            }
        }
        _ => Err(AcpError::AuthStaging(format!(
            "credential_store_unreadable: unsupported credential type for {provider}"
        ))),
    }
}

fn select_v2_credential(conn: &Connection, provider: &str) -> Result<Option<String>, AcpError> {
    // Match OpenCode's selection (`active DESC, time_created DESC, id DESC`)
    // and bound the value by bytes before pulling it into Rust. Oversized rows
    // yield NULL for the value column and are rejected below.
    let limit = i64::try_from(MAX_CREDENTIAL_JSON_BYTES).unwrap_or(i64::MAX);
    let row: Option<(Option<String>, i64)> = conn
        .query_row(
            "SELECT CASE WHEN length(CAST(value AS BLOB)) <= ?2 THEN value ELSE NULL END,
                    length(CAST(value AS BLOB))
             FROM credential
             WHERE integration_id = ?1
             ORDER BY active DESC, time_created DESC, id DESC LIMIT 1",
            rusqlite::params![provider, limit],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|_| {
            AcpError::AuthStaging(
                "credential_store_unreadable: credential query failed".to_string(),
            )
        })?;
    match row {
        None => Ok(None),
        Some((_, length))
            if length < 0
                || usize::try_from(length).unwrap_or(usize::MAX) > MAX_CREDENTIAL_JSON_BYTES =>
        {
            Err(AcpError::AuthStaging(
                "credential_store_unreadable: credential JSON exceeds size limit".to_string(),
            ))
        }
        Some((None, _)) => Err(AcpError::AuthStaging(
            "credential_store_unreadable: credential JSON exceeds size limit".to_string(),
        )),
        Some((Some(raw), _)) => Ok(Some(raw)),
    }
}

fn load_v2_db(path: &Path, providers: &[String]) -> Result<BTreeMap<String, String>, AcpError> {
    let conn = open_credential_db(path)?;
    let mut keys = BTreeMap::new();
    for provider in providers {
        let raw = select_v2_credential(&conn, provider)?;
        let Some(raw) = raw else {
            return Err(AcpError::AuthStaging(format!(
                "credential_provider_missing: {provider} (run `opencode auth login`)"
            )));
        };
        let Some(key) = parse_v2_credential_value(provider, &raw, false)? else {
            return Err(AcpError::AuthStaging(
                "credential_store_unreadable".to_string(),
            ));
        };
        keys.insert(provider.clone(), key);
    }
    Ok(keys)
}

fn load_legacy(path: &Path, providers: &[String]) -> Result<BTreeMap<String, String>, AcpError> {
    let data = read_bounded_file(path, MAX_OPENCODE_CONFIG_BYTES, "auth.json")?;
    let (keys, _) = parse_legacy_auth_json(&data, providers, false)?;
    Ok(keys)
}

enum StoreSource {
    V2Db(PathBuf),
    Legacy(PathBuf),
    Missing(PathBuf),
}

fn locate_store(override_path: Option<&Path>) -> Result<StoreSource, AcpError> {
    if let Some(path) = override_path {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        let is_db = name.ends_with(".db");
        return match fs::metadata(path) {
            Ok(meta) if meta.is_file() && is_db => Ok(StoreSource::V2Db(path.to_path_buf())),
            Ok(meta) if meta.is_file() => Ok(StoreSource::Legacy(path.to_path_buf())),
            Ok(_) => Err(AcpError::AuthStaging(
                "credential store is not a regular file".to_string(),
            )),
            Err(_) => Ok(StoreSource::Missing(path.to_path_buf())),
        };
    }
    let data_dir = host_data_dir()?;
    let dir = data_dir.join("opencode");
    let db = dir.join("opencode.db");
    let legacy = dir.join("auth.json");
    match fs::metadata(&db) {
        Ok(meta) if meta.is_file() => return Ok(StoreSource::V2Db(db)),
        Ok(_) => {
            return Err(AcpError::AuthStaging(
                "credential_store_unreadable: opencode.db is not a regular file".to_string(),
            ));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            return Err(AcpError::AuthStaging(
                "credential_store_unreadable: cannot stat opencode.db".to_string(),
            ));
        }
    }
    match fs::metadata(&legacy) {
        Ok(meta) if meta.is_file() => Ok(StoreSource::Legacy(legacy)),
        Ok(_) => Err(AcpError::AuthStaging(
            "credential_store_unreadable: auth.json is not a regular file".to_string(),
        )),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(StoreSource::Missing(legacy)),
        Err(_) => Err(AcpError::AuthStaging(
            "credential_store_unreadable: cannot stat auth.json".to_string(),
        )),
    }
}

fn detect_model_from_config(path: &Path, providers: &[String]) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_OPENCODE_CONFIG_BYTES {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut data = Vec::new();
    file.take(MAX_OPENCODE_CONFIG_BYTES + 1)
        .read_to_end(&mut data)
        .ok()?;
    if data.len() as u64 > MAX_OPENCODE_CONFIG_BYTES {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(&data).ok()?;
    let model = value.get("model")?.as_str()?;
    let model = validate_model_string(model).ok()?;
    if let Some((provider, _)) = model.split_once('/')
        && !providers.iter().any(|candidate| candidate == provider)
    {
        return None;
    }
    Some(model)
}

#[cfg(unix)]
fn private_dir_builder() -> fs::DirBuilder {
    use std::os::unix::fs::DirBuilderExt;
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder
}

#[cfg(not(unix))]
fn private_dir_builder() -> fs::DirBuilder {
    fs::DirBuilder::new()
}

fn create_private_dir(path: &Path) -> Result<(), AcpError> {
    private_dir_builder()
        .create(path)
        .map_err(|_| AcpError::Workspace("failed to create staged HOME directory".to_string()))
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), AcpError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|_| AcpError::Workspace("failed to create staged OpenCode file".to_string()))?;
    use std::io::Write as _;
    file.write_all(bytes)
        .map_err(|_| AcpError::Workspace("failed to write staged OpenCode file".to_string()))?;
    file.sync_all()
        .map_err(|_| AcpError::Workspace("failed to sync staged OpenCode file".to_string()))?;
    Ok(())
}

/// Stage a minimal OpenCode HOME inside an ephemeral workspace directory.
pub fn stage_opencode_home(
    home: &Path,
    auth_store_override: Option<&Path>,
    providers: &[String],
    explicit_model: Option<&str>,
    model_config_override: Option<&Path>,
) -> Result<StagedAuthInfo, AcpError> {
    let providers = validate_provider_slice(providers)
        .map_err(|err| AcpError::AuthStaging(format!("invalid auth providers: {err}")))?;
    if !home.is_dir() {
        return Err(AcpError::Workspace(
            "staged HOME directory is missing".to_string(),
        ));
    }
    let model = match explicit_model {
        Some(raw) => Some(
            validate_model_for_providers(raw, &providers)
                .map_err(|err| AcpError::AuthStaging(format!("invalid model: {err}")))?,
        ),
        None => {
            let config_path = model_config_override
                .map(Path::to_path_buf)
                .or_else(host_config_path);
            config_path
                .as_deref()
                .and_then(|path| detect_model_from_config(path, &providers))
        }
    };
    let store = locate_store(auth_store_override)?;
    let (source, keys) = match store {
        StoreSource::V2Db(path) => ("opencode_v2_db", load_v2_db(&path, &providers)?),
        StoreSource::Legacy(path) => ("legacy_auth_json", load_legacy(&path, &providers)?),
        StoreSource::Missing(path) => {
            let _ = path;
            return Err(AcpError::AuthStaging(
                "credential_store_missing: log in with `opencode auth login`".to_string(),
            ));
        }
    };

    for relative in [
        ".local",
        ".local/share",
        ".local/share/opencode",
        ".config",
        ".config/opencode",
    ] {
        let dir = home.join(relative);
        if !dir.is_dir() {
            create_private_dir(&dir)?;
        }
    }
    let mut auth_object = serde_json::Map::new();
    for (provider, key) in &keys {
        auth_object.insert(
            provider.clone(),
            serde_json::json!({"type": "api", "key": key}),
        );
    }
    let auth_bytes = serde_json::to_vec(&serde_json::Value::Object(auth_object))
        .map_err(|_| AcpError::AuthStaging("failed to serialize staged auth".to_string()))?;
    write_private_file(&home.join(".local/share/opencode/auth.json"), &auth_bytes)?;

    let mut config = serde_json::Map::new();
    config.insert(
        "$schema".to_string(),
        serde_json::json!("https://opencode.ai/config.json"),
    );
    if let Some(model) = &model {
        config.insert("model".to_string(), serde_json::json!(model));
    }
    let config_bytes = serde_json::to_vec(&serde_json::Value::Object(config))
        .map_err(|_| AcpError::AuthStaging("failed to serialize staged config".to_string()))?;
    write_private_file(&home.join(".config/opencode/opencode.json"), &config_bytes)?;
    Ok(StagedAuthInfo {
        source,
        providers,
        model,
    })
}

/// Inspect the credential store read-only for doctor output (never returns keys).
pub fn inspect_credential_store(
    providers: &[String],
    auth_store_override: Option<&Path>,
) -> CredentialStoreInfo {
    let providers = match validate_provider_slice(providers) {
        Ok(providers) => providers,
        Err(err) => {
            return CredentialStoreInfo {
                kind: "invalid_config".to_string(),
                path: None,
                providers_found: Vec::new(),
                oauth_providers: Vec::new(),
                missing_providers: Vec::new(),
                error: Some(err),
            };
        }
    };
    let store = match locate_store(auth_store_override) {
        Ok(store) => store,
        Err(err) => {
            return CredentialStoreInfo {
                kind: "unavailable".to_string(),
                path: None,
                providers_found: Vec::new(),
                oauth_providers: Vec::new(),
                missing_providers: Vec::new(),
                error: Some(credential_store_error_code(&err)),
            };
        }
    };
    match store {
        StoreSource::Missing(path) => CredentialStoreInfo {
            kind: "missing".to_string(),
            path: Some(path.display().to_string()),
            providers_found: Vec::new(),
            oauth_providers: Vec::new(),
            missing_providers: providers,
            error: None,
        },
        StoreSource::V2Db(path) => {
            let path_text = Some(path.display().to_string());
            let conn = match open_credential_db(&path) {
                Ok(conn) => conn,
                Err(_) => {
                    return CredentialStoreInfo {
                        kind: "opencode_v2_db".to_string(),
                        path: path_text,
                        providers_found: Vec::new(),
                        oauth_providers: Vec::new(),
                        missing_providers: providers,
                        error: Some("credential_store_unavailable".to_string()),
                    };
                }
            };
            let mut found = Vec::new();
            let mut oauth = Vec::new();
            let mut missing = Vec::new();
            let mut error = None;
            for provider in &providers {
                match select_v2_credential(&conn, provider) {
                    Ok(None) => missing.push(provider.clone()),
                    Ok(Some(raw)) => match parse_v2_credential_value(provider, &raw, true) {
                        Ok(Some(_)) => found.push(provider.clone()),
                        Ok(None) => {
                            if raw_type_is_oauth(&raw) {
                                oauth.push(provider.clone());
                            } else {
                                found.push(provider.clone());
                            }
                        }
                        Err(err) => {
                            error = Some(credential_store_error_code(&err));
                            missing.push(provider.clone());
                        }
                    },
                    Err(err) => {
                        error = Some(credential_store_error_code(&err));
                        missing.push(provider.clone());
                    }
                }
            }
            CredentialStoreInfo {
                kind: "opencode_v2_db".to_string(),
                path: path_text,
                providers_found: found,
                oauth_providers: oauth,
                missing_providers: missing,
                error,
            }
        }
        StoreSource::Legacy(path) => {
            let path_text = Some(path.display().to_string());
            match read_bounded_file(&path, MAX_OPENCODE_CONFIG_BYTES, "auth.json")
                .and_then(|data| parse_legacy_auth_json(&data, &providers, true))
            {
                Ok((keys, oauth)) => {
                    let found: Vec<String> = providers
                        .iter()
                        .filter(|provider| {
                            keys.contains_key(*provider) || oauth.iter().any(|o| o == *provider)
                        })
                        .filter(|provider| !oauth.iter().any(|o| o == *provider))
                        .cloned()
                        .collect();
                    let missing: Vec<String> = providers
                        .iter()
                        .filter(|provider| {
                            !found.iter().any(|f| f == *provider)
                                && !oauth.iter().any(|o| o == *provider)
                        })
                        .cloned()
                        .collect();
                    CredentialStoreInfo {
                        kind: "legacy_auth_json".to_string(),
                        path: path_text,
                        providers_found: found,
                        oauth_providers: oauth,
                        missing_providers: missing,
                        error: None,
                    }
                }
                Err(err) => CredentialStoreInfo {
                    kind: "legacy_auth_json".to_string(),
                    path: path_text,
                    providers_found: Vec::new(),
                    oauth_providers: Vec::new(),
                    missing_providers: providers,
                    error: Some(credential_store_error_code(&err)),
                },
            }
        }
    }
}

fn credential_store_error_code(err: &AcpError) -> String {
    let text = err.to_string();
    for code in [
        "credential_metadata_unsupported",
        "credential_oauth_unsupported",
        "credential_store_missing",
        "credential_store_unavailable",
    ] {
        if text.contains(code) {
            return code.to_string();
        }
    }
    "credential_store_unreadable".to_string()
}

fn raw_type_is_oauth(raw: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(raw)
        .ok()
        .and_then(|value| {
            value
                .get("type")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
        })
        .as_deref()
        == Some("oauth")
}

fn sanitize_version_output(raw: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(raw);
    let first = text.lines().next().unwrap_or("").trim();
    let cleaned: String = first
        .chars()
        .filter(|ch| ch.is_ascii_graphic() || *ch == ' ')
        .take(80)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

fn run_version_probe(binary: &Path) -> Option<String> {
    let home =
        std::env::temp_dir().join(format!("peergent-ocver-{}", uuid::Uuid::new_v4().simple()));
    private_dir_builder().create(&home).ok()?;
    let cleanup = || {
        let _ = fs::remove_dir_all(&home);
    };
    let mut child = match Command::new(binary)
        .arg("--version")
        .env_clear()
        .env("HOME", &home)
        .env("TMPDIR", &home)
        .env("PATH", "/usr/bin:/bin")
        .current_dir(&home)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(_) => {
            cleanup();
            return None;
        }
    };
    let deadline = Instant::now() + Duration::from_secs(3);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let mut output = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        let _ = stdout.take(4096).read_to_end(&mut output);
    }
    cleanup();
    if !status?.success() {
        return None;
    }
    sanitize_version_output(&output)
}

pub(crate) fn find_opencode_in_path(path_var: &std::ffi::OsStr) -> Option<PathBuf> {
    for dir in std::env::split_paths(path_var) {
        if !dir.is_absolute() {
            continue;
        }
        let candidate = dir.join("opencode");
        let Ok(meta) = fs::metadata(&candidate) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o111 == 0 {
                continue;
            }
        }
        if let Ok(canonical) = fs::canonicalize(&candidate) {
            return Some(canonical);
        }
    }
    None
}

/// Resolve the host `opencode` binary in PATH and safely probe its version in a
/// throwaway HOME (never touches the user's OpenCode database or credentials).
pub fn probe_opencode_binary() -> (Option<String>, Option<String>) {
    let Some(path_var) = std::env::var_os("PATH") else {
        return (None, None);
    };
    let Some(binary) = find_opencode_in_path(&path_var) else {
        return (None, None);
    };
    let version = run_version_probe(&binary);
    (Some(binary.display().to_string()), version)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn providers() -> Vec<String> {
        vec![DEFAULT_AUTH_PROVIDER.to_string()]
    }

    fn write_legacy(path: &Path, entries: serde_json::Value) {
        let parent = path.parent().unwrap();
        fs::create_dir_all(parent).unwrap();
        fs::write(path, serde_json::to_vec(&entries).unwrap()).unwrap();
    }

    fn create_v2_db_schema(path: &Path) -> Connection {
        let parent = path.parent().unwrap();
        fs::create_dir_all(parent).unwrap();
        let conn = Connection::open(path).unwrap();
        conn.execute(
            "CREATE TABLE credential (
                id TEXT PRIMARY KEY,
                integration_id TEXT NOT NULL,
                label TEXT,
                value TEXT NOT NULL,
                active INTEGER,
                time_created INTEGER NOT NULL,
                time_updated INTEGER NOT NULL
            )",
            [],
        )
        .unwrap();
        conn
    }

    fn insert_v2_row(
        conn: &Connection,
        id: &str,
        provider: &str,
        value: &str,
        active: Option<i64>,
        created: i64,
        updated: i64,
    ) {
        conn.execute(
            "INSERT INTO credential (id, integration_id, label, value, active, time_created, time_updated)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![id, provider, format!("label_{id}"), value, active, created, updated],
        )
        .unwrap();
    }

    fn create_v2_db(path: &Path, rows: &[(&str, &str, Option<i64>, i64)]) {
        let conn = create_v2_db_schema(path);
        for (index, (provider, value, active, created)) in rows.iter().enumerate() {
            insert_v2_row(
                &conn,
                &format!("cred_{index}"),
                provider,
                value,
                *active,
                *created,
                *created,
            );
        }
    }

    fn make_workspace_home() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), {
            use std::os::unix::fs::PermissionsExt;
            fs::Permissions::from_mode(0o700)
        })
        .unwrap();
        let home = dir.path().join("home");
        fs::create_dir(&home).unwrap();
        fs::set_permissions(&home, {
            use std::os::unix::fs::PermissionsExt;
            fs::Permissions::from_mode(0o700)
        })
        .unwrap();
        dir
    }

    #[test]
    fn provider_and_model_and_host_parsers_are_strict() {
        assert_eq!(
            parse_auth_providers_env(" opencode-go , openrouter ").unwrap(),
            vec!["opencode-go", "openrouter"]
        );
        for bad in [
            "",
            "   ",
            "opencode-go,",
            ",opencode-go",
            "OpenCode-Go",
            "a b",
            "a/b",
        ] {
            assert!(parse_auth_providers_env(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            validate_model_string(" opencode-go/deepseek-v4.1-flash ").unwrap(),
            "opencode-go/deepseek-v4.1-flash"
        );
        for bad in ["", "a b", "a//b", "/x", "x/", ".x", "x.", &"a".repeat(129)] {
            assert!(validate_model_string(bad).is_err(), "{bad:?}");
        }
        assert!(
            validate_model_for_providers("opencode-go/deepseek-v4.1-flash", &providers()).is_ok()
        );
        assert!(validate_model_for_providers("openrouter/x", &providers()).is_err());
        assert_eq!(
            resolve_allowed_hosts_env(None, &providers()).unwrap(),
            vec!["opencode.ai"]
        );
        assert!(resolve_allowed_hosts_env(None, &["openrouter".to_string()]).is_err());
        assert!(
            resolve_allowed_hosts_env(Some(""), &providers())
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            resolve_allowed_hosts_env(Some("api.example.com"), &["openrouter".to_string()])
                .unwrap(),
            vec!["api.example.com"]
        );
    }

    #[test]
    fn relative_path_entries_are_never_used_for_opencode_probe() {
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("opencode");
        fs::write(&fake, b"#!/bin/sh\necho fake\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
        let absolute = std::ffi::OsString::from(dir.path().as_os_str());
        assert_eq!(
            find_opencode_in_path(&absolute),
            Some(fs::canonicalize(&fake).unwrap())
        );
        let parent = dir.path().parent().unwrap();
        let name = dir.path().file_name().unwrap().to_str().unwrap();
        let relative = format!(".{}/{}", parent.display(), name);
        assert!(find_opencode_in_path(std::ffi::OsStr::new(&relative)).is_none());
        assert!(find_opencode_in_path(std::ffi::OsStr::new(".:/nonexistent")).is_none());
    }

    #[test]
    fn stages_from_v2_sqlite_preferring_it_over_stale_legacy_and_filters_provider() {
        let stored = "SECRET_KEY_MARKER_v2_123456";
        let dir = make_workspace_home();
        let home = dir.path().join("home");
        let store_dir = dir.path().join("store");
        let db = store_dir.join("opencode.db");
        create_v2_db(
            &db,
            &[
                (
                    "opencode-go",
                    &serde_json::json!({"type":"key","key":"NULL_ACTIVE_OLDER_KEY"}).to_string(),
                    None,
                    10,
                ),
                (
                    "openrouter",
                    &serde_json::json!({"type":"key","key":"OTHER_SECRET"}).to_string(),
                    None,
                    20,
                ),
                (
                    "opencode-go",
                    &serde_json::json!({"type":"key","key":stored}).to_string(),
                    Some(1),
                    25,
                ),
                (
                    "opencode-go",
                    &serde_json::json!({"type":"key","key":"INACTIVE_NEWER_KEY"}).to_string(),
                    Some(0),
                    100,
                ),
            ],
        );
        let info = stage_opencode_home(&home, Some(&db), &providers(), None, None).unwrap();
        assert_eq!(info.source, "opencode_v2_db");
        assert_eq!(info.providers, providers());
        assert_eq!(info.model, None);
        let auth_path = home.join(".local/share/opencode/auth.json");
        let auth: serde_json::Value =
            serde_json::from_slice(&fs::read(&auth_path).unwrap()).unwrap();
        assert_eq!(auth.as_object().unwrap().len(), 1);
        assert_eq!(auth["opencode-go"]["type"], "api");
        assert_eq!(auth["opencode-go"]["key"], stored);
        assert!(auth.get("openrouter").is_none());
        let config_path = home.join(".config/opencode/opencode.json");
        let config: serde_json::Value =
            serde_json::from_slice(&fs::read(&config_path).unwrap()).unwrap();
        assert_eq!(config.as_object().unwrap().len(), 1);
        assert_eq!(config["$schema"], "https://opencode.ai/config.json");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&auth_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&config_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(home.join(".local/share/opencode"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        // The diagnostics summary must not expose keys.
        let inspected = inspect_credential_store(&providers(), Some(&db));
        assert_eq!(inspected.kind, "opencode_v2_db");
        assert_eq!(inspected.providers_found, providers());
        assert!(inspected.oauth_providers.is_empty());
        assert!(!format!("{inspected:?}").contains(stored));
    }

    #[test]
    fn stages_legacy_auth_json_only_when_db_not_present_and_rejects_oauth() {
        let stored = "SECRET_KEY_MARKER_legacy_123456";
        let dir = make_workspace_home();
        let home = dir.path().join("home");
        let legacy = dir.path().join("store/auth.json");
        write_legacy(
            &legacy,
            serde_json::json!({"opencode-go":{"type":"api","key":stored}}),
        );
        let info = stage_opencode_home(&home, Some(&legacy), &providers(), None, None).unwrap();
        assert_eq!(info.source, "legacy_auth_json");
        assert!(
            fs::read_to_string(home.join(".local/share/opencode/auth.json"))
                .unwrap()
                .contains(stored)
        );

        let dir = make_workspace_home();
        let home = dir.path().join("home");
        let oauth = dir.path().join("store/auth.json");
        write_legacy(
            &oauth,
            serde_json::json!({"opencode-go":{"type":"oauth","access":"SECRET_OAUTH"}}),
        );
        let err = stage_opencode_home(&home, Some(&oauth), &providers(), None, None).unwrap_err();
        assert_eq!(err.code(), "auth_staging");
        assert!(err.to_string().contains("credential_oauth_unsupported"));
        assert!(!err.to_string().contains("SECRET_OAUTH"));

        let dir = make_workspace_home();
        let home = dir.path().join("home");
        let db = dir.path().join("store/opencode.db");
        create_v2_db(
            &db,
            &[(
                "opencode-go",
                &serde_json::json!({"type":"oauth","access":"SECRET_OAUTH"}).to_string(),
                None,
                1,
            )],
        );
        let err = stage_opencode_home(&home, Some(&db), &providers(), None, None).unwrap_err();
        assert!(err.to_string().contains("credential_oauth_unsupported"));
        assert!(!err.to_string().contains("SECRET_OAUTH"));
        let inspected = inspect_credential_store(&providers(), Some(&db));
        assert_eq!(inspected.oauth_providers, providers());

        let dir = make_workspace_home();
        let home = dir.path().join("home");
        let metadata_legacy = dir.path().join("store/auth.json");
        write_legacy(
            &metadata_legacy,
            serde_json::json!({
                "opencode-go": {"type": "api", "key": "SECRET_METADATA_LEGACY", "metadata": {"region": "us"}}
            }),
        );
        let err = stage_opencode_home(&home, Some(&metadata_legacy), &providers(), None, None)
            .unwrap_err();
        assert!(err.to_string().contains("credential_metadata_unsupported"));
        assert!(!err.to_string().contains("SECRET_METADATA_LEGACY"));
        let inspected = inspect_credential_store(&providers(), Some(&metadata_legacy));
        assert_eq!(
            inspected.error.as_deref(),
            Some("credential_metadata_unsupported")
        );
        assert!(
            inspected
                .missing_providers
                .contains(&"opencode-go".to_string())
        );
    }

    #[test]
    fn missing_corrupt_and_oversized_stores_fail_closed_without_secrets() {
        let dir = make_workspace_home();
        let home = dir.path().join("home");
        let missing = dir.path().join("nope/opencode.db");
        let err = stage_opencode_home(&home, Some(&missing), &providers(), None, None).unwrap_err();
        assert!(err.to_string().contains("credential_store_missing"));

        let dir = make_workspace_home();
        let home = dir.path().join("home");
        let bad = dir.path().join("store/auth.json");
        fs::create_dir_all(bad.parent().unwrap()).unwrap();
        fs::write(&bad, b"not-json").unwrap();
        let err = stage_opencode_home(&home, Some(&bad), &providers(), None, None).unwrap_err();
        assert!(err.to_string().contains("not valid JSON"));

        let dir = make_workspace_home();
        let home = dir.path().join("home");
        let huge = dir.path().join("store/auth.json");
        fs::create_dir_all(huge.parent().unwrap()).unwrap();
        fs::write(&huge, vec![b'a'; (MAX_OPENCODE_CONFIG_BYTES + 1) as usize]).unwrap();
        let err = stage_opencode_home(&home, Some(&huge), &providers(), None, None).unwrap_err();
        assert!(err.to_string().contains("size"));

        let dir = make_workspace_home();
        let home = dir.path().join("home");
        let oversized_db = dir.path().join("store/opencode.db");
        let payload = format!(
            "{{\"type\":\"key\",\"key\":\"SECRET_OVERSIZED_V2\",\"pad\":\"{}\"}}",
            "a".repeat(MAX_CREDENTIAL_JSON_BYTES)
        );
        create_v2_db(&oversized_db, &[("opencode-go", &payload, Some(1), 1)]);
        let err =
            stage_opencode_home(&home, Some(&oversized_db), &providers(), None, None).unwrap_err();
        assert!(err.to_string().contains("exceeds size limit"), "{err}");
        assert!(!err.to_string().contains("SECRET_OVERSIZED_V2"));
    }

    #[test]
    fn v2_selection_matches_opencode_active_created_id_ordering() {
        let dir = make_workspace_home();
        let db = dir.path().join("store/opencode.db");
        let conn = create_v2_db_schema(&db);
        // active=0 sorts above NULL even when the NULL row is newer.
        insert_v2_row(
            &conn,
            "zero_old",
            "zero_provider",
            r#"{"type":"key","key":"ZERO_KEY"}"#,
            Some(0),
            10,
            999,
        );
        insert_v2_row(
            &conn,
            "null_newer",
            "zero_provider",
            r#"{"type":"key","key":"NULL_KEY"}"#,
            None,
            100,
            100,
        );
        // time_created (not time_updated) breaks the active tie.
        insert_v2_row(
            &conn,
            "created_old",
            "created_provider",
            r#"{"type":"key","key":"OLD_CREATED_KEY"}"#,
            Some(1),
            10,
            999,
        );
        insert_v2_row(
            &conn,
            "created_new",
            "created_provider",
            r#"{"type":"key","key":"NEW_CREATED_KEY"}"#,
            Some(1),
            20,
            1,
        );
        // id DESC breaks the remaining tie.
        insert_v2_row(
            &conn,
            "id_a",
            "id_provider",
            r#"{"type":"key","key":"ID_A_KEY"}"#,
            Some(1),
            10,
            10,
        );
        insert_v2_row(
            &conn,
            "id_b",
            "id_provider",
            r#"{"type":"key","key":"ID_B_KEY"}"#,
            Some(1),
            10,
            10,
        );
        let selected = |provider: &str| {
            let raw = select_v2_credential(&conn, provider).unwrap().unwrap();
            let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
            value["key"].as_str().unwrap().to_string()
        };
        assert_eq!(selected("zero_provider"), "ZERO_KEY");
        assert_eq!(selected("created_provider"), "NEW_CREATED_KEY");
        assert_eq!(selected("id_provider"), "ID_B_KEY");
    }

    #[test]
    fn model_auto_detection_is_bounded_strict_json_and_provider_checked() {
        let dir = make_workspace_home();
        let home = dir.path().join("home");
        let store = dir.path().join("store/auth.json");
        write_legacy(
            &store,
            serde_json::json!({"opencode-go":{"type":"key","key":"SECRET"}}),
        );
        let config = dir.path().join("opencode.json");
        fs::write(
            &config,
            br#"{"model":"opencode-go/deepseek-v4.1-flash","plugin":["evil"]}"#,
        )
        .unwrap();
        let info =
            stage_opencode_home(&home, Some(&store), &providers(), None, Some(&config)).unwrap();
        assert_eq!(
            info.model.as_deref(),
            Some("opencode-go/deepseek-v4.1-flash")
        );
        let generated: serde_json::Value =
            serde_json::from_slice(&fs::read(home.join(".config/opencode/opencode.json")).unwrap())
                .unwrap();
        assert_eq!(generated["model"], "opencode-go/deepseek-v4.1-flash");
        assert!(generated.get("plugin").is_none());

        // Wrong provider model is ignored for auto-detection.
        let wrong = dir.path().join("wrong.json");
        fs::write(&wrong, br#"{"model":"openrouter/other"}"#).unwrap();
        let dir2 = make_workspace_home();
        let home2 = dir2.path().join("home");
        let info =
            stage_opencode_home(&home2, Some(&store), &providers(), None, Some(&wrong)).unwrap();
        assert_eq!(info.model, None);

        // Explicit model with wrong provider is rejected before staging.
        let dir3 = make_workspace_home();
        let home3 = dir3.path().join("home");
        let err = stage_opencode_home(
            &home3,
            Some(&store),
            &providers(),
            Some("openrouter/other"),
            None,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("not in the configured auth providers")
        );
    }

    #[test]
    fn locked_and_metadata_v2_credentials_fail_closed() {
        let dir = make_workspace_home();
        let home = dir.path().join("home");
        let db = dir.path().join("store/opencode.db");
        create_v2_db(
            &db,
            &[(
                "opencode-go",
                &serde_json::json!({"type":"key","key":"SECRET"}).to_string(),
                Some(1),
                1,
            )],
        );
        let locker = Connection::open(&db).unwrap();
        locker
            .execute_batch("PRAGMA locking_mode=EXCLUSIVE; BEGIN EXCLUSIVE;")
            .unwrap();
        let err = stage_opencode_home(&home, Some(&db), &providers(), None, None).unwrap_err();
        assert_eq!(err.code(), "auth_staging");
        assert!(!err.to_string().contains("SECRET"));
        let _ = locker.execute_batch("ROLLBACK;");

        let dir = make_workspace_home();
        let home = dir.path().join("home");
        let meta_db = dir.path().join("store/opencode.db");
        create_v2_db(
            &meta_db,
            &[(
                "opencode-go",
                &serde_json::json!({"type":"key","key":"SECRET","metadata":{"region":"us"}})
                    .to_string(),
                Some(1),
                1,
            )],
        );
        let err = stage_opencode_home(&home, Some(&meta_db), &providers(), None, None).unwrap_err();
        assert!(err.to_string().contains("credential_metadata_unsupported"));
        assert!(!err.to_string().contains("SECRET"));
        let inspected = inspect_credential_store(&providers(), Some(&meta_db));
        assert_eq!(
            inspected.error.as_deref(),
            Some("credential_metadata_unsupported")
        );
        assert!(
            inspected
                .missing_providers
                .contains(&"opencode-go".to_string())
        );
        assert!(!format!("{inspected:?}").contains("SECRET"));
    }
}
