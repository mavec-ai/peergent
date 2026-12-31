//! Human CLI for the connector credential vault, catalog, and typed action grants.

use std::path::{Path, PathBuf};

use clap::Subcommand;
use peergent::ConnectorGrantPreviewView;
use peergent_connector::{
    CALENDAR_CALDAV_KIND, CALENDAR_HTTP_KIND, ConnectorErrorCode, ConnectorSwitchState,
    StopExclusive, connector_presence_configured, default_passphrase_path, link_account,
    link_blocked, read_catalog, read_passphrase_file, read_switch_state, revoke_account,
    sync_catalog, validate_calendar_secret, vault_path,
};
use peergent_core::{
    CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ, MAX_CONNECTOR_GRANT_USES, MIN_CONNECTOR_GRANT_USES,
    is_valid_account_handle, is_valid_grant_id,
};

const MIN_GRANT_WINDOW_HOURS: u64 = 1;
const MAX_GRANT_WINDOW_HOURS: u64 = 744;
const MIN_GRANT_EXPIRES_HOURS: u64 = 1;
const MAX_GRANT_EXPIRES_HOURS: u64 = 168;
use serde::Serialize;
use zeroize::Zeroizing;

use crate::{
    CliError, CliResult, confirm_human_line, escape_card_text, format_utc_ms, now_ms, require_tty,
    sanitize_card_text,
};

#[derive(Subcommand)]
pub enum ConnectorsCommands {
    /// List connector accounts from the metadata catalog (read-only)
    Accounts {
        #[arg(long)]
        json: bool,
    },
    /// Rebuild the metadata catalog from the encrypted vault (human-only)
    Sync,
    /// Link an encrypted connector account (human-only)
    Link {
        #[arg(long)]
        kind: String,
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        label: String,
        #[arg(long)]
        secret_file: PathBuf,
    },
    /// Remove a connector account and revoke its grants (human-only)
    RevokeAccount { account_handle: String },
    /// Preview or create a bounded connector action grant (human-only)
    Grant {
        #[arg(long)]
        peer: String,
        #[arg(long)]
        account: String,
        #[arg(long)]
        action: String,
        #[arg(long, default_value_t = 24)]
        max_window_hours: u64,
        #[arg(long, default_value_t = 24)]
        expires_in_hours: u64,
        #[arg(long, default_value_t = 5)]
        max_uses: u32,
        #[arg(long)]
        dry_run: bool,
    },
    /// List connector action grants (read-only)
    Grants {
        #[arg(long)]
        peer: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Revoke a connector action grant (human-only)
    RevokeGrant { grant_id: String },
    /// Explicitly spawn the connector worker and verify vault unlock
    Check {
        #[arg(long)]
        json: bool,
    },
    /// Emergency-stop all connector actions and permanently revoke all active grants (human-only)
    #[command(visible_alias = "emergency-stop")]
    Disable,
    /// Re-enable connector actions after an emergency stop (human-only; grants are not restored)
    #[command(visible_alias = "resume")]
    Enable,
}

pub(crate) struct ConnectorEnv {
    pub passphrase_file: PathBuf,
    pub timeout_secs: u64,
    pub env_override: bool,
}

pub(crate) fn resolve_connector_env(data_dir: &Path) -> CliResult<ConnectorEnv> {
    let override_raw = match std::env::var_os("PEERGENT_CONNECTOR_PASSPHRASE_FILE") {
        None => None,
        Some(raw) => {
            let text = raw.into_string().map_err(|_| {
                CliError("PEERGENT_CONNECTOR_PASSPHRASE_FILE is not valid UTF-8".to_string())
            })?;
            if text.is_empty() {
                return Err(Box::new(CliError(
                    "PEERGENT_CONNECTOR_PASSPHRASE_FILE must be a non-empty absolute path"
                        .to_string(),
                )));
            }
            let path = PathBuf::from(&text);
            if !path.is_absolute() {
                return Err(Box::new(CliError(
                    "PEERGENT_CONNECTOR_PASSPHRASE_FILE must be an absolute path".to_string(),
                )));
            }
            Some(path)
        }
    };
    let timeout_secs = match std::env::var_os("PEERGENT_CONNECTOR_TIMEOUT_SECS") {
        None => peergent_connector::DEFAULT_CLIENT_TIMEOUT.as_secs(),
        Some(raw) => {
            let text = raw.into_string().map_err(|_| {
                CliError("PEERGENT_CONNECTOR_TIMEOUT_SECS is not valid UTF-8".to_string())
            })?;
            if text.is_empty() {
                peergent_connector::DEFAULT_CLIENT_TIMEOUT.as_secs()
            } else {
                let secs: u64 = text.trim().parse().map_err(|_| {
                    CliError("PEERGENT_CONNECTOR_TIMEOUT_SECS must be an integer".to_string())
                })?;
                if !(peergent_connector::MIN_CLIENT_TIMEOUT_SECS
                    ..=peergent_connector::MAX_CLIENT_TIMEOUT_SECS)
                    .contains(&secs)
                {
                    return Err(Box::new(CliError(format!(
                        "PEERGENT_CONNECTOR_TIMEOUT_SECS must be between {} and {}",
                        peergent_connector::MIN_CLIENT_TIMEOUT_SECS,
                        peergent_connector::MAX_CLIENT_TIMEOUT_SECS
                    ))));
                }
                secs
            }
        }
    };
    Ok(ConnectorEnv {
        passphrase_file: override_raw
            .clone()
            .unwrap_or_else(|| default_passphrase_path(data_dir)),
        timeout_secs,
        env_override: override_raw.is_some(),
    })
}

pub(crate) fn build_connector_runtime(
    data_dir: &Path,
) -> CliResult<std::sync::Arc<peergent::ConnectorRuntime>> {
    let env = resolve_connector_env(data_dir)?;
    let executable = std::env::current_exe().map_err(|_| {
        CliError("failed to resolve current executable for the connector worker".to_string())
    })?;
    let config = peergent_connector::WorkerCalendarConfig::for_data_dir(
        data_dir,
        executable,
        env.passphrase_file.clone(),
        env.timeout_secs,
    );
    let client = std::sync::Arc::new(peergent_connector::WorkerCalendar::new(config));
    Ok(std::sync::Arc::new(
        peergent::ConnectorRuntime::new(client, vault_path(data_dir), env.passphrase_file)
            .with_force_configured(env.env_override),
    ))
}

fn stop_cli_error() -> Box<dyn std::error::Error> {
    Box::new(CliError(
        "action_unavailable: connector action is unavailable".to_string(),
    ))
}

fn best_effort_connector_presence(dir: &Path) -> peergent::ConnectorPresence {
    match resolve_connector_env(dir) {
        Ok(env) => peergent::ConnectorPresence {
            vault_path: vault_path(dir),
            passphrase_file: env.passphrase_file,
            force_configured: env.env_override,
        },
        Err(_) => peergent::ConnectorPresence {
            vault_path: vault_path(dir),
            passphrase_file: default_passphrase_path(dir),
            force_configured: false,
        },
    }
}

fn open_host_daemon_with_presence(dir: &Path, no_iroh: bool) -> CliResult<peergent::Daemon> {
    crate::open_host_daemon_with_presence(dir, no_iroh, Some(best_effort_connector_presence(dir)))
}

fn effective_connector_policy(
    dir: &Path,
) -> (ConnectorSwitchState, bool, bool, bool, &'static str) {
    let presence = best_effort_connector_presence(dir);
    let configured = connector_presence_configured(
        &presence.vault_path,
        &presence.passphrase_file,
        presence.force_configured,
    );
    let state = read_switch_state(&presence.vault_path);
    let blocked = state.is_blocked(configured);
    let mode = if blocked {
        "disabled"
    } else if configured {
        "vault_worker"
    } else {
        "off"
    };
    let enabled = mode == "vault_worker" && state.is_enabled();
    (state, configured, blocked, enabled, mode)
}

fn connector_err(err: peergent_connector::ConnectorError) -> Box<dyn std::error::Error> {
    Box::new(CliError(format!("{}: {}", err.code_str(), err.message())))
}

fn connector_daemon_err(err: peergent::DaemonError) -> Box<dyn std::error::Error> {
    use peergent::DaemonError as E;
    let text = match &err {
        E::ConnectorValidation(v) => format!("{}: {}", v.code(), v),
        E::ConnectorGrantNotFound(id) => format!("connector_grant_not_found: {id}"),
        E::ConnectorGrantStale => {
            "connector_grant_stale: refresh the preview and confirm again".to_string()
        }
        E::ConnectorAccountNotFound => "account_not_found: connector account not found".to_string(),
        E::ConnectorCapabilityNotGranted => {
            "capability_not_granted: relationship does not grant calendar.freebusy.read".to_string()
        }
        E::ConnectorGrantLimit(which) => format!("connector_grant_limit: {which}"),
        E::ConnectorCatalog(state) => {
            format!("catalog_{state}: rebuild with `peergent connectors sync`")
        }
        E::ConnectorVaultMissing => {
            "connector_unavailable: connector vault is not configured".to_string()
        }
        E::ConnectorUnavailable("action_unavailable") => {
            "action_unavailable: connector action is unavailable".to_string()
        }
        E::ConnectorUnavailable(code) => format!("connector_unavailable: {code}"),
        E::ConnectorRollbackFailed => "connector_rollback_failed: connector grant rollback/audit incomplete; run `peergent connectors grants` to identify the account, then `peergent connectors revoke-account <handle>` or `peergent connectors disable` to retry cleanup".to_string(),
        E::RelationshipNotFound(peer) => format!("relationship_not_found: {peer}"),
        E::RelationshipNotActive => "relationship_inactive".to_string(),
        _ => err.to_string(),
    };
    Box::new(CliError(text))
}

pub(crate) async fn run_connectors_command(
    dir: &Path,
    no_iroh: bool,
    command: ConnectorsCommands,
) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        ConnectorsCommands::Accounts { json } => run_accounts(dir, json),
        ConnectorsCommands::Sync => run_sync(dir, no_iroh),
        ConnectorsCommands::Link {
            kind,
            endpoint,
            label,
            secret_file,
        } => run_link(dir, no_iroh, &kind, &endpoint, &label, &secret_file),
        ConnectorsCommands::RevokeAccount { account_handle } => {
            run_revoke_account(dir, no_iroh, &account_handle)
        }
        ConnectorsCommands::Grant {
            peer,
            account,
            action,
            max_window_hours,
            expires_in_hours,
            max_uses,
            dry_run,
        } => run_grant(
            dir,
            no_iroh,
            &peer,
            &account,
            &action,
            max_window_hours,
            expires_in_hours,
            max_uses,
            dry_run,
        ),
        ConnectorsCommands::Grants { peer, json } => {
            run_grants(dir, no_iroh, peer.as_deref(), json)
        }
        ConnectorsCommands::RevokeGrant { grant_id } => run_revoke_grant(dir, no_iroh, &grant_id),
        ConnectorsCommands::Check { json } => run_check(dir, no_iroh, json),
        ConnectorsCommands::Disable => run_disable(dir, no_iroh),
        ConnectorsCommands::Enable => run_enable(dir, no_iroh),
    }
}

#[derive(Serialize)]
struct AccountJson<'a> {
    account_handle: &'a str,
    kind: &'a str,
    label: &'a str,
    endpoint_host: &'a str,
    scopes: &'a [String],
    created_at_ms: u64,
}

fn read_cli_passphrase(path: &Path) -> CliResult<Zeroizing<String>> {
    let pass = read_passphrase_file(path).map_err(connector_err)?;
    if let Ok(env_pass) = std::env::var("PEERGENT_PASSPHRASE")
        && !env_pass.is_empty()
        && env_pass == *pass
    {
        return Err(Box::new(CliError(
            "connector passphrase file must not equal PEERGENT_PASSPHRASE".to_string(),
        )));
    }
    Ok(pass)
}

fn read_secret_file(path: &Path) -> CliResult<Zeroizing<String>> {
    #[cfg(not(unix))]
    {
        let _ = path;
        return Err(Box::new(CliError(
            "connector secret files are only supported on Unix hosts".to_string(),
        )));
    }
    #[cfg(unix)]
    {
        use std::io::Read as _;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let flags = (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32;
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .open(path)
            .map_err(|_| CliError("secret file is missing or unreadable".to_string()))?;
        let meta = file
            .metadata()
            .map_err(|_| CliError("secret file is unreadable".to_string()))?;
        if !meta.file_type().is_file()
            || meta.uid() != rustix::process::getuid().as_raw()
            || meta.mode() & 0o077 != 0
        {
            return Err(Box::new(CliError(
                "secret file must be a regular owner-only (0600) file".to_string(),
            )));
        }
        let mut bytes = Zeroizing::new(Vec::new());
        (&mut file)
            .take(4099)
            .read_to_end(&mut bytes)
            .map_err(|_| CliError("secret file is unreadable".to_string()))?;
        // Allow one trailing CRLF/LF after a 4096-byte secret.
        if bytes.len() > 4098 {
            return Err(Box::new(CliError(
                "invalid_secret: secret file must be at most 4096 bytes".to_string(),
            )));
        }
        if bytes.ends_with(b"\r\n") {
            let len = bytes.len() - 2;
            bytes.truncate(len);
        } else if bytes.ends_with(b"\n") {
            let len = bytes.len() - 1;
            bytes.truncate(len);
        }
        if bytes.is_empty() || bytes.len() > 4096 {
            return Err(Box::new(CliError(
                "invalid_secret: secret file must be 1..=4096 bytes".to_string(),
            )));
        }
        let secret = std::str::from_utf8(&bytes)
            .map_err(|_| {
                CliError("invalid_secret: secret file must contain visible ASCII".to_string())
            })?
            .to_string();
        peergent_core::validate_connector_secret(&secret)
            .map_err(|err| CliError(format!("{}: {err}", err.code())))?;
        Ok(Zeroizing::new(secret))
    }
}

fn run_accounts(dir: &Path, json: bool) -> Result<(), Box<dyn std::error::Error>> {
    resolve_connector_env(dir)?;
    let vault = vault_path(dir);
    let accounts = read_catalog(&vault).map_err(|err| match err.code() {
        ConnectorErrorCode::CatalogMissing
        | ConnectorErrorCode::CatalogStale
        | ConnectorErrorCode::CatalogCorrupt => Box::new(CliError(format!(
            "{}: {}; run `peergent connectors sync` to rebuild the catalog",
            err.code_str(),
            err.message()
        ))) as Box<dyn std::error::Error>,
        _ => connector_err(err),
    })?;
    if json {
        let values: Vec<AccountJson<'_>> = accounts
            .iter()
            .map(|account| AccountJson {
                account_handle: &account.account_handle,
                kind: &account.kind,
                label: &account.label,
                endpoint_host: &account.endpoint_host,
                scopes: &account.scopes,
                created_at_ms: account.created_at_ms,
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&values)?);
    } else if accounts.is_empty() {
        println!("No connector accounts linked.");
    } else {
        for account in &accounts {
            println!("Connector account {}", account.account_handle);
            println!("  Kind: {}", account.kind);
            println!("  Label: {}", escape_card_text(&account.label));
            println!("  Host: {}", account.endpoint_host);
            println!("  Scopes: {}", account.scopes.join(", "));
            println!("  Linked: {}", format_utc_ms(account.created_at_ms));
            println!();
        }
    }
    Ok(())
}

fn run_sync(dir: &Path, no_iroh: bool) -> Result<(), Box<dyn std::error::Error>> {
    require_tty("connectors sync (human-only credential vault)")?;
    let env = resolve_connector_env(dir)?;
    let pass = read_cli_passphrase(&env.passphrase_file)?;
    let vault = vault_path(dir);
    let accounts = sync_catalog(&vault, &pass).map_err(connector_err)?;
    // Reconcile metadata-only link audit events for catalog accounts (e.g.
    // retry after link succeeded but daemon audit failed).
    let daemon = crate::open_daemon(dir, no_iroh).map_err(|err| {
        CliError(format!(
            "catalog rebuilt, but the daemon could not be opened for link-audit reconciliation: {err}; rerun `peergent connectors sync`"
        ))
    })?;
    let audit_entries = daemon.audit_events().map_err(|err| {
        CliError(format!(
            "catalog rebuilt, but link-audit reconciliation failed: {err}; rerun `peergent connectors sync`"
        ))
    })?;
    let mut audited = std::collections::HashSet::new();
    for entry in audit_entries {
        if entry.event != "connector_account_linked" {
            continue;
        }
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&entry.detail_json)
            && let Some(handle) = value.get("account_handle").and_then(|v| v.as_str())
        {
            audited.insert(handle.to_string());
        }
    }
    for account in &accounts {
        if audited.contains(&account.account_handle) {
            continue;
        }
        daemon
            .audit_connector_account_linked(
                &account.account_handle,
                &account.kind,
                &account.scopes,
                &account.endpoint_host,
                now_ms(),
            )
            .map_err(|err| {
                CliError(format!(
                    "catalog rebuilt, but link-audit reconciliation failed for {} ({err}); rerun `peergent connectors sync`",
                    account.account_handle
                ))
            })?;
    }
    let values: Vec<AccountJson<'_>> = accounts
        .iter()
        .map(|account| AccountJson {
            account_handle: &account.account_handle,
            kind: &account.kind,
            label: &account.label,
            endpoint_host: &account.endpoint_host,
            scopes: &account.scopes,
            created_at_ms: account.created_at_ms,
        })
        .collect();
    println!("{}", serde_json::to_string_pretty(&values)?);
    Ok(())
}

fn normalize_kind(raw: &str) -> Result<&'static str, Box<dyn std::error::Error>> {
    match raw {
        "calendar-http" => Ok(CALENDAR_HTTP_KIND),
        "calendar-caldav" => Ok(CALENDAR_CALDAV_KIND),
        _ => Err(Box::new(CliError(format!(
            "invalid_action: unsupported connector kind '{raw}' (supported: calendar-http, calendar-caldav)"
        )))),
    }
}

fn map_link_error(
    fresh_link: bool,
    err: peergent_connector::ConnectorError,
) -> Box<dyn std::error::Error> {
    if fresh_link {
        return Box::new(CliError(format!(
            "fresh link failed after capturing pre-sealed vault/state ({}); inspect `peergent connectors accounts` and run `peergent connectors sync` before retrying (a retry can append a duplicate account); if the switch remains uninitialized/blocked, run `peergent connectors enable`",
            err.code_str()
        )));
    }
    connector_err(err)
}

fn run_link(
    dir: &Path,
    no_iroh: bool,
    kind: &str,
    endpoint: &str,
    label: &str,
    secret_file: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let kind = normalize_kind(kind)?;
    peergent_core::validate_connector_label(label)
        .map_err(|err| CliError(err.code().to_string()))?;
    peergent_connector::validate_endpoint_url(endpoint).map_err(connector_err)?;
    // Secret file shape/contents and per-kind validation run before env,
    // passphrase, and TTY handling; decrypting an existing vault happens later.
    let secret = read_secret_file(secret_file)?;
    validate_calendar_secret(kind, &secret).map_err(|_| {
        if kind == CALENDAR_CALDAV_KIND {
            Box::new(CliError(
                "invalid_secret: connector secret must be username:password".to_string(),
            )) as Box<dyn std::error::Error>
        } else {
            Box::new(CliError(
                "invalid_secret: invalid connector secret".to_string(),
            )) as Box<dyn std::error::Error>
        }
    })?;
    let vault_precheck = vault_path(dir);
    let state = read_switch_state(&vault_precheck);
    if link_blocked(&vault_precheck, &state) {
        return Err(stop_cli_error());
    }
    let fresh_link = matches!(state, ConnectorSwitchState::Uninitialized)
        && std::fs::symlink_metadata(&vault_precheck)
            .is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound);
    let env = resolve_connector_env(dir)?;
    let pass = read_cli_passphrase(&env.passphrase_file)?;
    require_tty("connectors link (human-only credential vault)")?;
    let vault = vault_path(dir);
    if vault.exists() {
        let _ = peergent_connector::list_accounts(&vault, &pass).map_err(connector_err)?;
    }
    let label_trimmed = label.trim();
    println!("Link connector account");
    println!("  Kind: {kind}");
    println!("  Label: {}", escape_card_text(label_trimmed));
    println!("  Endpoint: {}", escape_card_text(endpoint));
    println!("  Scopes: {CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ}");
    if kind == CALENDAR_CALDAV_KIND {
        println!(
            "  Credentials: --secret-file (owner-only 0600) contains visible ASCII username:password; it is sealed in the vault and never shown to agents or the model."
        );
        println!(
            "  Provider note: CalDAV uses a reusable Basic app password (use a dedicated app password where supported). Local account revocation does NOT revoke provider-side access; revoke or rotate the app password at your provider manually."
        );
        println!(
            "  Scope note: this build supports CalDAV free-busy REPORT only (no discovery, redirects, ICS, or OAuth); Google CalDAV free-busy is unsupported and live providers were not tested (local fake server only)."
        );
    }
    println!(
        "  WARNING: the secret is encrypted in the connector vault and injected only by the privileged worker; it is never shown to agents or the model."
    );
    println!(
        "  Linking alone grants no access: run `peergent connectors grant` to authorize a relationship."
    );
    confirm_human_line("Link this connector account")?;
    let now = now_ms();
    let meta = match link_account(&vault, &pass, kind, label_trimmed, endpoint, &secret, now) {
        Ok(meta) => meta,
        Err(err) => {
            if fresh_link {
                return Err(map_link_error(true, err));
            }
            return Err(map_link_error(false, err));
        }
    };
    drop(secret);
    match crate::open_daemon(dir, no_iroh) {
        Ok(daemon) => {
            if let Err(err) = daemon.audit_connector_account_linked(
                &meta.account_handle,
                &meta.kind,
                &meta.scopes,
                &meta.endpoint_host,
                now_ms(),
            ) {
                return Err(Box::new(CliError(format!(
                    "account {} is linked in the vault, but audit failed ({err}); run `peergent connectors sync` to reconcile the link audit (do not re-link)",
                    meta.account_handle
                ))));
            }
        }
        Err(err) => {
            return Err(Box::new(CliError(format!(
                "account {} is linked in the vault, but the daemon could not be opened for audit: {err}; run `peergent connectors sync` to reconcile the link audit",
                meta.account_handle
            ))));
        }
    }
    let value = AccountJson {
        account_handle: &meta.account_handle,
        kind: &meta.kind,
        label: &meta.label,
        endpoint_host: &meta.endpoint_host,
        scopes: &meta.scopes,
        created_at_ms: meta.created_at_ms,
    };
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}

fn run_revoke_account(
    dir: &Path,
    no_iroh: bool,
    account_handle: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    if !is_valid_account_handle(account_handle) {
        return Err(Box::new(CliError(
            "invalid_account_handle: account handle must be acct_ followed by 32 lowercase hex characters"
                .to_string(),
        )));
    }
    require_tty("connectors revoke-account (human-only credential vault)")?;
    let vault = vault_path(dir);
    // Best-effort metadata only: connector env/vault/passphrase errors never
    // fail before confirmation or host-daemon grant revocation.
    let metadata = (|| -> Option<(Zeroizing<String>, Option<peergent_connector::AccountMetadata>)> {
        let env = resolve_connector_env(dir).ok()?;
        if !vault.exists() {
            return Some((Zeroizing::new(String::new()), None));
        }
        let pass = read_cli_passphrase(&env.passphrase_file).ok()?;
        let accounts = peergent_connector::list_accounts(&vault, &pass).ok()?;
        let account = accounts
            .into_iter()
            .find(|account| account.account_handle == account_handle);
        Some((pass, account))
    })();
    println!("Revoke connector account {account_handle}");
    match &metadata {
        Some((_, Some(account))) => {
            println!("  Kind: {}", account.kind);
            println!("  Label: {}", escape_card_text(&account.label));
            println!("  Host: {}", account.endpoint_host);
        }
        Some((_, None)) => println!("  Not present in the vault (already removed)."),
        None => println!("  Metadata unavailable (connector env/passphrase/vault unreadable)."),
    }
    println!("  WARNING: revoking this account also revokes every action grant for it.");
    println!("  This operation is idempotent.");
    confirm_human_line("Revoke this connector account")?;
    let now = now_ms();
    let daemon = match crate::open_host_daemon(dir, no_iroh) {
        Ok(daemon) => daemon,
        Err(err) => {
            // Host daemon unavailable: still attempt vault secret removal if
            // connector env/passphrase is readable.
            let removed = attempt_vault_account_removal(dir, &vault, account_handle);
            return Err(Box::new(CliError(format!(
                "connector secret was {}removed, but the host daemon could not be opened to revoke grants/audit ({err}); rerun `peergent connectors revoke-account {account_handle}`",
                match removed {
                    Ok(true) => "",
                    Ok(false) => "not ",
                    Err(_) => "possibly ",
                }
            ))));
        }
    };
    let mut total_revoked = 0usize;
    let mut partial_errors: Vec<String> = Vec::new();
    // 1. Grant-first: revoke DB grants before touching the vault secret.
    match daemon.revoke_connector_grants_for_account(account_handle, now) {
        Ok(ids) => total_revoked += ids.len(),
        Err(err) => partial_errors.push(format!("first grant revocation failed: {err}")),
    }
    // 2. Attempt vault removal (lazy env/passphrase resolution).
    let removed = if vault.exists() {
        match attempt_vault_account_removal(dir, &vault, account_handle) {
            Ok(removed) => removed,
            Err(err) => {
                partial_errors.push(format!("vault secret removal failed: {err}"));
                false
            }
        }
    } else {
        false
    };
    // 3. Always run a second audited account revoke pass after the vault-removal
    // attempt (success or failure) to catch grants committed around removal.
    match daemon.revoke_connector_grants_for_account(account_handle, now_ms()) {
        Ok(ids) => total_revoked += ids.len(),
        Err(err) => partial_errors.push(format!("second grant revocation failed: {err}")),
    }
    if !partial_errors.is_empty() {
        return Err(Box::new(CliError(format!(
            "connector account revocation partial: {total_revoked} grant(s) revoked; secret was {}removed; {}; rerun `peergent connectors revoke-account {account_handle}` (idempotent)",
            if removed { "" } else { "not " },
            partial_errors.join("; ")
        ))));
    }
    if let Err(err) =
        daemon.audit_connector_account_revoked(account_handle, total_revoked, now_ms())
    {
        return Err(Box::new(CliError(format!(
            "connector account was {}removed and {total_revoked} grant(s) revoked, but audit failed ({err}); rerun to retry audit",
            if removed { "" } else { "already " }
        ))));
    }
    let value = serde_json::json!({
        "revoked": removed,
        "already_revoked": !removed,
        "account_handle": account_handle,
        "grants_revoked": total_revoked,
    });
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}

fn attempt_vault_account_removal(
    dir: &Path,
    vault: &Path,
    account_handle: &str,
) -> Result<bool, Box<dyn std::error::Error>> {
    if !vault.exists() {
        return Ok(false);
    }
    let env = resolve_connector_env(dir)?;
    let pass = read_cli_passphrase(&env.passphrase_file)?;
    revoke_account(vault, &pass, account_handle).map_err(connector_err)
}

fn preview_card_lines(preview: &ConnectorGrantPreviewView) -> Vec<String> {
    let mut lines = vec![
        "Connector action grant preview".to_string(),
        format!("  Grant id: {}", preview.grant_id),
        format!(
            "  Connection: {} ({}, relationship {})",
            sanitize_card_text(&preview.peer_display_name, 80),
            preview.peer_agent_id,
            preview.relationship_id
        ),
        format!("  Account: {}", preview.account_handle),
        format!(
            "  Account label: {}",
            escape_card_text(&preview.account_label)
        ),
        format!("  Endpoint host: {}", preview.endpoint_host),
        format!("  Action: {} ({})", preview.action_id, preview.action_class),
        format!(
            "  Max window: {:.2} hours ({} ms)",
            preview.max_window_ms as f64 / 3_600_000.0,
            preview.max_window_ms
        ),
        format!("  Max uses: {}", preview.max_uses),
        format!(
            "  Created: {} ({})",
            format_utc_ms(preview.created_at_ms),
            preview.created_at_ms
        ),
        format!(
            "  Expires: {} ({})",
            format_utc_ms(preview.expires_at_ms),
            preview.expires_at_ms
        ),
        format!("  Grant hash: {}", preview.grant_hash),
    ];
    match &preview.replaces {
        Some(replaces) => lines.push(format!(
            "  Replaces active grant: {} (expires {}, {} uses remaining)",
            replaces.grant_id,
            format_utc_ms(replaces.expires_at_ms),
            replaces.remaining_uses
        )),
        None => lines.push("  Replaces active grant: none".to_string()),
    }
    lines.push(format!("  Broker mode: {}", preview.broker_mode));
    for warning in &preview.warnings {
        lines.push(format!("  WARNING: {warning}"));
    }
    lines.push(
        "  Behavior: allows broker calendar free/busy reads for this relationship only; each call consumes one use and is never refunded; flagged inbound, inactive relationship, or missing capability are denied; auto-draft may use it on unflagged turns; creating replaces any existing active grant for this action."
            .to_string(),
    );
    lines
}

#[allow(clippy::too_many_arguments)]
fn run_grant(
    dir: &Path,
    no_iroh: bool,
    peer: &str,
    account: &str,
    action: &str,
    max_window_hours: u64,
    expires_in_hours: u64,
    max_uses: u32,
    dry_run: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if !is_valid_account_handle(account) {
        return Err(Box::new(CliError(
            "invalid_account_handle: account handle must be acct_ followed by 32 lowercase hex characters"
                .to_string(),
        )));
    }
    if action != CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ {
        return Err(Box::new(CliError(
            "invalid_action: only calendar.freebusy.read grants are allowed".to_string(),
        )));
    }
    if !(MIN_GRANT_WINDOW_HOURS..=MAX_GRANT_WINDOW_HOURS).contains(&max_window_hours) {
        return Err(Box::new(CliError(format!(
            "invalid_window_limit: --max-window-hours must be between {MIN_GRANT_WINDOW_HOURS} and {MAX_GRANT_WINDOW_HOURS}"
        ))));
    }
    if !(MIN_GRANT_EXPIRES_HOURS..=MAX_GRANT_EXPIRES_HOURS).contains(&expires_in_hours) {
        return Err(Box::new(CliError(format!(
            "invalid_ttl: --expires-in-hours must be between {MIN_GRANT_EXPIRES_HOURS} and {MAX_GRANT_EXPIRES_HOURS}"
        ))));
    }
    if !(MIN_CONNECTOR_GRANT_USES..=MAX_CONNECTOR_GRANT_USES).contains(&max_uses) {
        return Err(Box::new(CliError(format!(
            "invalid_max_uses: --max-uses must be between {MIN_CONNECTOR_GRANT_USES} and {MAX_CONNECTOR_GRANT_USES}"
        ))));
    }
    let (_, _, grant_blocked, _, _) = effective_connector_policy(dir);
    if grant_blocked {
        return Err(stop_cli_error());
    }
    if !dry_run {
        require_tty("connectors grant (human-only connector action grant)")?;
    }
    let daemon = crate::open_daemon(dir, no_iroh)?;
    let now = now_ms();
    let max_window_ms = max_window_hours.saturating_mul(3_600_000);
    let expires_at_ms = now.saturating_add(expires_in_hours.saturating_mul(3_600_000));
    let preview = daemon
        .preview_connector_grant(
            peer,
            account,
            action,
            max_window_ms,
            max_uses,
            expires_at_ms,
            now,
        )
        .map_err(connector_daemon_err)?;
    for line in preview_card_lines(&preview) {
        println!("{line}");
    }
    if dry_run {
        println!("Dry run: no connector action grant created.");
        return Ok(());
    }
    confirm_human_line("Create this connector action grant")?;
    let fresh_now = now_ms();
    if preview.expires_at_ms <= fresh_now.saturating_add(60_000) {
        return Err(Box::new(CliError(
            "invalid_ttl: grant must have at least 60 seconds remaining at confirmation; retry with a later expiry"
                .to_string(),
        )));
    }
    let expected_active = preview
        .replaces
        .as_ref()
        .map(|grant| grant.grant_id.as_str());
    let _created = daemon
        .create_connector_grant(
            peer,
            &preview.grant_id,
            account,
            action,
            preview.max_window_ms,
            preview.max_uses,
            preview.created_at_ms,
            preview.expires_at_ms,
            &preview.grant_hash,
            expected_active,
            fresh_now,
        )
        .map_err(|err| match err {
            peergent::DaemonError::ConnectorRollbackFailed => Box::new(CliError(format!(
                "connector_rollback_failed: connector grant rollback/audit incomplete; run `peergent connectors revoke-account {account}` or `peergent connectors disable` to retry cleanup"
            ))) as Box<dyn std::error::Error>,
            other => connector_daemon_err(other),
        })?;
    let views = daemon
        .list_connector_grants(peer, fresh_now)
        .map_err(connector_daemon_err)?;
    let view = views
        .iter()
        .find(|view| view.grant_id == preview.grant_id)
        .ok_or_else(|| CliError("created connector grant was not found".to_string()))?;
    println!("{}", serde_json::to_string_pretty(view)?);
    Ok(())
}

fn run_grants(
    dir: &Path,
    no_iroh: bool,
    peer: Option<&str>,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let daemon = open_host_daemon_with_presence(dir, no_iroh)?;
    let now = now_ms();
    let mut grants = daemon
        .list_all_connector_grants(now)
        .map_err(connector_daemon_err)?;
    if let Some(peer) = peer {
        grants.retain(|grant| grant.peer_agent_id == peer);
    }
    grants.sort_by(|a, b| {
        (
            a.peer_agent_id.as_str(),
            a.created_at_ms,
            a.grant_id.as_str(),
        )
            .cmp(&(
                b.peer_agent_id.as_str(),
                b.created_at_ms,
                b.grant_id.as_str(),
            ))
    });
    if json {
        println!("{}", serde_json::to_string_pretty(&grants)?);
    } else if grants.is_empty() {
        println!("No connector action grants.");
    } else {
        for grant in &grants {
            println!("Connector action grant {}", grant.grant_id);
            println!(
                "  Connection: {} ({}, relationship {}, {})",
                sanitize_card_text(&grant.peer_display_name, 80),
                grant.peer_agent_id,
                grant.relationship_id,
                grant.relationship_state
            );
            println!("  Account: {}", grant.account_handle);
            println!("  Action: {}", grant.action_id);
            println!(
                "  Window limit: {:.2} hours",
                grant.max_window_ms as f64 / 3_600_000.0
            );
            println!(
                "  Uses: {}/{} ({} remaining)",
                grant.uses_count, grant.max_uses, grant.remaining_uses
            );
            println!(
                "  Created: {}; Expires: {}",
                format_utc_ms(grant.created_at_ms),
                format_utc_ms(grant.expires_at_ms)
            );
            println!(
                "  Status: {} (usable: {}, integrity ok: {})",
                grant.status, grant.usable, grant.integrity_ok
            );
            if let Some(reason) = &grant.revoke_reason {
                println!("  Revoke reason: {reason}");
            }
            println!();
        }
    }
    Ok(())
}

fn run_revoke_grant(
    dir: &Path,
    no_iroh: bool,
    grant_id: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    if !is_valid_grant_id(grant_id) {
        return Err(Box::new(CliError(
            "invalid_grant_id: grant id must be cgr_ followed by 32 lowercase hex characters"
                .to_string(),
        )));
    }
    require_tty("connectors revoke-grant (human-only connector action grant)")?;
    let daemon = open_host_daemon_with_presence(dir, no_iroh)?;
    let now = now_ms();
    let grants = daemon
        .list_all_connector_grants(now)
        .map_err(connector_daemon_err)?;
    let grant = grants
        .iter()
        .find(|grant| grant.grant_id == grant_id)
        .ok_or_else(|| CliError(format!("connector_grant_not_found: {grant_id}")))?;
    println!("Revoke connector action grant {}", grant.grant_id);
    println!(
        "  Connection: {} ({}, relationship {})",
        sanitize_card_text(&grant.peer_display_name, 80),
        grant.peer_agent_id,
        grant.relationship_id
    );
    println!("  Account: {}", grant.account_handle);
    println!("  Action: {}", grant.action_id);
    println!("  Status: {} (revoked idempotently)", grant.status);
    confirm_human_line("Revoke this connector action grant")?;
    let (_grant, newly_revoked) = match daemon.revoke_connector_grant(grant_id, now_ms()) {
        Ok(value) => value,
        Err(peergent::DaemonError::ConnectorGrantNotFound(id)) => {
            return Err(Box::new(CliError(format!(
                "connector_grant_not_found: {id}"
            ))));
        }
        Err(err) => {
            return Err(Box::new(CliError(format!(
                "{}; the grant may already be revoked; rerun `peergent connectors revoke-grant {grant_id}` to retry the audit idempotently",
                connector_daemon_err(err)
            ))));
        }
    };
    let value = serde_json::json!({
        "revoked": true,
        "already_revoked": !newly_revoked,
        "grant_id": grant_id,
    });
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}

fn run_check(dir: &Path, no_iroh: bool, json: bool) -> Result<(), Box<dyn std::error::Error>> {
    let (state, _configured, _blocked, effectively_enabled, mode) = effective_connector_policy(dir);
    if !effectively_enabled {
        let value = serde_json::json!({
            "ok": false,
            "worker_ready": false,
            "vault_unlocked": false,
            "accounts": 0,
            "error_code": "action_unavailable",
            "enabled": false,
            "switch_state": state.as_str(),
        });
        if json {
            println!("{}", serde_json::to_string_pretty(&value)?);
        } else {
            println!("Connector check: failed");
            println!("  Mode: {mode}");
            println!("  Switch: {}", state.as_str());
            println!("  Enabled: false");
            println!("  Error: action_unavailable");
        }
        return Err(Box::new(CliError("action_unavailable".to_string())));
    }
    let daemon = crate::open_daemon(dir, no_iroh)?;
    let diagnostics = daemon.connector_diagnostics();
    let (worker_ready, vault_unlocked, accounts, mut error_code) =
        match daemon.connector_worker_ping() {
            Ok(ping) => (true, true, ping.accounts, None),
            Err(err) => (false, false, 0usize, Some(err.code_str().to_string())),
        };
    let catalog_ok = diagnostics.catalog_state == "ok";
    if error_code.is_none() && !catalog_ok {
        error_code = Some(format!("catalog_{}", diagnostics.catalog_state));
    }
    let ok = worker_ready && vault_unlocked && catalog_ok;
    let mut value = serde_json::json!({
        "ok": ok,
        "worker_ready": worker_ready,
        "vault_unlocked": vault_unlocked,
        "accounts": accounts,
        "enabled": true,
        "switch_state": diagnostics.switch_state,
    });
    if let Some(code) = &error_code {
        value["error_code"] = serde_json::json!(code);
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        println!("Connector check: {}", if ok { "ok" } else { "failed" });
        println!("  Mode: {}", diagnostics.mode);
        println!("  Switch: {}", diagnostics.switch_state);
        println!("  Enabled: true");
        println!("  Vault present: {}", diagnostics.vault_present);
        println!(
            "  Vault permissions ok: {}",
            diagnostics.vault_permissions_ok
        );
        println!("  Passphrase present: {}", diagnostics.passphrase_present);
        println!(
            "  Passphrase permissions ok: {}",
            diagnostics.passphrase_permissions_ok
        );
        println!(
            "  Catalog: {} ({} accounts)",
            diagnostics.catalog_state, diagnostics.catalog_accounts
        );
        println!("  Grants active: {}", diagnostics.grants_active);
        println!("  Worker ready: {worker_ready}");
        println!("  Vault unlocked: {vault_unlocked}");
        println!("  Accounts: {accounts}");
        if let Some(code) = &error_code {
            println!("  Error: {code}");
        }
    }
    if !ok {
        return Err(Box::new(CliError(
            error_code.unwrap_or_else(|| "connector_check_failed".to_string()),
        )));
    }
    Ok(())
}

fn run_disable(dir: &Path, no_iroh: bool) -> Result<(), Box<dyn std::error::Error>> {
    require_tty("connectors disable (human-only connector emergency stop)")?;
    println!("Emergency-stop all connector actions");
    println!(
        "  Blocks every connector action in all daemons/workers for this data dir (including the legacy stub)."
    );
    println!("  Permanently revokes every active grant row (re-grant required after enable).");
    println!(
        "  Accounts, vault, and catalog are kept; sync/accounts/grants/revoke/disable/enable remain available."
    );
    println!(
        "  Replaceable owner-owned corrupt regular/symlink state or lock is replaced; directory/FIFO/special/wrong-owner/unsafe paths require manual removal."
    );
    println!(
        "  Local-only: provider-side credentials are not revoked; old binaries ignore state.v1 and may still use active grants until passphrase/vault removal or process kill."
    );
    confirm_human_line("Emergency-stop all connector actions")?;
    let vault = vault_path(dir);
    let now = now_ms();
    let prior_state = read_switch_state(&vault);
    // Host-only daemon open performs host keystore KDF BEFORE the stop lock.
    let host = crate::open_host_daemon(dir, no_iroh);
    let (exclusive, repair) = StopExclusive::lock_for_transition(&vault).map_err(|err| {
        let msg = if err.code() == ConnectorErrorCode::Timeout {
            format!(
                "connector emergency stop could not acquire the transition lock within the deadline ({}); no grants were revoked. Another worker or transition may be active or stuck: remove or rename the connector passphrase file and kill worker/daemon processes (old binaries ignore state.v1 and may still use active grants), then rerun `peergent connectors disable`.",
                err.code_str()
            )
        } else {
            format!(
                "connector emergency stop transition lock/path is unsafe or obstructed ({}); no grants were revoked. The parent directory must be an owner real directory not group/world writable; wrong-owner/directory/FIFO/special/symlink lock or parent paths require manual removal/repair (never replaced automatically); fix it and rerun `peergent connectors disable`.",
                err.code_str()
            )
        };
        Box::new(CliError(msg)) as Box<dyn std::error::Error>
    })?;
    let repaired_corrupt_state = matches!(prior_state, ConnectorSwitchState::Corrupt)
        || repair.dir_tightened
        || repair.lock_repaired;
    let current = exclusive.read_state(&vault);
    let already_disabled = matches!(current, ConnectorSwitchState::Disabled { .. });
    if !already_disabled && let Err(err) = exclusive.write_state(&vault, false, now) {
        drop(exclusive);
        return Err(Box::new(CliError(format!(
            "connector emergency stop state could not be written ({}); no grants were revoked. The state may or may not be disabled: inspect and rerun `peergent connectors disable`; if a directory/special file blocks state, remove it manually; remove/rename the connector passphrase file and kill worker/daemon processes (old binaries ignore state.v1).",
            err.code_str()
        ))));
    }
    let generation = match exclusive.read_state(&vault) {
        ConnectorSwitchState::Disabled { generation, .. } => generation,
        _ => {
            drop(exclusive);
            return Err(Box::new(CliError(
                "connector emergency stop state did not read back as disabled after write (unsafe ancestor/lock or concurrent modification); no grants were revoked; inspect and rerun `peergent connectors disable`"
                    .to_string(),
            )));
        }
    };
    let daemon = match host {
        Ok(daemon) => daemon,
        Err(err) => {
            drop(exclusive);
            return Err(Box::new(CliError(format!(
                "connector state is disabled for new binaries, but the host daemon could not be opened to revoke grants/audit ({err}); local grants were NOT revoked; rerun `peergent connectors disable`; fallback: remove or rename the connector passphrase file and kill worker/daemon processes (old binaries ignore state.v1 and may still use active grants)"
            ))));
        }
    };
    let grants_revoked = match daemon.revoke_all_connector_grants(now) {
        Ok(count) => count,
        Err(err) => {
            drop(exclusive);
            return Err(Box::new(CliError(format!(
                "connector state is disabled for new binaries, but local grant revocation/audit failed ({err}); rerun `peergent connectors disable`; old binaries may still use active grants until rerun or passphrase removal/process kill"
            ))));
        }
    };
    if let Err(err) = daemon.audit_connector_switch_disabled(
        generation,
        grants_revoked,
        already_disabled,
        repaired_corrupt_state,
        now,
    ) {
        drop(exclusive);
        return Err(Box::new(CliError(format!(
            "connector state is disabled and {grants_revoked} grant(s) were revoked, but the switch audit failed ({err}); rerun `peergent connectors disable` to retry (already_disabled retry audits without revoking new grants)"
        ))));
    }
    drop(exclusive);
    let value = serde_json::json!({
        "disabled": true,
        "already_disabled": already_disabled,
        "emergency_stop": "disabled",
        "generation": generation,
        "grants_revoked": grants_revoked,
        "repaired_corrupt_state": repaired_corrupt_state,
    });
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}

fn run_enable(dir: &Path, no_iroh: bool) -> Result<(), Box<dyn std::error::Error>> {
    require_tty("connectors enable (human-only connector resume)")?;
    println!("Re-enable connector actions");
    println!(
        "  Grants are NOT restored; residual active grants will be revoked before enabling (re-grant required)."
    );
    println!(
        "  Pending worker plans are invalidated; replaceable owner-owned corrupt state/lock is repaired (directory/FIFO/special/wrong-owner requires manual removal)."
    );
    confirm_human_line("Re-enable connector actions")?;
    let vault = vault_path(dir);
    let now = now_ms();
    let prior_state = read_switch_state(&vault);
    // Enable opens the host-only daemon first; failure aborts with state unchanged.
    let daemon = match crate::open_host_daemon(dir, no_iroh) {
        Ok(daemon) => daemon,
        Err(err) => {
            return Err(Box::new(CliError(format!(
                "connector enable aborted: host daemon could not be opened ({err}); state unchanged"
            ))));
        }
    };
    let (exclusive, repair) = StopExclusive::lock_for_transition(&vault).map_err(|err| {
        let msg = if err.code() == ConnectorErrorCode::Timeout {
            format!(
                "connector enable could not acquire the transition lock within the deadline ({}); state unchanged. Another worker or transition may be active or stuck: remove or rename the connector passphrase file and kill worker/daemon processes (old binaries ignore state.v1 and may still use active grants), then rerun `peergent connectors enable`.",
                err.code_str()
            )
        } else {
            format!(
                "connector enable transition lock/path is unsafe or obstructed ({}); state unchanged. The parent directory must be an owner real directory not group/world writable; wrong-owner/directory/FIFO/special/symlink lock or parent paths require manual removal/repair (never replaced automatically); fix it and rerun `peergent connectors enable`.",
                err.code_str()
            )
        };
        Box::new(CliError(msg)) as Box<dyn std::error::Error>
    })?;
    let repaired_corrupt_state = matches!(prior_state, ConnectorSwitchState::Corrupt)
        || repair.dir_tightened
        || repair.lock_repaired;
    let state = exclusive.read_state(&vault);
    match state {
        ConnectorSwitchState::Enabled { generation, .. } => {
            if let Err(err) = daemon.audit_connector_switch_enabled(
                generation,
                0,
                true,
                repaired_corrupt_state,
                now,
            ) {
                drop(exclusive);
                return Err(Box::new(CliError(format!(
                    "connector is already enabled, but the switch audit failed ({err}); rerun `peergent connectors enable` to retry the audit"
                ))));
            }
            drop(exclusive);
            let value = serde_json::json!({
                "enabled": true,
                "already_enabled": true,
                "emergency_stop": "none",
                "generation": generation,
                "grants_revoked": 0,
                "repaired_corrupt_state": repaired_corrupt_state,
            });
            println!("{}", serde_json::to_string_pretty(&value)?);
            Ok(())
        }
        ConnectorSwitchState::Disabled { .. }
        | ConnectorSwitchState::Corrupt
        | ConnectorSwitchState::Uninitialized => {
            let grants_revoked = match daemon.revoke_all_connector_grants(now) {
                Ok(count) => count,
                Err(err) => {
                    drop(exclusive);
                    return Err(Box::new(CliError(format!(
                        "connector enable aborted before writing state: residual grant revocation/audit failed ({err}); state remains blocked"
                    ))));
                }
            };
            if let Err(err) = exclusive.write_state(&vault, true, now) {
                drop(exclusive);
                return Err(Box::new(CliError(format!(
                    "connector enable state could not be written ({}); {grants_revoked} residual grant(s) were revoked; state may remain blocked or require manual removal of a directory/special file; inspect and rerun `peergent connectors enable`",
                    err.code_str()
                ))));
            }
            let generation = match exclusive.read_state(&vault) {
                ConnectorSwitchState::Enabled { generation, .. } => generation,
                _ => {
                    drop(exclusive);
                    return Err(Box::new(CliError(format!(
                        "connector enable state did not read back as enabled after write (unsafe ancestor/lock or concurrent modification); {grants_revoked} residual grant(s) were revoked; inspect and rerun `peergent connectors enable`"
                    ))));
                }
            };
            if let Err(err) = daemon.audit_connector_switch_enabled(
                generation,
                grants_revoked,
                false,
                repaired_corrupt_state,
                now,
            ) {
                drop(exclusive);
                return Err(Box::new(CliError(format!(
                    "connector state is enabled, but the switch audit failed ({err}); rerun `peergent connectors enable` to retry the audit (already_enabled retry does not revoke new grants)"
                ))));
            }
            drop(exclusive);
            let value = serde_json::json!({
                "enabled": true,
                "already_enabled": false,
                "emergency_stop": "none",
                "generation": generation,
                "grants_revoked": grants_revoked,
                "repaired_corrupt_state": repaired_corrupt_state,
            });
            println!("{}", serde_json::to_string_pretty(&value)?);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_link_failure_copy_guides_inspect_sync_and_enable() {
        let err = peergent_connector::ConnectorError::new(ConnectorErrorCode::VaultCorrupt);
        let fresh = map_link_error(true, err).to_string();
        assert!(fresh.contains("peergent connectors accounts"));
        assert!(fresh.contains("peergent connectors sync"));
        assert!(fresh.contains("duplicate account"));
        assert!(fresh.contains("peergent connectors enable"));
        let non_fresh = map_link_error(
            false,
            peergent_connector::ConnectorError::new(ConnectorErrorCode::VaultCorrupt),
        )
        .to_string();
        assert!(non_fresh.contains("vault_corrupt"));
        assert!(!non_fresh.contains("duplicate account"));
    }
}
