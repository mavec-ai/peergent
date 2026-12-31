#![forbid(unsafe_code)]
//! Connector security core: encrypted credential vault, metadata catalog,
//! privilege-separated worker protocol/client, and the SSRF-safe
//! `calendar_http`/`calendar_caldav` free/busy backends.

pub mod backend;
pub mod caldav;
pub mod client;
pub mod egress;
pub mod error;
mod http;
pub mod protocol;
pub mod stop;
pub mod vault;
pub mod worker;

pub use backend::{CalendarBackend, CalendarBackendRouter, HttpCalendarBackend};
pub use caldav::{
    CalDavCalendarBackend, MAX_CALDAV_RESPONSE_BYTES, build_caldav_freebusy_query,
    parse_caldav_freebusy_body,
};
pub use client::{
    ConnectorActionClient, DEFAULT_CLIENT_TIMEOUT, MAX_CLIENT_TIMEOUT_SECS,
    MIN_CLIENT_TIMEOUT_SECS, PlannedConnectorAction, WorkerCalendar, WorkerCalendarConfig,
    WorkerPing,
};
pub use egress::{EndpointTarget, resolve_public_addrs, validate_endpoint_url};
pub use error::{ConnectorError, ConnectorErrorCode, ConnectorResult};
pub use protocol::{PROTOCOL_VERSION, Request, Response, WireSlot};
pub use stop::{
    ConnectorSwitchState, LockRepair, MAX_STOP_STATE_BYTES, ParsedSwitchState, STOP_LOCK_DEADLINE,
    STOP_LOCK_FILE_NAME, STOP_POLL_INTERVAL, STOP_STATE_FILE_NAME, StopExclusive, StopGate,
    connector_dir_for_vault, connector_path_present, connector_presence_configured, link_blocked,
    lock_path_for_vault, parse_switch_state_bytes, read_switch_state, switch_state_path,
    write_switch_state,
};
pub use vault::{
    AccountMetadata, CALENDAR_CALDAV_KIND, CALENDAR_HTTP_KIND, CatalogState, MAX_VAULT_FILE_BYTES,
    VAULT_DOMAIN, catalog_path_for_vault, catalog_state, connector_dir, default_passphrase_path,
    is_supported_calendar_kind, link_account, list_accounts, read_catalog, read_passphrase_file,
    revoke_account, split_basic_credential, sync_catalog, validate_calendar_secret, vault_path,
};
pub use worker::{
    WorkerConfig, run_worker, run_worker_cli, run_worker_with_backend,
    run_worker_with_backend_until,
};
