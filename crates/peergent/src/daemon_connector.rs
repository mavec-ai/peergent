//! Phase 3 daemon connector-grant authority, diagnostics, and audit helpers.

use std::path::{Path, PathBuf};

use peergent_connector::{ConnectorActionClient, catalog_state, read_catalog};
use peergent_core::{
    CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ, Capability, ConnectorActionGrant,
    ConnectorGrantPreview, ConnectorGrantStatus, ConnectorValidationError, RelationshipState,
    is_valid_account_handle, is_valid_grant_id, preview_connector_grant,
};
use peergent_store::{CreateConnectorGrantOutcome, StoredRelationship};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{daemon::Daemon, error::DaemonError};

/// Typed metadata-only connector diagnostics (no paths/accounts/secrets/raw errors).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConnectorDiagnostics {
    pub mode: String,
    pub connector_configured: bool,
    pub vault_present: bool,
    pub vault_permissions_ok: bool,
    pub passphrase_present: bool,
    pub passphrase_permissions_ok: bool,
    pub catalog_state: String,
    pub catalog_accounts: usize,
    pub grants_active: usize,
}

/// Flattened grant view shared by CLI/JSON surfaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorGrantView {
    pub grant_id: String,
    pub relationship_id: String,
    pub peer_agent_id: String,
    pub peer_display_name: String,
    pub relationship_state: String,
    pub account_handle: String,
    pub action_id: String,
    pub max_window_ms: u64,
    pub max_uses: u32,
    pub uses_count: u32,
    pub remaining_uses: u32,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub revoked_at_ms: Option<u64>,
    pub revoke_reason: Option<String>,
    pub grant_hash: String,
    pub integrity_ok: bool,
    pub status: String,
    pub usable: bool,
}

impl ConnectorGrantView {
    pub(crate) fn new(
        grant: &ConnectorActionGrant,
        peer_display_name: &str,
        relationship_state: &str,
        capability_granted: bool,
        now: u64,
    ) -> Self {
        let integrity_ok = grant.verify_integrity().is_ok();
        let status = grant.status(now);
        let relationship_active = relationship_state == "active";
        Self {
            grant_id: grant.grant_id.clone(),
            relationship_id: grant.relationship_id.clone(),
            peer_agent_id: grant.peer_agent_id.clone(),
            peer_display_name: peer_display_name.to_string(),
            relationship_state: relationship_state.to_string(),
            account_handle: grant.account_handle.clone(),
            action_id: grant.action_id.clone(),
            max_window_ms: grant.max_window_ms,
            max_uses: grant.max_uses,
            uses_count: grant.uses_count,
            remaining_uses: grant.uses_remaining(),
            created_at_ms: grant.created_at_ms,
            expires_at_ms: grant.expires_at_ms,
            revoked_at_ms: grant.revoked_at_ms,
            revoke_reason: grant.revoke_reason.map(|r| r.as_str().to_string()),
            grant_hash: grant.grant_hash.clone(),
            integrity_ok,
            status: status.as_str().to_string(),
            usable: integrity_ok
                && relationship_active
                && capability_granted
                && status == ConnectorGrantStatus::Active,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConnectorGrantPreviewView {
    pub grant_id: String,
    pub relationship_id: String,
    pub peer_agent_id: String,
    pub peer_display_name: String,
    pub account_handle: String,
    pub account_label: String,
    pub endpoint_host: String,
    pub action_id: String,
    pub action_class: String,
    pub max_window_ms: u64,
    pub max_uses: u32,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub grant_hash: String,
    pub replaces: Option<ConnectorGrantView>,
    pub broker_mode: String,
    pub warnings: Vec<String>,
}

pub(crate) fn focused_peer(
    daemon: &Daemon,
    peer_agent_id: &str,
) -> Result<StoredRelationship, DaemonError> {
    let peer = daemon.peer(peer_agent_id)?;
    if peer.relationship.state != RelationshipState::Active {
        return Err(DaemonError::RelationshipNotActive);
    }
    Ok(peer)
}

fn catalog_error(err: peergent_connector::ConnectorError) -> DaemonError {
    match err.code() {
        peergent_connector::ConnectorErrorCode::CatalogMissing
        | peergent_connector::ConnectorErrorCode::CatalogStale
        | peergent_connector::ConnectorErrorCode::CatalogCorrupt => {
            DaemonError::ConnectorCatalog(match err.code() {
                peergent_connector::ConnectorErrorCode::CatalogMissing => "missing",
                peergent_connector::ConnectorErrorCode::CatalogStale => "stale",
                _ => "corrupt",
            })
        }
        _ => DaemonError::ConnectorUnavailable("catalog_unavailable"),
    }
}

/// Present means the path exists, is a symlink/dir, or cannot be stat'ed for
/// any reason other than NotFound. Only NotFound is treated as absent so a
/// broken/unreadable vault or passphrase path fails closed instead of falling
/// back to the legacy stub.
pub(crate) fn connector_path_configured(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(err) => err.kind() != std::io::ErrorKind::NotFound,
    }
}

fn private_file_present_and_ok(path: &Path) -> (bool, bool) {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return (false, false),
        Err(_) => return (true, false),
    };
    if !meta.file_type().is_file() {
        return (true, false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let ok = meta.permissions().mode() & 0o077 == 0
            && meta.uid() == rustix::process::getuid().as_raw();
        (true, ok)
    }
    #[cfg(not(unix))]
    {
        (true, false)
    }
}

impl Daemon {
    pub(crate) fn connector_paths(&self) -> (PathBuf, PathBuf, bool) {
        if let Some(runtime) = &self.inner.connector {
            (
                runtime.vault_path.clone(),
                runtime.passphrase_file.clone(),
                runtime.force_configured,
            )
        } else {
            (
                peergent_connector::vault_path(&self.inner.data_dir),
                peergent_connector::default_passphrase_path(&self.inner.data_dir),
                false,
            )
        }
    }

    /// Dynamic mode: configured when vault or passphrase file exists (or an
    /// explicit env override was supplied). Stub is used only when off.
    pub(crate) fn connector_configured(&self) -> bool {
        let (vault, passphrase, force) = self.connector_paths();
        force || connector_path_configured(&vault) || connector_path_configured(&passphrase)
    }

    pub fn connector_mode(&self) -> &'static str {
        if self.connector_configured() {
            "vault_worker"
        } else {
            "off"
        }
    }

    pub(crate) fn connector_client(&self) -> Option<std::sync::Arc<dyn ConnectorActionClient>> {
        self.inner.connector.as_ref().map(|rt| rt.client.clone())
    }

    pub fn connector_grants_active(&self, now: u64) -> Result<usize, DaemonError> {
        Ok(self
            .list_all_connector_grants(now)?
            .into_iter()
            .filter(|grant| grant.usable)
            .count())
    }

    pub fn connector_worker_ping(
        &self,
    ) -> Result<peergent_connector::WorkerPing, peergent_connector::ConnectorError> {
        let runtime = self.inner.connector.as_ref().ok_or_else(|| {
            peergent_connector::ConnectorError::new(
                peergent_connector::ConnectorErrorCode::WorkerUnavailable,
            )
        })?;
        runtime.client.ping()
    }

    pub fn connector_diagnostics(&self) -> ConnectorDiagnostics {
        let (vault, passphrase, force) = self.connector_paths();
        let configured =
            force || connector_path_configured(&vault) || connector_path_configured(&passphrase);
        let (vault_present, vault_permissions_ok) = private_file_present_and_ok(&vault);
        let (passphrase_present, passphrase_permissions_ok) =
            private_file_present_and_ok(&passphrase);
        let (state, accounts) = catalog_state(&vault);
        let grants_active = self
            .connector_grants_active(crate::util::now_ms())
            .unwrap_or(0);
        ConnectorDiagnostics {
            mode: if configured { "vault_worker" } else { "off" }.to_string(),
            connector_configured: configured,
            vault_present,
            vault_permissions_ok,
            passphrase_present,
            passphrase_permissions_ok,
            catalog_state: state.as_str().to_string(),
            catalog_accounts: accounts,
            grants_active,
        }
    }

    pub fn audit_connector_account_linked(
        &self,
        account_handle: &str,
        kind: &str,
        scopes: &[String],
        endpoint_host: &str,
        now: u64,
    ) -> Result<(), DaemonError> {
        if !is_valid_account_handle(account_handle) {
            return Err(DaemonError::ConnectorAccountNotFound);
        }
        self.audit(
            "connector_account_linked",
            json!({
                "account_handle": account_handle,
                "kind": kind,
                "scopes": scopes,
                "endpoint_host": endpoint_host,
            }),
            now,
        )
    }

    pub fn audit_connector_account_revoked(
        &self,
        account_handle: &str,
        grants_revoked: usize,
        now: u64,
    ) -> Result<(), DaemonError> {
        if !is_valid_account_handle(account_handle) {
            return Err(DaemonError::ConnectorAccountNotFound);
        }
        self.audit(
            "connector_account_revoked",
            json!({
                "account_handle": account_handle,
                "grants_revoked": grants_revoked,
            }),
            now,
        )
    }

    fn fresh_catalog_account(
        &self,
        account_handle: &str,
        action_id: &str,
    ) -> Result<peergent_connector::AccountMetadata, DaemonError> {
        let runtime = self
            .inner
            .connector
            .as_ref()
            .ok_or(DaemonError::ConnectorVaultMissing)?;
        if !self.connector_configured() {
            return Err(DaemonError::ConnectorVaultMissing);
        }
        if action_id != CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ {
            return Err(DaemonError::ConnectorValidation(
                ConnectorValidationError::InvalidAction,
            ));
        }
        let accounts = read_catalog(&runtime.vault_path).map_err(catalog_error)?;
        let account = accounts
            .into_iter()
            .find(|account| account.account_handle == account_handle)
            .ok_or(DaemonError::ConnectorAccountNotFound)?;
        if !peergent_connector::is_supported_calendar_kind(&account.kind)
            || !account.scopes.iter().any(|scope| scope == action_id)
        {
            return Err(DaemonError::ConnectorAccountNotFound);
        }
        Ok(account)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn preview_connector_grant(
        &self,
        peer_agent_id: &str,
        account_handle: &str,
        action_id: &str,
        max_window_ms: u64,
        max_uses: u32,
        expires_at_ms: u64,
        now: u64,
    ) -> Result<ConnectorGrantPreviewView, DaemonError> {
        let peer = focused_peer(self, peer_agent_id)?;
        if !peer
            .relationship
            .has_capability(peergent_core::Capability::CalendarFreebusyRead)
        {
            return Err(DaemonError::ConnectorCapabilityNotGranted);
        }
        let account = self.fresh_catalog_account(account_handle, action_id)?;
        let preview = preview_connector_grant(
            &peer.relationship.id,
            &peer.relationship.peer_agent_id,
            account_handle,
            action_id,
            max_window_ms,
            max_uses,
            expires_at_ms,
            now,
        )
        .map_err(DaemonError::from)?;
        let store = self.lock_store()?;
        let replaces = store
            .active_connector_grant(&peer.relationship.id, action_id)?
            .map(|grant| {
                ConnectorGrantView::new(
                    &grant,
                    &peer.relationship.peer_display_name,
                    "active",
                    peer.relationship
                        .has_capability(Capability::CalendarFreebusyRead),
                    now,
                )
            });
        let broker_mode = self.broker_mode().to_string();
        let mut warnings = Vec::new();
        if broker_mode == "off" {
            warnings.push("broker_off".to_string());
        }
        let (_, passphrase_present) = self.passphrase_presence();
        if !passphrase_present {
            warnings.push("passphrase_missing".to_string());
        }
        warnings.push("worker_unchecked".to_string());
        Ok(ConnectorGrantPreviewView {
            grant_id: preview.grant_id,
            relationship_id: preview.relationship_id,
            peer_agent_id: preview.peer_agent_id,
            peer_display_name: peer.relationship.peer_display_name.clone(),
            account_handle: preview.account_handle,
            account_label: account.label,
            endpoint_host: account.endpoint_host,
            action_id: preview.action_id,
            action_class: "read".to_string(),
            max_window_ms: preview.max_window_ms,
            max_uses: preview.max_uses,
            created_at_ms: preview.created_at_ms,
            expires_at_ms: preview.expires_at_ms,
            grant_hash: preview.grant_hash,
            replaces,
            broker_mode,
            warnings,
        })
    }

    fn passphrase_presence(&self) -> (bool, bool) {
        let (_, passphrase, _) = self.connector_paths();
        private_file_present_and_ok(&passphrase)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_connector_grant(
        &self,
        peer_agent_id: &str,
        grant_id: &str,
        account_handle: &str,
        action_id: &str,
        max_window_ms: u64,
        max_uses: u32,
        created_at_ms: u64,
        expires_at_ms: u64,
        expected_grant_hash: &str,
        expected_active_grant_id: Option<&str>,
        now: u64,
    ) -> Result<ConnectorActionGrant, DaemonError> {
        if !is_valid_grant_id(grant_id)
            || !is_valid_account_handle(account_handle)
            || created_at_ms > now
        {
            return Err(DaemonError::ConnectorValidation(
                ConnectorValidationError::InvalidGrantId,
            ));
        }
        let peer = focused_peer(self, peer_agent_id)?;
        if !peer
            .relationship
            .has_capability(peergent_core::Capability::CalendarFreebusyRead)
        {
            return Err(DaemonError::ConnectorCapabilityNotGranted);
        }
        let _account = self.fresh_catalog_account(account_handle, action_id)?;
        peergent_core::validate_connector_grant_action_id(action_id).map_err(DaemonError::from)?;
        peergent_core::validate_connector_grant_window_ms(max_window_ms)
            .map_err(DaemonError::from)?;
        peergent_core::validate_connector_grant_max_uses(max_uses).map_err(DaemonError::from)?;
        peergent_core::validate_connector_grant_expiry(expires_at_ms, created_at_ms, now)
            .map_err(DaemonError::from)?;
        let hash = peergent_core::connector_grant_hash(
            grant_id,
            &peer.relationship.id,
            &peer.relationship.peer_agent_id,
            account_handle,
            action_id,
            max_window_ms,
            max_uses,
            created_at_ms,
            expires_at_ms,
        );
        if hash != expected_grant_hash {
            return Err(DaemonError::ConnectorGrantStale);
        }
        let preview = ConnectorGrantPreview {
            grant_id: grant_id.to_string(),
            relationship_id: peer.relationship.id.clone(),
            peer_agent_id: peer.relationship.peer_agent_id.clone(),
            account_handle: account_handle.to_string(),
            action_id: action_id.to_string(),
            max_window_ms,
            max_uses,
            created_at_ms,
            expires_at_ms,
            grant_hash: hash,
        };
        let grant = preview.into_grant();
        grant.verify_integrity().map_err(DaemonError::from)?;
        let outcome =
            self.lock_store()?
                .create_connector_grant(&grant, expected_active_grant_id, now)?;
        match outcome {
            CreateConnectorGrantOutcome::Created { grant, superseded } => {
                self.audit(
                    "connector_grant_created",
                    json!({
                        "grant_id": grant.grant_id,
                        "rel_id": grant.relationship_id,
                        "peer_agent_id": grant.peer_agent_id,
                        "account_handle": grant.account_handle,
                        "action_id": grant.action_id,
                        "max_window_ms": grant.max_window_ms,
                        "max_uses": grant.max_uses,
                        "expires_at_ms": grant.expires_at_ms,
                        "grant_hash": grant.grant_hash,
                    }),
                    now,
                )?;
                if let Some(replaced) = superseded {
                    self.audit(
                        "connector_grant_superseded",
                        json!({
                            "grant_id": replaced,
                            "rel_id": grant.relationship_id,
                            "action_id": grant.action_id,
                            "replaced_by": grant.grant_id,
                        }),
                        now,
                    )?;
                }
                Ok(grant)
            }
            CreateConnectorGrantOutcome::RelationshipNotFound => {
                Err(DaemonError::RelationshipNotFound(peer_agent_id.to_string()))
            }
            CreateConnectorGrantOutcome::RelationshipInactive => {
                Err(DaemonError::RelationshipNotActive)
            }
            CreateConnectorGrantOutcome::StaleActiveGrant => Err(DaemonError::ConnectorGrantStale),
            CreateConnectorGrantOutcome::LimitPerRelationship => {
                Err(DaemonError::ConnectorGrantLimit("per_relationship"))
            }
            CreateConnectorGrantOutcome::LimitGlobal => {
                Err(DaemonError::ConnectorGrantLimit("global"))
            }
            CreateConnectorGrantOutcome::Invalid(err) => Err(DaemonError::ConnectorValidation(err)),
        }
    }

    pub fn list_connector_grants(
        &self,
        peer_agent_id: &str,
        now: u64,
    ) -> Result<Vec<ConnectorGrantView>, DaemonError> {
        let peer = self.peer(peer_agent_id)?;
        let state = relationship_state_str(peer.relationship.state);
        let grants = self
            .lock_store()?
            .list_connector_grants(&peer.relationship.id)?;
        let capability_granted = peer
            .relationship
            .has_capability(Capability::CalendarFreebusyRead);
        Ok(grants
            .iter()
            .map(|grant| {
                ConnectorGrantView::new(
                    grant,
                    &peer.relationship.peer_display_name,
                    state,
                    capability_granted,
                    now,
                )
            })
            .collect())
    }

    pub fn list_all_connector_grants(
        &self,
        now: u64,
    ) -> Result<Vec<ConnectorGrantView>, DaemonError> {
        let store = self.lock_store()?;
        let grants = store.list_all_connector_grants()?;
        let mut out = Vec::with_capacity(grants.len());
        for grant in &grants {
            let (display, state, capability_granted) =
                match store.get_relationship(&grant.relationship_id)? {
                    Some(rel) => {
                        let capability_granted = rel
                            .relationship
                            .has_capability(Capability::CalendarFreebusyRead);
                        (
                            rel.relationship.peer_display_name,
                            relationship_state_str(rel.relationship.state),
                            capability_granted,
                        )
                    }
                    None => (grant.peer_agent_id.clone(), "unknown", false),
                };
            out.push(ConnectorGrantView::new(
                grant,
                &display,
                state,
                capability_granted,
                now,
            ));
        }
        Ok(out)
    }

    pub fn revoke_connector_grant(
        &self,
        grant_id: &str,
        now: u64,
    ) -> Result<(ConnectorActionGrant, bool), DaemonError> {
        if !is_valid_grant_id(grant_id) {
            return Err(DaemonError::ConnectorGrantNotFound(grant_id.to_string()));
        }
        let Some((grant, newly_revoked)) =
            self.lock_store()?.revoke_connector_grant(grant_id, now)?
        else {
            return Err(DaemonError::ConnectorGrantNotFound(grant_id.to_string()));
        };
        self.audit(
            "connector_grant_revoked",
            json!({
                "grant_id": grant.grant_id,
                "rel_id": grant.relationship_id,
                "action_id": grant.action_id,
                "newly_revoked": newly_revoked,
                "reason": if newly_revoked { Some("human_revoked") } else { None },
            }),
            now,
        )?;
        Ok((grant, newly_revoked))
    }

    pub fn revoke_connector_grants_for_account(
        &self,
        account_handle: &str,
        now: u64,
    ) -> Result<Vec<String>, DaemonError> {
        if !is_valid_account_handle(account_handle) {
            return Err(DaemonError::ConnectorAccountNotFound);
        }
        let grants = {
            let store = self.lock_store()?;
            store.list_all_connector_grants()?
        };
        let ids = self
            .lock_store()?
            .revoke_connector_grants_for_account(account_handle, now)?;
        for id in &ids {
            if let Some(grant) = grants.iter().find(|grant| &grant.grant_id == id) {
                self.audit(
                    "connector_grant_revoked",
                    json!({
                        "grant_id": grant.grant_id,
                        "rel_id": grant.relationship_id,
                        "action_id": grant.action_id,
                        "newly_revoked": true,
                        "reason": "account_revoked",
                    }),
                    now,
                )?;
            }
        }
        Ok(ids)
    }
}

fn relationship_state_str(state: RelationshipState) -> &'static str {
    match state {
        RelationshipState::Pending => "pending",
        RelationshipState::Accepted => "accepted",
        RelationshipState::Connecting => "connecting",
        RelationshipState::Active => "active",
        RelationshipState::Paused => "paused",
        RelationshipState::Revoked => "revoked",
        RelationshipState::Expired => "expired",
    }
}
