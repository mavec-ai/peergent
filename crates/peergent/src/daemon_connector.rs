//! Phase 3 daemon connector-grant authority, diagnostics, and audit helpers.

use std::path::{Path, PathBuf};

use peergent_connector::{
    ConnectorActionClient, ConnectorSwitchState, StopGate, catalog_state, read_catalog,
    read_switch_state,
};
use peergent_core::{
    CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ, Capability, ConnectorActionGrant,
    ConnectorGrantPreview, ConnectorGrantStatus, ConnectorValidationError, RelationshipState,
    is_valid_account_handle, is_valid_grant_id, preview_connector_grant,
};
use peergent_store::{CreateConnectorGrantOutcome, StoredRelationship};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{agent::AgentConnectorStatus, daemon::Daemon, error::DaemonError};

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CreateTestPhase {
    BeforeInsert,
    AfterInsertBeforeRevalidate,
    BeforeFinalize,
}

#[cfg(test)]
type CreateTestHook = Box<dyn Fn(CreateTestPhase, &Path, &ConnectorActionGrant)>;

#[cfg(test)]
thread_local! {
    static CREATE_TEST_HOOK: std::cell::RefCell<Option<CreateTestHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn set_create_test_hook(hook: Option<CreateTestHook>) {
    CREATE_TEST_HOOK.with(|slot| *slot.borrow_mut() = hook);
}

#[cfg(test)]
fn call_create_test_hook(phase: CreateTestPhase, vault_path: &Path, grant: &ConnectorActionGrant) {
    CREATE_TEST_HOOK.with(|slot| {
        if let Some(hook) = slot.borrow().as_ref() {
            hook(phase, vault_path, grant);
        }
    });
}

/// Typed metadata-only connector diagnostics (no paths/accounts/secrets/raw errors).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConnectorDiagnostics {
    pub mode: String,
    pub connector_enabled: bool,
    pub switch_state: String,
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
    pub connector_enabled: bool,
}

impl ConnectorGrantView {
    pub(crate) fn new(
        grant: &ConnectorActionGrant,
        peer_display_name: &str,
        relationship_state: &str,
        capability_granted: bool,
        now: u64,
        connector_enabled: bool,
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
                && status == ConnectorGrantStatus::Active
                && connector_enabled,
            connector_enabled,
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

#[derive(Debug, Clone)]
pub(crate) struct ConnectorPolicy {
    pub state: ConnectorSwitchState,
    pub configured: bool,
    pub blocked: bool,
    pub enabled: bool,
    pub mode: &'static str,
}

impl Daemon {
    pub(crate) fn connector_paths(&self) -> (PathBuf, PathBuf, bool) {
        if let Some(runtime) = &self.inner.connector {
            (
                runtime.vault_path.clone(),
                runtime.passphrase_file.clone(),
                runtime.force_configured,
            )
        } else if let Some(presence) = &self.inner.connector_presence {
            (
                presence.vault_path.clone(),
                presence.passphrase_file.clone(),
                presence.force_configured,
            )
        } else {
            (
                peergent_connector::vault_path(&self.inner.data_dir),
                peergent_connector::default_passphrase_path(&self.inner.data_dir),
                false,
            )
        }
    }

    pub(crate) fn connector_policy(&self) -> ConnectorPolicy {
        let (vault, passphrase, force) = self.connector_paths();
        let configured = force
            || peergent_connector::connector_path_present(&vault)
            || peergent_connector::connector_path_present(&passphrase);
        let state = read_switch_state(&vault);
        let blocked = state.is_blocked(configured);
        let mode = if blocked {
            "disabled"
        } else if configured {
            "vault_worker"
        } else {
            "off"
        };
        let enabled = mode == "vault_worker" && state.is_enabled();
        ConnectorPolicy {
            state,
            configured,
            blocked,
            enabled,
            mode,
        }
    }

    /// Dynamic mode: configured when vault or passphrase file exists (or an
    /// explicit env override was supplied). Stub is used only when off.
    pub(crate) fn connector_configured(&self) -> bool {
        self.connector_policy().configured
    }

    pub fn connector_mode(&self) -> &'static str {
        self.connector_policy().mode
    }

    pub(crate) fn connector_client(&self) -> Option<std::sync::Arc<dyn ConnectorActionClient>> {
        self.inner.connector.as_ref().map(|rt| rt.client.clone())
    }

    fn connector_grants_active_with_enabled(
        &self,
        now: u64,
        connector_enabled: bool,
    ) -> Result<usize, DaemonError> {
        Ok(self
            .list_all_connector_grants_with_enabled(now, connector_enabled)?
            .into_iter()
            .filter(|grant| grant.usable)
            .count())
    }

    pub fn connector_grants_active(&self, now: u64) -> Result<usize, DaemonError> {
        let enabled = self.connector_policy().enabled;
        self.connector_grants_active_with_enabled(now, enabled)
    }

    pub(crate) fn connector_status_snapshot(
        &self,
        now: u64,
    ) -> Result<AgentConnectorStatus, DaemonError> {
        let policy = self.connector_policy();
        let grants_active = self.connector_grants_active_with_enabled(now, policy.enabled)?;
        Ok(AgentConnectorStatus {
            mode: policy.mode.to_string(),
            grants_active,
            enabled: policy.enabled,
            switch_state: policy.state.as_str().to_string(),
        })
    }

    pub fn connector_worker_ping(
        &self,
    ) -> Result<peergent_connector::WorkerPing, peergent_connector::ConnectorError> {
        if !self.connector_policy().enabled {
            return Err(peergent_connector::ConnectorError::new(
                peergent_connector::ConnectorErrorCode::ActionUnavailable,
            ));
        }
        let runtime = self.inner.connector.as_ref().ok_or_else(|| {
            peergent_connector::ConnectorError::new(
                peergent_connector::ConnectorErrorCode::WorkerUnavailable,
            )
        })?;
        runtime.client.ping()
    }

    pub fn connector_diagnostics(&self) -> ConnectorDiagnostics {
        let policy = self.connector_policy();
        let (vault, passphrase, _) = self.connector_paths();
        let (vault_present, vault_permissions_ok) = private_file_present_and_ok(&vault);
        let (passphrase_present, passphrase_permissions_ok) =
            private_file_present_and_ok(&passphrase);
        let (catalog_state_value, accounts) = catalog_state(&vault);
        let grants_active = self
            .connector_grants_active_with_enabled(crate::util::now_ms(), policy.enabled)
            .unwrap_or(0);
        ConnectorDiagnostics {
            mode: policy.mode.to_string(),
            connector_enabled: policy.enabled,
            switch_state: policy.state.as_str().to_string(),
            connector_configured: policy.configured,
            vault_present,
            vault_permissions_ok,
            passphrase_present,
            passphrase_permissions_ok,
            catalog_state: catalog_state_value.as_str().to_string(),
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
        if self.connector_policy().blocked {
            return Err(DaemonError::ConnectorUnavailable("action_unavailable"));
        }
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
        let policy = self.connector_policy();
        if policy.blocked {
            return Err(DaemonError::ConnectorUnavailable("action_unavailable"));
        }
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
                    policy.enabled,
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

    fn rollback_created_grant(&self, grant_id: &str, now: u64) -> Result<(), DaemonError> {
        let result = (|| -> Result<(), DaemonError> {
            let active = {
                let store = self.lock_store()?;
                store
                    .get_connector_grant(grant_id)?
                    .is_some_and(|grant| grant.revoked_at_ms.is_none())
            };
            if !active {
                return Ok(());
            }
            self.lock_store()?.revoke_connector_grant_audited(
                self.agent_id(),
                grant_id,
                now,
                now,
            )?;
            Ok(())
        })();
        result.map_err(|_| DaemonError::ConnectorRollbackFailed)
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
        let (vault_path, _, _) = self.connector_paths();
        let gate = StopGate::try_shared(&vault_path)
            .map_err(|_| DaemonError::ConnectorUnavailable("action_unavailable"))?;
        gate.verify_path(&vault_path)
            .map_err(|_| DaemonError::ConnectorUnavailable("action_unavailable"))?;
        let policy = self.connector_policy();
        let (epoch_generation, epoch_nonce) = match &policy.state {
            ConnectorSwitchState::Enabled { generation, nonce } => (*generation, nonce.clone()),
            _ => return Err(DaemonError::ConnectorUnavailable("action_unavailable")),
        };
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
        #[cfg(test)]
        call_create_test_hook(CreateTestPhase::BeforeInsert, &vault_path, &grant);
        let outcome = self.lock_store()?.create_connector_grant_audited(
            self.agent_id(),
            &grant,
            expected_active_grant_id,
            now,
            now,
        )?;
        let created = match outcome {
            CreateConnectorGrantOutcome::Created { grant, .. } => grant,
            CreateConnectorGrantOutcome::RelationshipNotFound => {
                return Err(DaemonError::RelationshipNotFound(peer_agent_id.to_string()));
            }
            CreateConnectorGrantOutcome::RelationshipInactive => {
                return Err(DaemonError::RelationshipNotActive);
            }
            CreateConnectorGrantOutcome::StaleActiveGrant => {
                return Err(DaemonError::ConnectorGrantStale);
            }
            CreateConnectorGrantOutcome::LimitPerRelationship => {
                return Err(DaemonError::ConnectorGrantLimit("per_relationship"));
            }
            CreateConnectorGrantOutcome::LimitGlobal => {
                return Err(DaemonError::ConnectorGrantLimit("global"));
            }
            CreateConnectorGrantOutcome::Invalid(err) => {
                return Err(DaemonError::ConnectorValidation(err));
            }
        };
        #[cfg(test)]
        call_create_test_hook(
            CreateTestPhase::AfterInsertBeforeRevalidate,
            &vault_path,
            &created,
        );
        let revalidation = (|| -> Result<(), DaemonError> {
            gate.verify_path(&vault_path)
                .map_err(|_| DaemonError::ConnectorUnavailable("action_unavailable"))?;
            self.fresh_catalog_account(account_handle, action_id)?;
            let (vault, _, _) = self.connector_paths();
            let state = read_switch_state(&vault);
            let epoch_ok = matches!(
                &state,
                ConnectorSwitchState::Enabled { generation, nonce }
                    if *generation == epoch_generation && nonce == &epoch_nonce
            );
            if !epoch_ok {
                return Err(DaemonError::ConnectorUnavailable("action_unavailable"));
            }
            gate.verify_path(&vault_path)
                .map_err(|_| DaemonError::ConnectorUnavailable("action_unavailable"))?;
            Ok(())
        })();
        if revalidation.is_err() {
            self.rollback_created_grant(&created.grant_id, now)?;
            return Err(DaemonError::ConnectorUnavailable("action_unavailable"));
        }
        #[cfg(test)]
        call_create_test_hook(CreateTestPhase::BeforeFinalize, &vault_path, &created);
        let finalized = self.lock_store()?.finalize_connector_grant_created_audited(
            self.agent_id(),
            &created,
            now,
            now,
        );
        match finalized {
            Ok(true) => Ok(created),
            Ok(false) => Err(DaemonError::ConnectorUnavailable("action_unavailable")),
            Err(_) => {
                self.rollback_created_grant(&created.grant_id, now)?;
                Err(DaemonError::ConnectorUnavailable("action_unavailable"))
            }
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
        let connector_enabled = self.connector_policy().enabled;
        Ok(grants
            .iter()
            .map(|grant| {
                ConnectorGrantView::new(
                    grant,
                    &peer.relationship.peer_display_name,
                    state,
                    capability_granted,
                    now,
                    connector_enabled,
                )
            })
            .collect())
    }

    pub fn list_all_connector_grants(
        &self,
        now: u64,
    ) -> Result<Vec<ConnectorGrantView>, DaemonError> {
        let connector_enabled = self.connector_policy().enabled;
        self.list_all_connector_grants_with_enabled(now, connector_enabled)
    }

    fn list_all_connector_grants_with_enabled(
        &self,
        now: u64,
        connector_enabled: bool,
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
                connector_enabled,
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
        let Some((grant, newly_revoked)) = self.lock_store()?.revoke_connector_grant_audited(
            self.agent_id(),
            grant_id,
            now,
            now,
        )?
        else {
            return Err(DaemonError::ConnectorGrantNotFound(grant_id.to_string()));
        };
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
        let revoked = self
            .lock_store()?
            .revoke_connector_grants_for_account_audited(
                self.agent_id(),
                account_handle,
                now,
                now,
            )?;
        Ok(revoked.into_iter().map(|grant| grant.grant_id).collect())
    }

    pub fn revoke_all_connector_grants(&self, now: u64) -> Result<usize, DaemonError> {
        let revoked =
            self.lock_store()?
                .revoke_all_connector_grants_audited(self.agent_id(), now, now)?;
        Ok(revoked.len())
    }

    pub fn audit_connector_switch_disabled(
        &self,
        generation: u64,
        grants_revoked: usize,
        already_disabled: bool,
        repaired_corrupt_state: bool,
        now: u64,
    ) -> Result<(), DaemonError> {
        self.audit(
            "connector_switch_disabled",
            json!({
                "generation": generation,
                "grants_revoked": grants_revoked,
                "already_disabled": already_disabled,
                "repaired_corrupt_state": repaired_corrupt_state,
            }),
            now,
        )
    }

    pub fn audit_connector_switch_enabled(
        &self,
        generation: u64,
        grants_revoked: usize,
        already_enabled: bool,
        repaired_corrupt_state: bool,
        now: u64,
    ) -> Result<(), DaemonError> {
        self.audit(
            "connector_switch_enabled",
            json!({
                "generation": generation,
                "grants_revoked": grants_revoked,
                "already_enabled": already_enabled,
                "repaired_corrupt_state": repaired_corrupt_state,
            }),
            now,
        )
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ConnectorRuntime, DaemonOptions, daemon::Daemon, error::DaemonError};
    use peergent_connector::{
        CALENDAR_HTTP_KIND, ConnectorActionClient, ConnectorError, ConnectorErrorCode,
        ConnectorResult, PlannedConnectorAction, WorkerPing, link_account, switch_state_path,
        write_switch_state,
    };
    use peergent_core::{
        CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ, ConnectorAction, Relationship, RelationshipState,
        TrustPreset,
    };
    use peergent_llm::FreeBusySlot;
    use peergent_store::StoredRelationship;
    use std::path::PathBuf;
    use std::sync::mpsc;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use std::thread;
    use std::time::Duration;
    use tempfile::TempDir;

    const PASS: &str = "connector vault passphrase 123";
    const DAEMON_PASS: &str = "daemon-test-passphrase-123";
    const NOW: u64 = 1_900_000_000_000;
    const HOUR: u64 = 3_600_000;

    struct RecordingClient {
        pings: AtomicUsize,
    }

    impl RecordingClient {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                pings: AtomicUsize::new(0),
            })
        }
        fn pings(&self) -> usize {
            self.pings.load(Ordering::SeqCst)
        }
    }

    impl ConnectorActionClient for RecordingClient {
        fn ping(&self) -> ConnectorResult<WorkerPing> {
            self.pings.fetch_add(1, Ordering::SeqCst);
            Ok(WorkerPing {
                version: 1,
                accounts: 1,
            })
        }
        fn plan(
            &self,
            _account_handle: &str,
            _action: &ConnectorAction,
        ) -> ConnectorResult<PlannedConnectorAction> {
            Err(ConnectorError::new(ConnectorErrorCode::Internal))
        }
        fn execute(
            &self,
            _account_handle: &str,
            _planned: &PlannedConnectorAction,
        ) -> ConnectorResult<Vec<FreeBusySlot>> {
            Err(ConnectorError::new(ConnectorErrorCode::Internal))
        }
    }

    struct Fixture {
        dir: TempDir,
        daemon: Daemon,
        vault: PathBuf,
        account: String,
        client: Arc<RecordingClient>,
    }

    fn stored_rel(id: &str, peer: &str) -> StoredRelationship {
        let mut relationship = Relationship::new(id, peer, "Peer", TrustPreset::Collaborator, 100);
        relationship.state = RelationshipState::Active;
        StoredRelationship {
            relationship,
            peer_ed25519_pub: "peer-ed".to_string(),
            peer_x25519_pub: "peer-x".to_string(),
            peer_ml_dsa_pub: "peer-dsa".to_string(),
            peer_ml_kem_pub: "peer-kem".to_string(),
            peer_endpoints: vec![],
            peer_key_generation: 0,
            peer_root_ed25519_pub: "peer-ed".to_string(),
            peer_root_x25519_pub: "peer-x".to_string(),
            peer_root_ml_dsa_pub: "peer-dsa".to_string(),
        }
    }

    impl Fixture {
        fn new(configured: bool) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let connectors = dir.path().join("connectors");
            std::fs::create_dir(&connectors).unwrap();
            std::fs::set_permissions(
                &connectors,
                std::os::unix::fs::PermissionsExt::from_mode(0o700),
            )
            .unwrap();
            let vault = peergent_connector::vault_path(dir.path());
            let passphrase_file = connectors.join("passphrase");
            let account = if configured {
                std::fs::write(&passphrase_file, format!("{PASS}\n")).unwrap();
                std::fs::set_permissions(
                    &passphrase_file,
                    std::os::unix::fs::PermissionsExt::from_mode(0o600),
                )
                .unwrap();
                link_account(
                    &vault,
                    PASS,
                    CALENDAR_HTTP_KIND,
                    "Work",
                    "https://calendar.example.com/freebusy",
                    "secret-token-123",
                    100,
                )
                .unwrap()
                .account_handle
            } else {
                String::new()
            };
            let client = RecordingClient::new();
            let runtime = ConnectorRuntime::new(client.clone(), vault.clone(), passphrase_file);
            let daemon = Daemon::init_with_options(
                dir.path(),
                "Alice",
                DAEMON_PASS,
                DaemonOptions::tcp_only().with_connector(Arc::new(runtime)),
            )
            .unwrap();
            daemon
                .lock_store()
                .unwrap()
                .upsert_relationship(&stored_rel("rel-1", "prg_peer"))
                .unwrap();
            Self {
                dir,
                daemon,
                vault,
                account,
                client,
            }
        }

        fn db_path(&self) -> PathBuf {
            self.dir.path().join("peergent.sqlite")
        }

        fn preview(&self) -> ConnectorGrantPreviewView {
            self.daemon
                .preview_connector_grant(
                    "prg_peer",
                    &self.account,
                    CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ,
                    HOUR,
                    2,
                    NOW + 24 * HOUR,
                    NOW,
                )
                .unwrap()
        }

        #[allow(clippy::too_many_arguments)]
        fn create_from_preview(
            &self,
            preview: &ConnectorGrantPreviewView,
            expected_active: Option<&str>,
            now: u64,
        ) -> Result<ConnectorActionGrant, DaemonError> {
            self.daemon.create_connector_grant(
                "prg_peer",
                &preview.grant_id,
                &preview.account_handle,
                &preview.action_id,
                preview.max_window_ms,
                preview.max_uses,
                preview.created_at_ms,
                preview.expires_at_ms,
                &preview.grant_hash,
                expected_active,
                now,
            )
        }

        fn create_grant(&self, now: u64) -> ConnectorActionGrant {
            let preview = self.preview();
            self.create_from_preview(&preview, None, now).unwrap()
        }

        fn install_trigger(&self, sql: &str) {
            let conn = rusqlite::Connection::open(self.db_path()).unwrap();
            conn.execute_batch(sql).unwrap();
        }

        fn drop_trigger(&self) {
            let conn = rusqlite::Connection::open(self.db_path()).unwrap();
            conn.execute_batch("DROP TRIGGER IF EXISTS fail_audit;")
                .unwrap();
        }

        fn audit_events_named(&self, name: &str) -> Vec<peergent_store::AuditEntry> {
            self.daemon
                .audit_events()
                .unwrap()
                .into_iter()
                .filter(|event| event.event == name)
                .collect()
        }
    }

    fn action_unavailable(err: DaemonError) -> bool {
        matches!(err, DaemonError::ConnectorUnavailable("action_unavailable"))
    }

    #[test]
    fn policy_modes_diagnostics_views_and_ping_blocked_first() {
        let fixture = Fixture::new(true);
        let policy = fixture.daemon.connector_policy();
        assert_eq!(policy.mode, "vault_worker");
        assert!(policy.enabled);
        assert!(!policy.blocked);
        let diag = fixture.daemon.connector_diagnostics();
        assert_eq!(diag.mode, "vault_worker");
        assert!(diag.connector_enabled);
        assert_eq!(diag.switch_state, "enabled");
        assert_eq!(diag.grants_active, 0);
        let status = fixture.daemon.connector_status_snapshot(NOW).unwrap();
        assert_eq!(status.mode, "vault_worker");
        assert!(status.enabled);
        assert_eq!(status.switch_state, "enabled");
        // Create one grant then disable: views lose usable + active count.
        let _grant = fixture.create_grant(NOW);
        assert_eq!(fixture.daemon.connector_grants_active(NOW).unwrap(), 1);
        assert!(fixture.daemon.connector_worker_ping().is_ok());
        assert_eq!(fixture.client.pings(), 1);
        write_switch_state(&fixture.vault, false, NOW + 1).unwrap();
        let policy = fixture.daemon.connector_policy();
        assert_eq!(policy.mode, "disabled");
        assert!(!policy.enabled);
        assert!(policy.blocked);
        assert_eq!(policy.state.as_str(), "disabled");
        let diag = fixture.daemon.connector_diagnostics();
        assert_eq!(diag.mode, "disabled");
        assert!(!diag.connector_enabled);
        assert_eq!(diag.switch_state, "disabled");
        assert_eq!(diag.grants_active, 0);
        let all = fixture.daemon.list_all_connector_grants(NOW).unwrap();
        assert_eq!(all.len(), 1);
        assert!(!all[0].usable);
        assert!(!all[0].connector_enabled);
        assert_eq!(fixture.daemon.connector_grants_active(NOW).unwrap(), 0);
        let peer_grants = fixture
            .daemon
            .list_connector_grants("prg_peer", NOW)
            .unwrap();
        assert_eq!(peer_grants.len(), 1);
        assert!(!peer_grants[0].usable);
        // Stop dominates peer/validation/catalog errors and ping does not call client.
        assert!(action_unavailable(
            fixture
                .daemon
                .preview_connector_grant(
                    "missing-peer",
                    "bad-account",
                    "bad-action",
                    HOUR,
                    2,
                    NOW + HOUR,
                    NOW,
                )
                .unwrap_err()
        ));
        assert!(action_unavailable(
            fixture
                .daemon
                .create_connector_grant(
                    "missing-peer",
                    "bad",
                    "bad",
                    "bad",
                    HOUR,
                    2,
                    NOW,
                    NOW + HOUR,
                    "bad",
                    None,
                    NOW,
                )
                .unwrap_err()
        ));
        let ping = fixture.daemon.connector_worker_ping().unwrap_err();
        assert_eq!(ping.code(), ConnectorErrorCode::ActionUnavailable);
        assert_eq!(fixture.client.pings(), 1);
        // Corrupt state is disabled/corrupt.
        std::fs::write(switch_state_path(&fixture.vault), b"corrupt").unwrap();
        std::fs::set_permissions(
            switch_state_path(&fixture.vault),
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )
        .unwrap();
        let policy = fixture.daemon.connector_policy();
        assert_eq!(policy.mode, "disabled");
        assert!(!policy.enabled);
        assert_eq!(policy.state.as_str(), "corrupt");
    }

    #[test]
    fn policy_uninitialized_configured_fresh_off_and_enabled_no_config() {
        // Fresh unconfigured: Uninitialized + not configured = off, not blocked.
        let fresh = Fixture::new(false);
        let policy = fresh.daemon.connector_policy();
        assert_eq!(policy.mode, "off");
        assert!(!policy.enabled);
        assert!(!policy.blocked);
        assert_eq!(policy.state.as_str(), "uninitialized");

        // Passphrase-only configured: fail closed disabled/uninitialized.
        let pass_only = Fixture::new(false);
        let pass = pass_only.vault.parent().unwrap().join("passphrase");
        std::fs::write(&pass, format!("{PASS}\n")).unwrap();
        std::fs::set_permissions(&pass, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
        let policy = pass_only.daemon.connector_policy();
        assert!(policy.configured);
        assert!(policy.blocked);
        assert_eq!(policy.mode, "disabled");
        assert!(!policy.enabled);
        assert_eq!(policy.state.as_str(), "uninitialized");

        // Enabled switch but no vault/passphrase config: mode off, enabled false.
        let no_config = Fixture::new(false);
        write_switch_state(&no_config.vault, true, NOW).unwrap();
        let policy = no_config.daemon.connector_policy();
        assert!(!policy.configured);
        assert!(!policy.blocked);
        assert_eq!(policy.mode, "off");
        assert!(!policy.enabled);
        assert_eq!(policy.state.as_str(), "enabled");
        let diag = no_config.daemon.connector_diagnostics();
        assert_eq!(diag.mode, "off");
        assert!(!diag.connector_enabled);
        assert_eq!(diag.switch_state, "enabled");
    }

    #[test]
    fn create_holds_shared_gate_linearization_and_inverse_fails() {
        let fixture = Fixture::new(true);
        let preview = fixture.preview();
        let daemon = fixture.daemon.clone();
        let vault = fixture.vault.clone();
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let create_thread = thread::spawn(move || {
            set_create_test_hook(Some(Box::new(move |phase, _vault, _grant| {
                if phase == CreateTestPhase::AfterInsertBeforeRevalidate {
                    started_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                }
            })));
            let result = daemon.create_connector_grant(
                "prg_peer",
                &preview.grant_id,
                &preview.account_handle,
                &preview.action_id,
                preview.max_window_ms,
                preview.max_uses,
                preview.created_at_ms,
                preview.expires_at_ms,
                &preview.grant_hash,
                None,
                NOW,
            );
            set_create_test_hook(None);
            result
        });
        started_rx.recv().unwrap();
        let vault_for_excl = vault.clone();
        let (excl_tx, excl_rx) = mpsc::channel();
        let excl_thread = thread::spawn(move || {
            let result = peergent_connector::StopExclusive::lock_for_transition(&vault_for_excl);
            excl_tx.send(result.map(|(guard, _)| guard)).unwrap();
        });
        // Exclusive transition must wait while create holds the shared gate.
        thread::sleep(Duration::from_millis(150));
        assert!(
            excl_rx.try_recv().is_err(),
            "exclusive acquired during create"
        );
        release_tx.send(()).unwrap();
        let created = create_thread.join().unwrap().unwrap();
        let exclusive = excl_rx.recv().unwrap().unwrap();
        drop(exclusive);
        excl_thread.join().unwrap();
        let diag = fixture.daemon.connector_diagnostics();
        assert_eq!(diag.grants_active, 1);
        let created_audits: Vec<_> = fixture
            .audit_events_named("connector_grant_created")
            .into_iter()
            .filter(|entry| entry.detail_json.contains(&created.grant_id))
            .collect();
        assert_eq!(created_audits.len(), 1);

        // Inverse: create while exclusive held returns ActionUnavailable, no row.
        let preview2 = fixture.preview();
        let (exclusive, _) =
            peergent_connector::StopExclusive::lock_for_transition(&fixture.vault).unwrap();
        let err = fixture
            .create_from_preview(&preview2, Some(&created.grant_id), NOW + 1)
            .unwrap_err();
        assert!(action_unavailable(err));
        drop(exclusive);
        assert!(
            fixture
                .daemon
                .lock_store()
                .unwrap()
                .get_connector_grant(&preview2.grant_id)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn create_epoch_raw_toggle_rejects_and_rolls_back_without_created_audit() {
        let fixture = Fixture::new(true);
        let preview = fixture.preview();
        let new_nonce = "b".repeat(64);
        let nonce_for_hook = new_nonce.clone();
        set_create_test_hook(Some(Box::new(move |phase, vault, _grant| {
            if phase == CreateTestPhase::AfterInsertBeforeRevalidate {
                // Raw state rewrite bypassing the held shared gate: lock inode
                // stays valid, but generation+nonce epoch changes.
                let state_path = switch_state_path(vault);
                let raw = format!(
                    "{{\"version\":1,\"enabled\":true,\"generation\":999,\"nonce\":\"{nonce_for_hook}\",\"changed_at_ms\":123}}"
                );
                std::fs::write(&state_path, raw).unwrap();
                std::fs::set_permissions(
                    &state_path,
                    std::os::unix::fs::PermissionsExt::from_mode(0o600),
                )
                .unwrap();
            }
        })));
        let err = fixture
            .create_from_preview(&preview, None, NOW)
            .unwrap_err();
        set_create_test_hook(None);
        assert!(action_unavailable(err));
        let row = fixture
            .daemon
            .lock_store()
            .unwrap()
            .get_connector_grant(&preview.grant_id)
            .unwrap()
            .unwrap();
        assert!(row.revoked_at_ms.is_some());
        assert_eq!(
            row.revoke_reason,
            Some(peergent_core::ConnectorGrantRevokeReason::HumanRevoked)
        );
        assert!(
            fixture
                .audit_events_named("connector_grant_created")
                .is_empty()
        );
        let revoked = fixture.audit_events_named("connector_grant_revoked");
        assert_eq!(revoked.len(), 1);
        assert!(revoked[0].detail_json.contains(&preview.grant_id));
        let policy = fixture.daemon.connector_policy();
        assert_eq!(policy.state.as_str(), "enabled");
        assert_eq!(policy.state.generation(), Some(999));
        assert_eq!(policy.state.nonce(), Some(new_nonce.as_str()));
    }

    #[test]
    fn create_revoke_account_during_hook_finalize_false_no_extra_revoke() {
        let fixture = Fixture::new(true);
        let preview = fixture.preview();
        let daemon = fixture.daemon.clone();
        let account = fixture.account.clone();
        let hook_daemon = daemon.clone();
        let hook_account = account.clone();
        set_create_test_hook(Some(Box::new(move |phase, _vault, _grant| {
            if phase == CreateTestPhase::AfterInsertBeforeRevalidate {
                hook_daemon
                    .revoke_connector_grants_for_account(&hook_account, NOW + 5)
                    .unwrap();
            }
        })));
        let err = fixture
            .create_from_preview(&preview, None, NOW)
            .unwrap_err();
        set_create_test_hook(None);
        assert!(action_unavailable(err));
        let row = daemon
            .lock_store()
            .unwrap()
            .get_connector_grant(&preview.grant_id)
            .unwrap()
            .unwrap();
        assert_eq!(
            row.revoke_reason,
            Some(peergent_core::ConnectorGrantRevokeReason::AccountRevoked)
        );
        assert!(
            fixture
                .audit_events_named("connector_grant_created")
                .is_empty()
        );
        let revoked = fixture.audit_events_named("connector_grant_revoked");
        assert_eq!(revoked.len(), 1);
        assert!(revoked[0].detail_json.contains("account_revoked"));
    }

    #[test]
    fn create_created_audit_trigger_failure_rolls_back_and_generic_maps_rollback_failed() {
        let fixture = Fixture::new(true);
        let old = fixture.create_grant(NOW);
        let preview = fixture.preview();
        fixture.install_trigger(
            "CREATE TRIGGER fail_audit BEFORE INSERT ON audit_log WHEN NEW.event = 'connector_grant_created' BEGIN SELECT RAISE(ABORT, 'audit fail'); END;",
        );
        let err = fixture
            .create_from_preview(&preview, Some(&old.grant_id), NOW + 10)
            .unwrap_err();
        fixture.drop_trigger();
        assert!(action_unavailable(err));
        let new_row = fixture
            .daemon
            .lock_store()
            .unwrap()
            .get_connector_grant(&preview.grant_id)
            .unwrap()
            .unwrap();
        assert!(new_row.revoked_at_ms.is_some());
        assert_eq!(
            new_row.revoke_reason,
            Some(peergent_core::ConnectorGrantRevokeReason::HumanRevoked)
        );
        let created = fixture.audit_events_named("connector_grant_created");
        assert!(
            !created
                .iter()
                .any(|e| e.detail_json.contains(&preview.grant_id))
        );
        let superseded = fixture.audit_events_named("connector_grant_superseded");
        assert!(
            superseded
                .iter()
                .any(|e| e.detail_json.contains(&old.grant_id))
        );
        let revoked = fixture.audit_events_named("connector_grant_revoked");
        assert!(
            revoked
                .iter()
                .any(|e| e.detail_json.contains(&preview.grant_id))
        );

        // Generic audit trigger, no prior active grant: create tx commits (no
        // audit inside), finalize fails, rollback audit fails -> ConnectorRollbackFailed.
        let fixture2 = Fixture::new(true);
        let preview2 = fixture2.preview();
        fixture2.install_trigger(
            "CREATE TRIGGER fail_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT, 'audit fail'); END;",
        );
        let err = fixture2
            .create_from_preview(&preview2, None, NOW)
            .unwrap_err();
        fixture2.drop_trigger();
        assert!(matches!(err, DaemonError::ConnectorRollbackFailed));
        let residual = fixture2
            .daemon
            .lock_store()
            .unwrap()
            .get_connector_grant(&preview2.grant_id)
            .unwrap()
            .unwrap();
        assert!(residual.revoked_at_ms.is_none());
        // Operator cleanup via revoke-all succeeds once audit system works.
        assert_eq!(
            fixture2
                .daemon
                .revoke_all_connector_grants(NOW + 20)
                .unwrap(),
            1
        );
    }

    #[test]
    fn create_successful_replacement_audit_order_superseded_then_created() {
        let fixture = Fixture::new(true);
        let old = fixture.create_grant(NOW);
        let preview = fixture.preview();
        let new = fixture
            .create_from_preview(&preview, Some(&old.grant_id), NOW + 10)
            .unwrap();
        let events = fixture.daemon.audit_events().unwrap();
        let superseded_pos = events
            .iter()
            .position(|e| {
                e.event == "connector_grant_superseded" && e.detail_json.contains(&old.grant_id)
            })
            .unwrap();
        let created_pos = events
            .iter()
            .position(|e| {
                e.event == "connector_grant_created" && e.detail_json.contains(&new.grant_id)
            })
            .unwrap();
        assert!(superseded_pos < created_pos);
        assert_eq!(superseded_pos + 1, created_pos);
    }

    #[test]
    fn switch_audit_helpers_closed_keys_and_account_revoke_preserves_signature() {
        let fixture = Fixture::new(true);
        let _grant = fixture.create_grant(NOW);
        let actor = fixture.daemon.agent_id().to_string();
        fixture
            .daemon
            .audit_connector_switch_disabled(3, 1, false, true, NOW + 1)
            .unwrap();
        fixture
            .daemon
            .audit_connector_switch_enabled(4, 0, true, false, NOW + 2)
            .unwrap();
        let events = fixture.daemon.audit_events().unwrap();
        let disabled = events
            .iter()
            .find(|e| e.event == "connector_switch_disabled")
            .unwrap();
        let detail: serde_json::Value = serde_json::from_str(&disabled.detail_json).unwrap();
        assert_eq!(detail["generation"], serde_json::json!(3));
        assert_eq!(detail["grants_revoked"], serde_json::json!(1));
        assert_eq!(detail["already_disabled"], serde_json::json!(false));
        assert_eq!(detail["repaired_corrupt_state"], serde_json::json!(true));
        assert_eq!(disabled.actor, actor);
        let enabled = events
            .iter()
            .find(|e| e.event == "connector_switch_enabled")
            .unwrap();
        let detail: serde_json::Value = serde_json::from_str(&enabled.detail_json).unwrap();
        assert_eq!(detail["generation"], serde_json::json!(4));
        assert_eq!(detail["grants_revoked"], serde_json::json!(0));
        assert_eq!(detail["already_enabled"], serde_json::json!(true));
        assert_eq!(detail["repaired_corrupt_state"], serde_json::json!(false));
        let ids: Vec<String> = fixture
            .daemon
            .revoke_connector_grants_for_account(&fixture.account, NOW + 3)
            .unwrap();
        assert_eq!(ids.len(), 1);
    }
}
