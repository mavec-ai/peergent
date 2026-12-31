use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EndpointDto {
    Tcp {
        addr: String,
    },
    Iroh {
        #[serde(rename = "endpointId")]
        endpoint_id: String,
        #[serde(rename = "relayUrl")]
        relay_url: Option<String>,
        #[serde(rename = "directAddrs")]
        direct_addrs: Vec<String>,
    },
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PartDto {
    Text {
        text: String,
    },
    File {
        name: String,
        sha256: String,
        mime: String,
        size: u64,
    },
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConstraintsDto {
    pub time_window_start_ms: Option<u64>,
    pub time_window_end_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserMessageView {
    pub id: String,
    pub relationship_id: String,
    pub peer_agent_id: String,
    pub kind: String,
    pub text: String,
    pub created_at_ms: u64,
    pub reply_to_approval_id: Option<String>,
    pub reply_to_proposal_id: Option<String>,
    pub quote_hash: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerView {
    pub agent_id: String,
    pub display_name: String,
    pub relationship_id: String,
    pub state: String,
    pub preset: String,
    pub key_state: String,
    pub legacy_v2: bool,
    pub peer_key_generation: u32,
    pub ml_dsa_fingerprint: String,
    pub endpoints: Vec<EndpointDto>,
    pub space_only: bool,
    pub generation: u64,
    pub revision: u64,
    pub started_at_ms: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub can_detach: bool,
    pub can_resume: bool,
    pub can_revoke: bool,
    pub pending_approvals: usize,
    pub active_job_count: usize,
    pub inbound_listener_active: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerResponse {
    pub peer: PeerView,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeersResponse {
    pub peers: Vec<PeerView>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalView {
    pub approval_id: String,
    pub relationship_id: String,
    pub peer_agent_id: String,
    pub peer_display_name: String,
    pub draft_hash: String,
    pub capability: String,
    pub data_classes: Vec<String>,
    pub parts: Vec<PartDto>,
    pub trigger: String,
    pub reason: Option<String>,
    pub status: String,
    pub created_at_ms: u64,
    pub resolved_at_ms: Option<u64>,
    pub integrity_ok: bool,
    pub blocked_reason: Option<String>,
    pub quick_reply_provenance: Option<ApprovalQuickReplyProvenanceView>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalQuickReplyProvenanceView {
    pub choice_id: String,
    pub template_hash: String,
    pub template_status: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalsResponse {
    pub approvals: Vec<ApprovalView>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalResponse {
    pub approval: ApprovalView,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleView {
    pub id: String,
    pub relationship_id: String,
    pub effect: String,
    pub capabilities: Vec<String>,
    pub data_classes: Vec<String>,
    pub constraints: ConstraintsDto,
    pub text: String,
    pub source_quote_hash: Option<String>,
    pub created_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub expired: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProposalOriginDto {
    Authoring,
    Setup {
        option: u8,
    },
    Promotion {
        #[serde(rename = "approvalIds")]
        approval_ids: Vec<String>,
    },
    Edit {
        #[serde(rename = "previousProposalId")]
        previous_proposal_id: String,
    },
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProposalScopeLimitDto {
    pub effect: String,
    pub capabilities: Vec<String>,
    pub data_classes: Vec<String>,
    pub expires_at_ms: Option<u64>,
    pub allow_permanent: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProposalView {
    pub proposal_id: String,
    pub proposal_hash: String,
    pub relationship_id: String,
    pub peer_agent_id: String,
    pub peer_display_name: String,
    pub status: String,
    pub origin: ProposalOriginDto,
    pub setup_group: Option<String>,
    pub original_request: String,
    pub effect: String,
    pub capabilities: Vec<String>,
    pub data_classes: Vec<String>,
    pub constraints: ConstraintsDto,
    pub expires_at_ms: Option<u64>,
    pub expiry_basis: String,
    pub rule_text: String,
    pub source_message_id: String,
    pub source_quote_hash: String,
    pub scope_limit: ProposalScopeLimitDto,
    pub replaces: Option<String>,
    pub created_at_ms: u64,
    pub resolved_at_ms: Option<u64>,
    pub confirmed_rule_id: Option<String>,
    pub expired: bool,
    pub existing_rule_covers: bool,
    pub actionable: bool,
    pub source_message: Option<UserMessageView>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SuggestionView {
    pub id: String,
    pub relationship_id: String,
    pub peer_agent_id: String,
    pub peer_display_name: String,
    pub effect: String,
    pub capabilities: Vec<String>,
    pub data_classes: Vec<String>,
    pub approved_count: usize,
    pub approval_ids: Vec<String>,
    pub max_expiry_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SetupSummaryView {
    pub existing_rule_count: usize,
    pub pending_approval_count: usize,
    pub expired_pending_count: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SetupOptionView {
    pub proposal: ProposalView,
    pub already_covered: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SetupView {
    pub relationship_id: String,
    pub peer_agent_id: String,
    pub peer_display_name: String,
    pub preset: String,
    pub existing_rule_count: usize,
    pub pending_approval_count: usize,
    pub expired_pending_count: usize,
    pub options: Vec<SetupOptionView>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RulesResponse {
    pub rules: Vec<RuleView>,
    pub proposals: Vec<ProposalView>,
    pub suggestions: Vec<SuggestionView>,
    pub setup_summary: SetupSummaryView,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JobView {
    pub id: String,
    pub relationship_id: String,
    pub peer_agent_id: String,
    pub kind: String,
    pub status: String,
    pub effective_status: String,
    pub task: String,
    pub trigger: String,
    pub max_triggers: u32,
    pub triggers_used: u32,
    pub expires_at_ms: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JobsResponse {
    pub jobs: Vec<JobView>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MessageView {
    pub message_id: String,
    pub direction: String,
    pub kind: String,
    pub ts_ms: u64,
    pub created_at_ms: u64,
    pub from: String,
    pub to: String,
    pub parts: Vec<PartDto>,
    pub inbound_flags: Vec<String>,
    pub legacy_v2: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MessagesResponse {
    pub messages: Vec<MessageView>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserMessagesResponse {
    pub messages: Vec<UserMessageView>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntryView {
    pub seq: i64,
    pub ts_ms: u64,
    pub actor: String,
    pub event: String,
    pub detail_json: String,
    pub detail: Option<Value>,
    pub prev_hash: String,
    pub hash: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditResponse {
    pub entries: Vec<AuditEntryView>,
    pub total_matched: usize,
    pub limit: usize,
    pub event_options: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditVerifyResponse {
    pub ok: bool,
    pub entries: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PostboxOutboxDto {
    pub pending: usize,
    pub deposited: usize,
    pub withdraw_pending: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InboundListenerView {
    pub listener_id: String,
    pub peer_agent_id: String,
    pub relationship_id: String,
    pub endpoints: Vec<EndpointDto>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OutboundPolicyDetailView {
    pub free_text: String,
    pub quick_replies: String,
    pub flagged_inbound: String,
    pub acp_quick_replies: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusView {
    pub agent_id: String,
    pub display_name: String,
    pub key_generation: u32,
    pub device_id: String,
    pub device_name: String,
    pub devices_active: usize,
    pub keystore_version: u8,
    pub legacy_keystore: bool,
    pub pq_key_origin: String,
    pub legacy_pq_keys: bool,
    pub root_pq_origin: String,
    pub legacy_root_keys: bool,
    pub protocol_version: u32,
    pub version: String,
    pub outbound_policy: String,
    pub outbound_policy_detail: OutboundPolicyDetailView,
    pub quick_replies_active: usize,
    pub review_mode: String,
    pub broker_mode: String,
    pub connector_mode: String,
    pub connector_enabled: bool,
    pub connector_switch_state: String,
    pub connector_grants_active: usize,
    pub acp_mode: String,
    pub postbox_mode: String,
    pub postbox_outbox: PostboxOutboxDto,
    pub peer_count: usize,
    pub active_peer_count: usize,
    pub pending_approvals: usize,
    pub stale_pending_approvals: usize,
    pub pending_proposals: usize,
    pub active_jobs: usize,
    pub inbound_listeners: Vec<InboundListenerView>,
    pub server_time_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorAuditView {
    pub ok: bool,
    pub entries: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorCheck {
    pub id: String,
    pub label: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorView {
    pub status: StatusView,
    pub audit: DoctorAuditView,
    pub keystore_exists: bool,
    pub connectors: ConnectorDiagnosticsView,
    pub checks: Vec<DoctorCheck>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectorDiagnosticsView {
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

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickReplyTemplateView {
    pub choice_id: String,
    pub relationship_id: String,
    pub peer_agent_id: String,
    pub peer_display_name: String,
    pub label: String,
    pub text: String,
    pub template_hash: String,
    pub draft_hash: String,
    pub capability: String,
    pub data_classes: Vec<String>,
    pub max_uses: u32,
    pub uses_count: u32,
    pub remaining_uses: u32,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub revoked_at_ms: Option<u64>,
    pub revoke_reason: Option<String>,
    pub integrity_ok: bool,
    pub status: String,
    pub usable: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FlagLatchView {
    pub relationship_id: String,
    pub flagged_message_id: String,
    pub set_at_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TemplatesResponse {
    pub templates: Vec<QuickReplyTemplateView>,
    pub flagged_inbound: Option<FlagLatchView>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TemplatePreviewView {
    pub label: String,
    pub text: String,
    pub label_chars: usize,
    pub text_chars: usize,
    pub data_classes: Vec<String>,
    pub max_uses: u32,
    pub expires_in_hours: u64,
    pub expires_at_ms: u64,
    pub template_hash: String,
    pub draft_hash: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TemplatePreviewResponse {
    pub preview: TemplatePreviewView,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TemplateResponse {
    pub template: QuickReplyTemplateView,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TemplateRevokeResponse {
    pub template: QuickReplyTemplateView,
    pub already_revoked: bool,
    pub cancelled_outbox: usize,
    pub pending_holds: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FlagsClearResponse {
    pub cleared: bool,
    pub latch: Option<FlagLatchView>,
}

// ---- pairing DTOs (manager populated in Task 4) ----

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct PairingSasView {
    pub display: String,
    pub digits: String,
    pub words: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct PairingPeerView {
    pub display_name: String,
    pub agent_id: String,
    pub key_generation: u32,
    pub ml_dsa_fingerprint: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct PairingReplacementView {
    pub old_rel_id: String,
    pub new_rel_id: String,
    pub old_key_generation: u32,
    pub new_key_generation: u32,
    pub keys_rotated: bool,
    pub pq_keys_changed: bool,
    pub old_ml_dsa_fingerprint: String,
    pub new_ml_dsa_fingerprint: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct PairingPromptView {
    pub sas: PairingSasView,
    pub peer: PairingPeerView,
    pub replacement: Option<PairingReplacementView>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct PairingErrorView {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct PairingSessionView {
    pub session_id: String,
    pub role: String,
    pub state: String,
    pub invite_link: Option<String>,
    pub expires_at_ms: Option<u64>,
    pub prompt: Option<PairingPromptView>,
    pub peer: Option<PeerView>,
    pub inbound_endpoints: Option<Vec<EndpointDto>>,
    pub error: Option<PairingErrorView>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct PairingSessionsResponse {
    pub sessions: Vec<PairingSessionView>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct PairingSessionResponse {
    pub session: PairingSessionView,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProposalResponse {
    pub proposal: ProposalView,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfirmProposalResponse {
    pub rule: RuleView,
    pub proposal: ProposalView,
    pub superseded_setup: Vec<ProposalView>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleDeleteResponse {
    pub deleted: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SetupResponse {
    pub view: SetupView,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolveOutcomeView {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApproveResponse {
    pub outcome: ResolveOutcomeView,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OutcomeResponse {
    pub outcome: ResolveOutcomeView,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JobResponse {
    pub job: JobView,
}
