export type EndpointDto =
  | { type: "tcp"; addr: string }
  | { type: "iroh"; endpointId: string; relayUrl: string | null; directAddrs: string[] };

export type PartDto =
  | { type: "text"; text: string }
  | { type: "file"; name: string; sha256: string; mime: string; size: number };

export interface ConstraintsDto {
  timeWindowStartMs: number | null;
  timeWindowEndMs: number | null;
}

export type UserMessageKind =
  | "chat_message"
  | "approval_reply"
  | "rule_request"
  | "rule_edit_request"
  | "rule_confirmation"
  | "setup_request"
  | "promotion_request";

export interface UserMessageView {
  id: string;
  relationshipId: string;
  peerAgentId: string;
  kind: UserMessageKind;
  text: string;
  createdAtMs: number;
  replyToApprovalId: string | null;
  replyToProposalId: string | null;
  quoteHash: string;
}

export type PeerState = "pending" | "accepted" | "connecting" | "active" | "paused" | "revoked" | "expired";
export type TrustPreset = "restricted" | "collaborator" | "trusted";
export type RelationshipMode = "mediated" | "direct";

export interface PeerView {
  agentId: string;
  displayName: string;
  relationshipId: string;
  state: PeerState;
  preset: TrustPreset;
  mode: RelationshipMode;
  lowerSecurityTier: boolean;
  keyState: string;
  legacyV2: boolean;
  peerKeyGeneration: number;
  mlDsaFingerprint: string;
  endpoints: EndpointDto[];
  spaceOnly: boolean;
  generation: number;
  revision: number;
  startedAtMs: number;
  createdAtMs: number;
  updatedAtMs: number;
  canDetach: boolean;
  canResume: boolean;
  canRevoke: boolean;
  pendingApprovals: number;
  activeJobCount: number;
  inboundListenerActive: boolean;
}

export type ApprovalStatus = "pending" | "sending" | "approved" | "denied" | "dropped";
export type BlockedReason = "relationship_paused" | "relationship_inactive" | "relationship_superseded";

export interface ApprovalView {
  approvalId: string;
  relationshipId: string;
  peerAgentId: string;
  peerDisplayName: string;
  draftHash: string;
  capability: string;
  dataClasses: string[];
  parts: PartDto[];
  trigger: string;
  reason: string | null;
  status: ApprovalStatus;
  createdAtMs: number;
  resolvedAtMs: number | null;
  integrityOk: boolean;
  blockedReason: BlockedReason | null;
}

export type RuleEffect = "allow" | "deny" | "ask";

export interface RuleView {
  id: string;
  relationshipId: string;
  effect: RuleEffect;
  capabilities: string[];
  dataClasses: string[];
  constraints: ConstraintsDto;
  text: string;
  sourceQuoteHash: string | null;
  createdAtMs: number;
  expiresAtMs: number | null;
  expired: boolean;
}

export type ProposalOriginDto =
  | { kind: "authoring" }
  | { kind: "setup"; option: number }
  | { kind: "promotion"; approvalIds: string[] }
  | { kind: "edit"; previousProposalId: string };

export interface ProposalScopeLimitDto {
  effect: RuleEffect;
  capabilities: string[];
  dataClasses: string[];
  expiresAtMs: number | null;
  allowPermanent: boolean;
}

export type ProposalStatus = "pending" | "confirmed" | "rejected" | "superseded";
export type ExpiryBasis = "explicit" | "default_24h" | "permanent";

export interface ProposalView {
  proposalId: string;
  proposalHash: string;
  relationshipId: string;
  peerAgentId: string;
  peerDisplayName: string;
  status: ProposalStatus;
  origin: ProposalOriginDto;
  setupGroup: string | null;
  originalRequest: string;
  effect: RuleEffect;
  capabilities: string[];
  dataClasses: string[];
  constraints: ConstraintsDto;
  expiresAtMs: number | null;
  expiryBasis: ExpiryBasis;
  ruleText: string;
  sourceMessageId: string;
  sourceQuoteHash: string;
  scopeLimit: ProposalScopeLimitDto;
  replaces: string | null;
  createdAtMs: number;
  resolvedAtMs: number | null;
  confirmedRuleId: string | null;
  expired: boolean;
  existingRuleCovers: boolean;
  directMode: boolean;
  actionable: boolean;
  sourceMessage: UserMessageView | null;
}

export interface SuggestionView {
  id: string;
  relationshipId: string;
  peerAgentId: string;
  peerDisplayName: string;
  effect: RuleEffect;
  capabilities: string[];
  dataClasses: string[];
  approvedCount: number;
  approvalIds: string[];
  maxExpiryMs: number;
}

export interface SetupSummaryView {
  existingRuleCount: number;
  pendingApprovalCount: number;
  expiredPendingCount: number;
  directModeWarning: boolean;
}

export interface RulesResponse {
  rules: RuleView[];
  proposals: ProposalView[];
  suggestions: SuggestionView[];
  setupSummary: SetupSummaryView;
}

export interface SetupOptionView {
  proposal: ProposalView;
  alreadyCovered: boolean;
}

export interface SetupView {
  relationshipId: string;
  peerAgentId: string;
  peerDisplayName: string;
  preset: TrustPreset;
  mode: RelationshipMode;
  existingRuleCount: number;
  pendingApprovalCount: number;
  directModeWarning: boolean;
  expiredPendingCount: number;
  options: SetupOptionView[];
}

export type JobStatus = "active" | "cancelled" | "exhausted" | "expired";

export interface JobView {
  id: string;
  relationshipId: string;
  peerAgentId: string;
  kind: "reply_watch";
  status: JobStatus;
  effectiveStatus: JobStatus;
  task: string;
  trigger: string;
  maxTriggers: number;
  triggersUsed: number;
  expiresAtMs: number;
  createdAtMs: number;
  updatedAtMs: number;
}

export interface MessageView {
  messageId: string;
  direction: "inbound" | "outbound";
  kind: "message" | "ack" | "receipt" | "control";
  tsMs: number;
  createdAtMs: number;
  from: string;
  to: string;
  parts: PartDto[];
  inboundFlags: string[];
  legacyV2: boolean;
}

export interface AuditEntryView {
  seq: number;
  tsMs: number;
  actor: string;
  event: string;
  detailJson: string;
  detail: unknown | null;
  prevHash: string;
  hash: string;
}

export interface AuditResponse {
  entries: AuditEntryView[];
  totalMatched: number;
  limit: number;
  eventOptions: string[];
}

export interface AuditVerifyResponse {
  ok: boolean;
  entries: number;
}

export interface InboundListenerView {
  listenerId: string;
  peerAgentId: string;
  relationshipId: string;
  endpoints: EndpointDto[];
}

export interface StatusView {
  agentId: string;
  displayName: string;
  keyGeneration: number;
  deviceId: string;
  deviceName: string;
  devicesActive: number;
  keystoreVersion: number;
  legacyKeystore: boolean;
  pqKeyOrigin: string;
  legacyPqKeys: boolean;
  rootPqOrigin: string;
  legacyRootKeys: boolean;
  protocolVersion: number;
  version: string;
  reviewMode: "reviewer" | "strict";
  brokerMode: string;
  acpMode: string;
  postboxMode: "on" | "off";
  postboxOutbox: { pending: number; deposited: number; withdrawPending: number };
  directPeers: number;
  peerCount: number;
  activePeerCount: number;
  pendingApprovals: number;
  stalePendingApprovals: number;
  pendingProposals: number;
  activeJobs: number;
  inboundListeners: InboundListenerView[];
  serverTimeMs: number;
}

export type DoctorCheckStatus = "ok" | "warn" | "fail";
export interface DoctorCheck {
  id: string;
  label: string;
  status: DoctorCheckStatus;
  detail: string;
}

export interface DoctorView {
  status: StatusView;
  audit: { ok: boolean; entries: number | null; error: string | null };
  keystoreExists: boolean;
  checks: DoctorCheck[];
  warnings: string[];
}

export type PairingSessionState =
  | "starting"
  | "waiting"
  | "dialing"
  | "awaiting_confirmation"
  | "pairing"
  | "paired"
  | "rejected"
  | "cancelled"
  | "expired"
  | "failed";

export interface PairingPromptView {
  sas: { display: string; digits: string; words: string[] };
  peer: { displayName: string; agentId: string; keyGeneration: number; mlDsaFingerprint: string };
  replacement: {
    oldRelId: string;
    newRelId: string;
    oldKeyGeneration: number;
    newKeyGeneration: number;
    keysRotated: boolean;
    pqKeysChanged: boolean;
    oldMlDsaFingerprint: string;
    newMlDsaFingerprint: string;
  } | null;
}

export interface PairingSessionView {
  sessionId: string;
  role: "host" | "join";
  state: PairingSessionState;
  inviteLink: string | null;
  expiresAtMs: number | null;
  prompt: PairingPromptView | null;
  peer: PeerView | null;
  inboundEndpoints: EndpointDto[] | null;
  error: { code: string; message: string } | null;
  createdAtMs: number;
  updatedAtMs: number;
}

export interface SessionInfo {
  csrfToken: string;
  agentId: string;
  displayName: string;
  version: string;
  protocolVersion: number;
  expiresAtMs: number;
}

export interface ResolveOutcomeView {
  status: "sent" | "queued" | "denied" | "dropped";
  messageId?: string;
  expiresAtMs?: number;
}

export interface PeersResponse {
  peers: PeerView[];
}
export interface PeerResponse {
  peer: PeerView;
}
export interface MessagesResponse {
  messages: MessageView[];
}
export interface UserMessagesResponse {
  messages: UserMessageView[];
}
export interface ApprovalsResponse {
  approvals: ApprovalView[];
}
export interface ApprovalResponse {
  approval: ApprovalView;
}
export interface JobsResponse {
  jobs: JobView[];
}
export interface JobResponse {
  job: JobView;
}
export interface ProposalResponse {
  proposal: ProposalView;
}
export interface ConfirmProposalResponse {
  rule: RuleView;
  proposal: ProposalView;
  supersededSetup: ProposalView[];
}
export interface SetupResponse {
  view: SetupView;
}
export interface ApproveResponse {
  outcome: ResolveOutcomeView;
  recordedMessage: UserMessageView | null;
}
export interface OutcomeResponse {
  outcome: ResolveOutcomeView;
}
export interface PairingSessionsResponse {
  sessions: PairingSessionView[];
}
export interface PairingSessionResponse {
  session: PairingSessionView;
}
