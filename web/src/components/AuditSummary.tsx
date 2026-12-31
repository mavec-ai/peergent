import { CopyButton } from "@/components/CopyButton";
import { displaySafeLine, displaySafeText } from "@/lib/display";
import type { AuditEntryView } from "@/lib/types";

const EVENT_LABELS: Record<string, string> = {
  template_created: "Quick reply created",
  template_revoked: "Quick reply revoked",
  template_use_lost: "Quick-reply delivery state lost after send",
  inbound_flag_latch_set: "Flagged-inbound hold set",
  inbound_flag_latch_cleared: "Flagged-inbound hold cleared",
  inbound_flag_latch_clear_conflict: "Flagged-inbound hold clear conflict",
  message_id_collision: "Inbound message id collision",
  draft_held: "Draft held for human approval",
  draft_sent: "Draft sent",
  draft_denied: "Draft denied",
  draft_blocked: "Draft blocked",
  draft_queued: "Draft queued for delivery",
  draft_delivery_failed: "Draft delivery failed",
  approval_approved: "Held draft approved by human",
  approval_denied: "Held draft denied by human",
  approval_dropped: "Held draft dropped by human",
  approval_delivery_failed: "Approved draft delivery failed",
  approval_citation_rejected: "Approval citation rejected",
  approval_claim_lost: "Approval claim lost",
  approvals_recovered: "Stale in-flight approvals recovered",
  relationship_paused: "Connection detached (paused)",
  relationship_resumed: "Connection re-attached (resumed)",
  relationship_revoked: "Connection revoked",
  relationship_superseded: "Relationship superseded by re-pairing",
  relationship_mode_changed: "Outbound mode changed",
  relationship_preset_changed: "Trust preset changed",
  invite_created: "Pairing invite created",
  pairing_completed: "Pairing completed",
  pairing_complete_failed: "Pairing completion failed",
  pairing_rejected: "Pairing rejected",
  rule_set: "Rule created",
  rule_deleted: "Rule deleted",
  rule_proposal_created: "Rule preview created",
  rule_proposal_edited: "Rule preview edited",
  rule_proposal_rejected: "Rule preview rejected",
  rule_proposal_superseded: "Rule preview superseded",
  rule_confirmed: "Rule confirmed",
  rule_confirmation_rejected: "Rule confirmation rejected",
  rule_setup_options_created: "Setup rule options created",
  setup_option_confirmed: "Setup option confirmed",
  ongoing_job_created: "Reply-watch job created",
  ongoing_job_cancelled: "Reply-watch job cancelled",
  ongoing_job_expired: "Reply-watch job expired",
  ongoing_job_triggered: "Reply-watch job triggered",
  ongoing_job_suppressed: "Reply-watch job suppressed",
  ongoing_job_exhausted: "Reply-watch job exhausted",
  message_received: "Message received",
  message_duplicate: "Duplicate message ignored",
  inbound_flagged: "Inbound message flagged",
  inbound_rejected: "Inbound message rejected",
  broker_drafted: "Broker drafted a reply",
  broker_failed: "Broker draft failed",
  broker_suppressed: "Broker draft suppressed",
  broker_no_reply: "Broker chose no reply",
  broker_tool_used: "Broker used a tool",
  broker_tool_denied: "Broker tool call denied",
  connector_account_linked: "Connector account linked",
  connector_account_revoked: "Connector account revoked",
  connector_grant_created: "Connector action grant created",
  connector_grant_superseded: "Connector action grant superseded",
  connector_grant_revoked: "Connector action grant revoked",
  connector_action_used: "Connector action executed",
  connector_action_denied: "Connector action denied",
  connector_action_failed: "Connector action failed",
  connector_switch_disabled: "Connector emergency stop engaged",
  connector_switch_enabled: "Connector actions re-enabled",
  acp_drafted: "ACP agent drafted a reply",
  acp_failed: "ACP agent failed",
  acp_no_reply: "ACP agent chose no reply",
  acp_permission_denied: "ACP permission denied",
  postbox_deposited: "Message deposited to Postbox",
  postbox_deposit_failed: "Postbox deposit failed",
  postbox_deposited_notified: "Postbox deposit notified",
  postbox_received: "Postbox message received",
  postbox_rejected: "Postbox message rejected",
  postbox_fetch_failed: "Postbox fetch failed",
  postbox_ack_failed: "Postbox acknowledgement failed",
  postbox_queued: "Message queued for Postbox",
  postbox_queue_failed: "Postbox queue failed",
  postbox_outbox_cancelled: "Postbox outbox message cancelled",
  postbox_outbox_expired: "Postbox outbox message expired",
  postbox_withdrawn: "Postbox message withdrawn",
  postbox_withdraw_failed: "Postbox withdrawal failed",
  identity_pq_migrated: "Post-quantum identity keys migrated",
  device_enrolled: "Device enrolled",
  backup_created: "Backup created",
};

function scalar(value: unknown): string | null {
  if (typeof value === "string") return value.length > 0 ? value : null;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return null;
}

function detailFacts(entry: AuditEntryView): string[] {
  if (entry.detail === null || typeof entry.detail !== "object" || Array.isArray(entry.detail)) return [];
  const detail = entry.detail as Record<string, unknown>;
  const facts: string[] = [];
  const push = (label: string, key: string, max = 90) => {
    const value = scalar(detail[key]);
    if (value !== null) facts.push(`${label} ${displaySafeLine(value, max)}`);
  };
  push("mode", "mode", 32);
  push("preset", "preset", 32);
  push("trigger", "trigger", 48);
  push("op", "op", 32);
  push("reason", "reason", 120);
  push("error", "error", 120);
  if (scalar(detail.count) !== null) facts.push(`count ${scalar(detail.count)}`);
  if (scalar(detail.recovered) !== null) facts.push(`recovered ${scalar(detail.recovered)}`);
  if (scalar(detail.option) !== null) facts.push(`option ${scalar(detail.option)}`);
  if (scalar(detail.max_triggers) !== null) facts.push(`max triggers ${scalar(detail.max_triggers)}`);
  push("choice", "choice_id", 64);
  push("use", "use_id", 64);
  push("kind", "kind", 48);
  push("via", "via", 32);
  push("job", "job_id", 40);
  push("approval", "approval_id", 40);
  push("rule", "rule_id", 40);
  push("peer", "peer_agent_id", 40);
  push("rel", "rel_id", 40);
  push("reason(s)", "reasons", 80);
  return facts;
}

/** Human-readable summary; always falls back to the raw event name. */
export function humanizeAuditEntry(entry: AuditEntryView): string {
  const label = EVENT_LABELS[entry.event] ?? entry.event;
  const facts = detailFacts(entry);
  return facts.length > 0 ? `${label} — ${facts.join(" · ")}` : label;
}

/** Pretty-printed detail JSON for display, sanitized by the caller/renderer. */
export function auditDetailText(entry: AuditEntryView): string {
  if (entry.detail !== null) {
    try {
      return JSON.stringify(entry.detail, null, 2);
    } catch {
      return entry.detailJson;
    }
  }
  return entry.detailJson;
}

export function AuditDetail({ entry }: { entry: AuditEntryView }) {
  const json = auditDetailText(entry);
  return (
    <div className="space-y-2">
      <div>
        <div className="mb-1 flex items-center justify-between gap-2">
          <span className="font-mono text-[10px] tracking-[0.1em] text-muted uppercase">Detail JSON</span>
          <CopyButton value={entry.detailJson} label="Copy raw detail JSON" />
        </div>
        <pre className="max-h-72 overflow-auto rounded-[8px] border border-border bg-surface px-3 py-2.5 font-mono text-[11px] leading-[1.55] break-words whitespace-pre-wrap text-text">
          {displaySafeText(json)}
        </pre>
      </div>
      <dl className="grid gap-x-3 gap-y-1.5 font-mono text-[10px] sm:grid-cols-[84px_1fr]">
        <dt className="self-center text-muted">Prev hash</dt>
        <dd className="flex min-w-0 items-center gap-1 break-all text-text">
          <span>{displaySafeText(entry.prevHash)}</span>
          <CopyButton value={entry.prevHash} label="Copy previous audit hash" />
        </dd>
        <dt className="self-center text-muted">Hash</dt>
        <dd className="flex min-w-0 items-center gap-1 break-all text-text">
          <span>{displaySafeText(entry.hash)}</span>
          <CopyButton value={entry.hash} label="Copy audit hash" />
        </dd>
      </dl>
    </div>
  );
}
