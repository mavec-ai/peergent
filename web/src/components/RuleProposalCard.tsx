import { AlertTriangle, Check, Pencil, X } from "lucide-react";
import { CopyButton } from "@/components/CopyButton";
import { EffectBadge } from "@/components/RuleCard";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Notice } from "@/components/ui/notice";
import { displaySafeLine, displaySafeText } from "@/lib/display";
import type { ProposalView } from "@/lib/types";
import { effectMeaning, expiryLabel, formatRelative, formatUtc, originLabel } from "@/lib/utils";

export function ProposalStatusBadge({ status }: { status: ProposalView["status"] }) {
  const tone =
    status === "pending" ? "warning" : status === "confirmed" ? "success" : status === "rejected" ? "danger" : "neutral";
  return <Badge tone={tone}>{status}</Badge>;
}

export function RuleProposalCard({
  proposal,
  alreadyCovered = false,
  onConfirm,
  onEdit,
  onReject,
  busy = false,
}: {
  proposal: ProposalView;
  alreadyCovered?: boolean;
  onConfirm?: () => void;
  onEdit?: () => void;
  onReject?: () => void;
  busy?: boolean;
}) {
  const pending = proposal.status === "pending";
  const showActions = pending && (onConfirm || onEdit || onReject);
  const confirmDisabled = !proposal.actionable || busy;
  return (
    <div className="rounded-[10px] border border-border bg-panel">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-3.5 py-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <ProposalStatusBadge status={proposal.status} />
          <EffectBadge effect={proposal.effect} />
          <span className="font-mono text-[10px] text-muted">{originLabel(proposal.origin)}</span>
          {alreadyCovered ? <Badge tone="warning">Already covered by an active rule</Badge> : null}
          {proposal.setupGroup ? (
            <Badge tone="outline" className="font-mono">
              setup {displaySafeLine(proposal.setupGroup.slice(-8), 12)}
            </Badge>
          ) : null}
        </div>
        <div className="flex items-center gap-1 font-mono text-[10px] text-muted">
          {displaySafeLine(proposal.proposalId, 28)}
          <CopyButton value={proposal.proposalId} label="Copy proposal ID" />
        </div>
      </div>
      <div className="space-y-3 px-3.5 py-3.5">
        <div className="flex flex-wrap items-center gap-2">
          {proposal.capabilities.map((capability) => (
            <Badge key={capability} tone="outline" className="font-mono">
              {displaySafeLine(capability, 48)}
            </Badge>
          ))}
          {proposal.dataClasses.map((dataClass) => (
            <Badge key={dataClass} tone="neutral" className="font-mono">
              {displaySafeLine(dataClass, 32)}
            </Badge>
          ))}
        </div>
        <div>
          <div className="mb-1 font-mono text-[10px] tracking-[0.1em] text-muted uppercase">Exact rule text</div>
          <div className="rounded-[8px] border border-border bg-surface px-3 py-2 text-[13px] leading-6 break-words whitespace-pre-wrap text-ink">
            {displaySafeText(proposal.ruleText)}
          </div>
          <p className="mt-1 text-[11px] leading-4 text-muted">{effectMeaning(proposal.effect)}</p>
        </div>
        <dl className="grid gap-x-4 gap-y-1.5 text-[12px] sm:grid-cols-[140px_1fr]">
          <dt className="text-muted">Requested</dt>
          <dd className="break-words whitespace-pre-wrap text-ink">“{displaySafeText(proposal.originalRequest)}”</dd>
          <dt className="text-muted">Expiry</dt>
          <dd className="font-mono break-words text-ink">
            {expiryLabel(proposal.expiresAtMs, proposal.expiryBasis)}
          </dd>
          <dt className="text-muted">Proposal hash</dt>
          <dd className="flex min-w-0 items-center gap-1 font-mono text-[11px] break-all text-ink">
            <span>{displaySafeText(proposal.proposalHash)}</span>
            <CopyButton value={proposal.proposalHash} label="Copy proposal hash" />
          </dd>
          <dt className="text-muted">Source quote hash</dt>
          <dd className="flex min-w-0 items-center gap-1 font-mono text-[11px] break-all text-ink">
            <span>{displaySafeText(proposal.sourceQuoteHash)}</span>
            <CopyButton value={proposal.sourceQuoteHash} label="Copy source quote hash" />
          </dd>
          <dt className="text-muted">Source message</dt>
          <dd className="min-w-0 text-[12px] text-ink">
            {proposal.sourceMessage ? (
              <span className="break-words whitespace-pre-wrap">
                “{displaySafeText(proposal.sourceMessage.text)}”{" "}
                <span className="font-mono text-[10px] text-muted">
                  ({displaySafeLine(proposal.sourceMessage.id, 28)} · {formatUtc(proposal.sourceMessage.createdAtMs)})
                </span>
              </span>
            ) : (
              <span className="text-muted">(source message not found)</span>
            )}
          </dd>
          <dt className="text-muted">Scope limit</dt>
          <dd className="font-mono text-[11px] break-words text-muted">
            {proposal.scopeLimit.effect} · {proposal.scopeLimit.capabilities.join(", ")} ·{" "}
            {proposal.scopeLimit.dataClasses.join(", ")} ·{" "}
            {proposal.scopeLimit.expiresAtMs === null
              ? proposal.scopeLimit.allowPermanent
                ? "permanent allowed"
                : "no permanent"
              : `≤ ${formatUtc(proposal.scopeLimit.expiresAtMs)} (${formatRelative(proposal.scopeLimit.expiresAtMs)})`}
          </dd>
          {proposal.replaces ? (
            <>
              <dt className="text-muted">Replaces</dt>
              <dd className="font-mono text-[11px] text-muted">{displaySafeLine(proposal.replaces, 48)}</dd>
            </>
          ) : null}
          <dt className="text-muted">Created</dt>
          <dd className="font-mono text-[11px] text-ink">
            {formatUtc(proposal.createdAtMs)} ({formatRelative(proposal.createdAtMs)})
          </dd>
          {proposal.resolvedAtMs !== null ? (
            <>
              <dt className="text-muted">Resolved</dt>
              <dd className="font-mono text-[11px] text-ink">
                {formatUtc(proposal.resolvedAtMs)} ({formatRelative(proposal.resolvedAtMs)})
              </dd>
            </>
          ) : null}
        </dl>

        {proposal.expired ? (
          <Notice tone="danger">EXPIRED — this preview can no longer be confirmed. Reject it or start a fresh preview.</Notice>
        ) : null}
        {pending && !proposal.actionable && !proposal.expired ? (
          <Notice tone="warning">
            Not actionable right now: the connection is detached or inactive. Re-attach before confirming.
          </Notice>
        ) : null}
        {proposal.expiryBasis === "default_24h" ? (
          <Notice tone="warning">
            Default 24-hour expiry was applied because no duration was given.
          </Notice>
        ) : null}
        {proposal.directMode ? (
          <Notice tone="warning">
            Direct mode is ON for this connection: outbound rules are not consulted in Direct mode.
          </Notice>
        ) : null}
        {proposal.existingRuleCovers ? (
          <Notice tone="warning">
            An existing rule already covers this scope; confirming creates a separate rule until it expires.
          </Notice>
        ) : null}
        {proposal.effect === "ask" ? (
          <Notice tone="info">Ask rules hold drafts for human approval; they never auto-send.</Notice>
        ) : null}
        {pending ? (
          <div className="text-[12px] leading-5 text-muted">
            Nothing is active until you confirm this exact card with a typed confirmation message.
          </div>
        ) : null}

        {showActions ? (
          <div className="flex flex-wrap gap-2 border-t border-border pt-3">
            {onConfirm ? (
              <Button size="sm" onClick={onConfirm} disabled={confirmDisabled}>
                <Check className="h-3.5 w-3.5" /> Confirm rule…
              </Button>
            ) : null}
            {onEdit ? (
              <Button size="sm" variant="secondary" onClick={onEdit} disabled={confirmDisabled}>
                <Pencil className="h-3.5 w-3.5" /> Edit
              </Button>
            ) : null}
            {onReject ? (
              <Button size="sm" variant="secondary" onClick={onReject} disabled={busy}>
                <X className="h-3.5 w-3.5" /> Reject
              </Button>
            ) : null}
          </div>
        ) : null}
      </div>
    </div>
  );
}

export function ProposalCardSkeleton() {
  return (
    <div className="flex items-center gap-2 rounded-[10px] border border-border bg-surface px-3 py-2 text-[12px] text-muted">
      <AlertTriangle className="h-3.5 w-3.5" /> Loading preview…
    </div>
  );
}
