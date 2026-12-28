import { Trash2 } from "lucide-react";
import { CopyButton } from "@/components/CopyButton";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { displaySafeLine, displaySafeText } from "@/lib/display";
import type { RuleView } from "@/lib/types";
import { effectLabel, expiryLabel, formatRelative, formatUtc } from "@/lib/utils";

export function EffectBadge({ effect }: { effect: RuleView["effect"] }) {
  const tone = effect === "allow" ? "success" : effect === "deny" ? "danger" : "warning";
  return <Badge tone={tone}>{effectLabel(effect)}</Badge>;
}

export function RuleCard({
  rule,
  onDelete,
  compact = false,
}: {
  rule: RuleView;
  onDelete?: () => void;
  compact?: boolean;
}) {
  return (
    <div className="rounded-[10px] border border-border bg-panel px-3.5 py-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <EffectBadge effect={rule.effect} />
          {rule.expired ? <Badge tone="danger">Expired</Badge> : <Badge tone="success">Active</Badge>}
          {rule.capabilities.map((capability) => (
            <Badge key={capability} tone="outline" className="font-mono">
              {displaySafeLine(capability, 48)}
            </Badge>
          ))}
          {rule.dataClasses.map((dataClass) => (
            <Badge key={dataClass} tone="neutral" className="font-mono">
              {displaySafeLine(dataClass, 32)}
            </Badge>
          ))}
        </div>
        {onDelete ? (
          <Button variant="ghost" size="sm" className="text-danger hover:bg-danger-bg" onClick={onDelete}>
            <Trash2 className="h-3.5 w-3.5" /> Delete
          </Button>
        ) : null}
      </div>
      <div className="mt-2 text-[13px] leading-6 break-words whitespace-pre-wrap text-ink">
        {displaySafeText(rule.text)}
      </div>
      {!compact ? (
        <dl className="mt-2 grid gap-x-4 gap-y-1 text-[11px] sm:grid-cols-[120px_1fr]">
          <dt className="text-muted">Expires</dt>
          <dd className="font-mono break-words text-text">
            {expiryLabel(rule.expiresAtMs, rule.expiresAtMs === null ? "permanent" : "explicit")}
          </dd>
          {rule.sourceQuoteHash ? (
            <>
              <dt className="text-muted">Source quote hash</dt>
              <dd className="flex min-w-0 items-center gap-1 font-mono break-all text-text">
                <span>{displaySafeLine(rule.sourceQuoteHash, 90)}</span>
                <CopyButton value={rule.sourceQuoteHash} label="Copy source quote hash" />
              </dd>
            </>
          ) : null}
          <dt className="text-muted">Rule ID</dt>
          <dd className="flex min-w-0 items-center gap-1 font-mono break-all text-text">
            <span>{displaySafeLine(rule.id, 64)}</span>
            <CopyButton value={rule.id} label="Copy rule ID" />
          </dd>
          <dt className="text-muted">Created</dt>
          <dd className="font-mono text-text" title={formatUtc(rule.createdAtMs)}>
            {formatUtc(rule.createdAtMs)} ({formatRelative(rule.createdAtMs)})
          </dd>
        </dl>
      ) : null}
    </div>
  );
}
