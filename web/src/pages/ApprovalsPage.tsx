import { useQuery } from "@tanstack/react-query";
import { Inbox, RefreshCw, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { ApprovalDetail } from "@/components/ApprovalDetail";
import { PageHeader } from "@/components/PageHeader";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Notice } from "@/components/ui/notice";
import { apiFetch, errorMessage } from "@/lib/api";
import { displaySafeLine, displaySafeText } from "@/lib/display";
import type { ApprovalView, ApprovalsResponse } from "@/lib/types";
import { cn, formatRelative, formatUtc } from "@/lib/utils";
import { LoadingState } from "@/components/ui/loading";

function previewText(approval: ApprovalView): string {
  const text = approval.parts
    .map((part) => (part.type === "text" ? displaySafeText(part.text) : `[file: ${displaySafeText(part.name)}]`))
    .join(" ")
    .replace(/\s+/g, " ")
    .trim();
  return text.length > 110 ? `${text.slice(0, 109)}…` : text;
}

export function ApprovalsPage() {
  const [searchParams] = useSearchParams();
  const peerFilter = searchParams.get("peer") ?? undefined;
  const [selectedId, setSelectedId] = useState<string | null>(() => searchParams.get("approval"));

  const approvalsQuery = useQuery({
    queryKey: ["approvals", peerFilter ?? "all"],
    queryFn: () => {
      const query = peerFilter ? `?peer=${encodeURIComponent(peerFilter)}` : "";
      return apiFetch<ApprovalsResponse>(`/api/approvals${query}`);
    },
  });
  const approvals = approvalsQuery.data?.approvals ?? [];
  const effective = approvals.find((approval) => approval.approvalId === selectedId) ?? approvals[0] ?? null;

  return (
    <div className="space-y-5">
      <PageHeader
        title="Approvals"
        description="Held drafts wait here for a human decision. Review the complete draft and its hash, then approve with a daemon-verified citation from your own words, deny, or drop. Nothing is delivered automatically."
        actions={
          peerFilter ? (
            <div className="flex items-center gap-2">
              <Badge tone="info">Filtered to {displaySafeLine(peerFilter, 32)}</Badge>
              <Link
                to="/approvals"
                className="text-[12px] font-medium text-muted underline-offset-4 hover:text-ink hover:underline"
              >
                Clear filter
              </Link>
            </div>
          ) : null
        }
      />

      {approvalsQuery.error ? (
        <Notice tone="danger" title="Could not load pending approvals">
          <div className="space-y-2">
            <p>{errorMessage(approvalsQuery.error)}</p>
            <Button variant="secondary" size="sm" onClick={() => void approvalsQuery.refetch()}>
              <RefreshCw className="h-3.5 w-3.5" /> Retry
            </Button>
          </div>
        </Notice>
      ) : approvalsQuery.isLoading ? (
        <LoadingState label="Loading approvals" className="grid gap-4 lg:grid-cols-[320px_minmax(0,1fr)]">
          <div className="h-56 animate-pulse rounded-[12px] border border-border bg-panel" />
          <div className="h-96 animate-pulse rounded-[12px] border border-border bg-panel" />
        </LoadingState>
      ) : approvals.length === 0 ? (
        <section className="flex flex-col items-center justify-center rounded-[12px] border border-dashed border-border-strong bg-panel px-6 py-16 text-center">
          <span className="mb-4 flex h-11 w-11 items-center justify-center rounded-full border border-border bg-surface">
            <Inbox className="h-5 w-5 text-muted" />
          </span>
          <h2 className="font-serif text-[22px] text-ink">No drafts awaiting approval</h2>
          <p className="mt-1.5 max-w-md text-[13px] leading-5 text-muted">
            Held drafts appear here as soon as the mediated pipeline holds one for this person. Strict hold-all mode
            keeps every non-Direct draft here until you decide.
          </p>
          {peerFilter ? (
            <Button asChild variant="secondary" className="mt-4">
              <Link to="/approvals">Show all connections</Link>
            </Button>
          ) : null}
        </section>
      ) : (
        <div className="grid items-start gap-4 lg:grid-cols-[320px_minmax(0,1fr)]">
          <section className="overflow-hidden rounded-[12px] border border-border bg-panel">
            <div className="flex items-center justify-between border-b border-border px-4 py-3">
              <h2 className="text-[13px] font-medium text-ink">Pending queue</h2>
              <span className="inline-flex items-center gap-1 font-mono text-[11px] text-muted">
                <ShieldCheck className="h-3 w-3" /> oldest first · {approvals.length}
              </span>
            </div>
            <div className="divide-y divide-border">
              {approvals.map((approval) => {
                const active = effective?.approvalId === approval.approvalId;
                return (
                  <button
                    key={approval.approvalId}
                    type="button"
                    aria-current={active ? "true" : undefined}
                    onClick={() => setSelectedId(approval.approvalId)}
                    className={cn(
                      "block w-full px-4 py-3 text-left transition-colors focus-visible:outline-offset-[-2px]",
                      active ? "bg-surface" : "hover:bg-surface",
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate text-[13px] font-medium text-ink">
                        {displaySafeLine(approval.peerDisplayName, 80)}
                      </span>
                      <span className="shrink-0 font-mono text-[10px] text-muted">
                        {formatRelative(approval.createdAtMs)}
                      </span>
                    </div>
                    <div className="mt-0.5 font-mono text-[10px] text-muted" title={formatUtc(approval.createdAtMs)}>
                      {formatUtc(approval.createdAtMs)} · {displaySafeLine(approval.trigger, 40)}
                    </div>
                    <div className="mt-1.5 line-clamp-2 text-[12px] leading-5 break-words text-text">
                      {previewText(approval) || "(empty draft)"}
                    </div>
                    <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                      {approval.blockedReason === "relationship_paused" ? (
                        <Badge tone="warning">Paused · deny/drop only</Badge>
                      ) : null}
                      {!approval.integrityOk ? <Badge tone="danger">Integrity failed</Badge> : null}
                      {approval.blockedReason === "relationship_paused" ? null : (
                        <Badge tone="outline">full draft · cite to approve</Badge>
                      )}
                    </div>
                  </button>
                );
              })}
            </div>
          </section>
          <div className="min-w-0">
            {effective ? <ApprovalDetail key={effective.approvalId} approval={effective} /> : null}
          </div>
        </div>
      )}
    </div>
  );
}
