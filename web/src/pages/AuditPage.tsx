import { useQuery } from "@tanstack/react-query";
import { CheckCircle2, ChevronDown, ChevronUp, RefreshCw, ShieldCheck, XCircle } from "lucide-react";
import { useMemo, useState } from "react";
import { AuditDetail, humanizeAuditEntry } from "@/components/AuditSummary";
import { CopyButton } from "@/components/CopyButton";
import { PageHeader } from "@/components/PageHeader";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import { Notice } from "@/components/ui/notice";
import { apiFetch, errorMessage } from "@/lib/api";
import { displaySafeLine, displaySafeText } from "@/lib/display";
import type { AuditResponse, AuditVerifyResponse, PeersResponse } from "@/lib/types";
import { formatRelative, formatUtc } from "@/lib/utils";
import { LoadingState } from "@/components/ui/loading";

const LIMITS = [50, 100, 200, 500] as const;

export function AuditPage() {
  const [peer, setPeer] = useState("");
  const [event, setEvent] = useState("");
  const [job, setJob] = useState("");
  const [limit, setLimit] = useState<number>(100);
  const [expanded, setExpanded] = useState<Set<number>>(() => new Set());
  const [verifyResult, setVerifyResult] = useState<AuditVerifyResponse | null>(null);
  const [verifyError, setVerifyError] = useState<unknown>(null);
  const [verifying, setVerifying] = useState(false);

  const peersQuery = useQuery({
    queryKey: ["peers"],
    queryFn: () => apiFetch<PeersResponse>("/api/peers"),
  });

  const queryString = useMemo(() => {
    const params = new URLSearchParams();
    if (peer.trim()) params.set("peer", peer.trim());
    if (event.trim()) params.set("event", event.trim());
    if (job.trim()) params.set("job", job.trim());
    params.set("limit", String(limit));
    return params.toString();
  }, [peer, event, job, limit]);

  const auditQuery = useQuery({
    queryKey: ["audit", queryString],
    queryFn: () => apiFetch<AuditResponse>(`/api/audit?${queryString}`),
  });

  const entries = useMemo(
    () => [...(auditQuery.data?.entries ?? [])].sort((left, right) => right.seq - left.seq),
    [auditQuery.data],
  );
  const eventOptions = auditQuery.data?.eventOptions ?? [];
  const peers = peersQuery.data?.peers ?? [];
  const hasFilters = peer.trim() !== "" || event.trim() !== "" || job.trim() !== "" || limit !== 100;

  const clearFilters = () => {
    setPeer("");
    setEvent("");
    setJob("");
    setLimit(100);
    setExpanded(new Set());
  };

  const verify = async () => {
    setVerifying(true);
    setVerifyError(null);
    try {
      const result = await apiFetch<AuditVerifyResponse>("/api/audit/verify");
      setVerifyResult(result);
    } catch (error) {
      setVerifyResult(null);
      setVerifyError(error);
    } finally {
      setVerifying(false);
    }
  };

  const toggle = (seq: number) => {
    setExpanded((current) => {
      const next = new Set(current);
      if (next.has(seq)) next.delete(seq);
      else next.add(seq);
      return next;
    });
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="Activity"
        description="The local hash-chained audit log: held drafts, human decisions, rules, jobs, pairing, and delivery events. Newest first; live updates arrive while this page is open. Peer content is shown only as escaped data."
        actions={
          <>
            <Button variant="secondary" onClick={() => void auditQuery.refetch()}>
              <RefreshCw className="h-4 w-4" /> Refresh
            </Button>
            <Button onClick={() => void verify()} disabled={verifying}>
              <ShieldCheck className="h-4 w-4" /> {verifying ? "Verifying…" : "Verify audit chain"}
            </Button>
          </>
        }
      />

      {verifyResult ? (
        <Notice
          tone={verifyResult.ok ? "success" : "danger"}
          role="status"
          title={verifyResult.ok ? "Audit chain verified" : "Audit chain verification failed"}
        >
          <span className="inline-flex items-center gap-1.5">
            {verifyResult.ok ? (
              <CheckCircle2 className="h-3.5 w-3.5" />
            ) : (
              <XCircle className="h-3.5 w-3.5" />
            )}
            {verifyResult.ok
              ? `All ${verifyResult.entries} audit entries form a valid hash chain.`
              : `${verifyResult.entries} audit entries checked; the chain is broken.`}
          </span>
        </Notice>
      ) : null}
      {verifyError ? (
        <Notice tone="danger" title="Could not verify audit chain">
          {errorMessage(verifyError)}
        </Notice>
      ) : null}

      <section className="rounded-[12px] border border-border bg-panel">
        <div className="border-b border-border px-4 py-3 sm:px-5">
          <h2 className="text-[14px] font-medium text-ink">Filters</h2>
          <p className="mt-0.5 text-[12px] text-muted">
            Filters run on the daemon against the append-only audit log; they never mutate it.
          </p>
        </div>
        <div className="grid gap-3 px-4 py-4 sm:grid-cols-2 sm:px-5 xl:grid-cols-4">
          <div className="space-y-1.5">
            <Label htmlFor="audit-peer">Peer</Label>
            <select
              id="audit-peer"
              value={peer}
              onChange={(event) => setPeer(event.target.value)}
              className="h-9 w-full rounded-[8px] border border-border-strong bg-panel px-2.5 text-[13px] text-ink focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus"
            >
              <option value="">All peers</option>
              {peers.map((item) => (
                <option key={item.agentId} value={item.agentId}>
                  {displaySafeLine(item.displayName, 40)} ({displaySafeLine(item.agentId, 28)})
                </option>
              ))}
            </select>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="audit-event">Event</Label>
            <Input
              id="audit-event"
              list="audit-event-options"
              value={event}
              autoComplete="off"
              placeholder="e.g. approval_approved"
              onChange={(changeEvent) => setEvent(changeEvent.target.value)}
            />
            <datalist id="audit-event-options">
              {eventOptions.map((name) => (
                <option key={name} value={name} />
              ))}
            </datalist>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="audit-job">Job ID</Label>
            <Input
              id="audit-job"
              value={job}
              autoComplete="off"
              placeholder="job_…"
              onChange={(changeEvent) => setJob(changeEvent.target.value)}
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="audit-limit">Limit</Label>
            <select
              id="audit-limit"
              value={String(limit)}
              onChange={(changeEvent) => setLimit(Number(changeEvent.target.value))}
              className="h-9 w-full rounded-[8px] border border-border-strong bg-panel px-2.5 font-mono text-[13px] text-ink focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus"
            >
              {LIMITS.map((value) => (
                <option key={value} value={value}>
                  {value} entries
                </option>
              ))}
            </select>
          </div>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border px-4 py-2.5 sm:px-5">
          <span className="font-mono text-[11px] text-muted">
            {auditQuery.data
              ? `${entries.length} of ${auditQuery.data.totalMatched} matched · limit ${auditQuery.data.limit}`
              : "Loading…"}
          </span>
          <Button variant="ghost" size="sm" onClick={clearFilters} disabled={!hasFilters}>
            Clear filters
          </Button>
        </div>
      </section>

      {auditQuery.error ? (
        <Notice tone="danger" title="Could not load audit entries">
          <div className="space-y-2">
            <p>{errorMessage(auditQuery.error)}</p>
            <Button variant="secondary" size="sm" onClick={() => void auditQuery.refetch()}>
              Retry
            </Button>
          </div>
        </Notice>
      ) : auditQuery.isLoading ? (
        <LoadingState label="Loading audit entries" className="space-y-2">
          <div className="h-14 animate-pulse rounded-[10px] border border-border bg-panel" />
          <div className="h-14 animate-pulse rounded-[10px] border border-border bg-panel" />
          <div className="h-14 animate-pulse rounded-[10px] border border-border bg-panel" />
        </LoadingState>
      ) : entries.length === 0 ? (
        <section className="rounded-[12px] border border-dashed border-border-strong bg-panel px-6 py-12 text-center">
          <h2 className="font-serif text-[22px] text-ink">No audit entries match</h2>
          <p className="mx-auto mt-1.5 max-w-md text-[13px] leading-5 text-muted">
            {hasFilters
              ? "No entries match the current filters. Clear filters to see the full local audit log."
              : "Audit entries will appear here as activity happens."}
          </p>
          {hasFilters ? (
            <Button variant="secondary" className="mt-4" onClick={clearFilters}>
              Clear filters
            </Button>
          ) : null}
        </section>
      ) : (
        <section className="overflow-hidden rounded-[12px] border border-border bg-panel" aria-label="Audit entries">
          <div className="hidden grid-cols-[76px_210px_minmax(140px,180px)_minmax(0,1fr)_84px] gap-3 border-b border-border bg-surface px-4 py-2 font-mono text-[10px] tracking-[0.08em] text-muted uppercase lg:grid">
            <span>Seq</span>
            <span>Time (UTC)</span>
            <span>Event</span>
            <span>Summary</span>
            <span className="text-right">Detail</span>
          </div>
          <ul className="divide-y divide-border">
            {entries.map((entry) => {
              const open = expanded.has(entry.seq);
              return (
                <li key={entry.seq} className="px-4 py-3">
                  <div className="grid gap-2 lg:grid-cols-[76px_210px_minmax(140px,180px)_minmax(0,1fr)_84px] lg:items-start lg:gap-3">
                    <div className="flex items-center gap-2 font-mono text-[11px] text-muted">
                      <span className="tabular">#{entry.seq}</span>
                    </div>
                    <div className="font-mono text-[11px] leading-5 text-text">
                      <div>{formatUtc(entry.tsMs)}</div>
                      <div className="text-[10px] text-muted">{formatRelative(entry.tsMs)}</div>
                    </div>
                    <div className="min-w-0">
                      <Badge tone="outline" className="max-w-full font-mono">
                        <span className="truncate">{displaySafeLine(entry.event, 48)}</span>
                      </Badge>
                    </div>
                    <div className="min-w-0">
                      <div className="text-[13px] leading-5 break-words text-ink">
                        {displaySafeText(humanizeAuditEntry(entry))}
                      </div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-1.5 font-mono text-[10px] text-muted">
                        <span>actor {displaySafeLine(entry.actor, 48)}</span>
                        <CopyButton value={String(entry.seq)} label={`Copy audit sequence ${entry.seq}`} />
                      </div>
                    </div>
                    <div className="lg:text-right">
                      <Button
                        variant="ghost"
                        size="sm"
                        aria-expanded={open}
                        aria-label={`${open ? "Hide" : "Show"} details for audit entry ${entry.seq}`}
                        onClick={() => toggle(entry.seq)}
                      >
                        {open ? (
                          <>
                            <ChevronUp className="h-3.5 w-3.5" /> Hide
                          </>
                        ) : (
                          <>
                            <ChevronDown className="h-3.5 w-3.5" /> Details
                          </>
                        )}
                      </Button>
                    </div>
                  </div>
                  {open ? (
                    <div className="mt-3 rounded-[10px] border border-border bg-surface px-3.5 py-3">
                      <AuditDetail entry={entry} />
                    </div>
                  ) : null}
                </li>
              );
            })}
          </ul>
        </section>
      )}
    </div>
  );
}
