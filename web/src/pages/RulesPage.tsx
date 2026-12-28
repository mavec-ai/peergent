import { useQueries, useQuery } from "@tanstack/react-query";
import { ArrowRight, GitBranch, RefreshCw } from "lucide-react";
import { Link } from "react-router-dom";
import { PageHeader } from "@/components/PageHeader";
import { EffectBadge, RuleCard } from "@/components/RuleCard";
import { InboundListenerBadge, ModeBadge, PeerStateBadge, PresetBadge } from "@/components/ConnectionBadges";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Notice } from "@/components/ui/notice";
import { apiFetch, errorMessage } from "@/lib/api";
import { displaySafeLine, displaySafeText } from "@/lib/display";
import type { PeersResponse, RulesResponse } from "@/lib/types";
import { formatRelative, formatUtc, originLabel } from "@/lib/utils";
import { LoadingState } from "@/components/ui/loading";

export function RulesPage() {
  const peersQuery = useQuery({
    queryKey: ["peers"],
    queryFn: () => apiFetch<PeersResponse>("/api/peers"),
  });
  const peers = peersQuery.data?.peers ?? [];
  const rulesQueries = useQueries({
    queries: peers.map((peer) => ({
      queryKey: ["rules", peer.agentId],
      queryFn: () => apiFetch<RulesResponse>(`/api/peers/${encodeURIComponent(peer.agentId)}/rules`),
    })),
  });

  const totalActiveRules = rulesQueries.reduce(
    (sum, query) => sum + (query.data?.rules.filter((rule) => !rule.expired).length ?? 0),
    0,
  );
  const totalPending = rulesQueries.reduce(
    (sum, query) => sum + (query.data?.proposals.filter((proposal) => proposal.status === "pending").length ?? 0),
    0,
  );
  const anyLoading = peersQuery.isLoading || rulesQueries.some((query) => query.isLoading);

  return (
    <div className="space-y-5">
      <PageHeader
        title="Rules"
        description="Read-only overview of standing rules per connection. Rule authoring, previews, setup options, and confirmations happen on each connection's Settings tab — never here."
        actions={
          <Button
            variant="secondary"
            onClick={() => {
              void peersQuery.refetch();
              for (const query of rulesQueries) void query.refetch();
            }}
          >
            <RefreshCw className="h-4 w-4" /> Refresh
          </Button>
        }
      />

      {peersQuery.error ? (
        <Notice tone="danger" title="Could not load connections">
          <div className="space-y-2">
            <p>{errorMessage(peersQuery.error)}</p>
            <Button variant="secondary" size="sm" onClick={() => void peersQuery.refetch()}>
              Retry
            </Button>
          </div>
        </Notice>
      ) : anyLoading ? (
        <LoadingState label="Loading rules" className="space-y-3">
          <div className="h-40 animate-pulse rounded-[12px] border border-border bg-panel" />
          <div className="h-40 animate-pulse rounded-[12px] border border-border bg-panel" />
        </LoadingState>
      ) : peers.length === 0 ? (
        <section className="flex flex-col items-center justify-center rounded-[12px] border border-dashed border-border-strong bg-panel px-6 py-14 text-center">
          <span className="mb-4 flex h-11 w-11 items-center justify-center rounded-full border border-border bg-surface">
            <GitBranch className="h-5 w-5 text-muted" />
          </span>
          <h2 className="font-serif text-[22px] text-ink">No connections yet</h2>
          <p className="mt-1.5 max-w-md text-[13px] leading-5 text-muted">
            Rules are scoped to a connection. Pair with someone first, then author a rule from that connection&apos;s
            Settings tab.
          </p>
          <Button asChild className="mt-4">
            <Link to="/connect">New connection</Link>
          </Button>
        </section>
      ) : (
        <>
          {!anyLoading && peers.length > 0 ? (
            <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-muted">
              <span>{`${peers.length} connection(s) · ${totalActiveRules} active rule(s) · ${totalPending} pending preview(s)`}</span>
            </div>
          ) : null}
          <div className="space-y-4">
            {peers.map((peer, index) => {
              const query = rulesQueries[index];
              const data = query?.data;
              const rules = data?.rules ?? [];
              const activeRules = rules.filter((rule) => !rule.expired);
              const expiredRules = rules.filter((rule) => rule.expired);
              const pending = (data?.proposals ?? []).filter((proposal) => proposal.status === "pending");
              const suggestions = data?.suggestions ?? [];
              const settingsPath = `/connections/${encodeURIComponent(peer.agentId)}?tab=settings`;
              return (
                <section key={peer.agentId} className="rounded-[12px] border border-border bg-panel">
                  <div className="flex flex-col gap-3 border-b border-border px-4 py-3.5 sm:flex-row sm:items-center sm:justify-between sm:px-5">
                    <div className="min-w-0">
                      <h2 className="font-serif text-[21px] leading-6 break-words text-ink">
                        {displaySafeLine(peer.displayName, 80)}
                      </h2>
                      <div className="mt-1 flex flex-wrap items-center gap-2">
                        <span className="font-mono text-[10px] break-all text-muted">
                          {displaySafeLine(peer.agentId, 64)}
                        </span>
                        <PeerStateBadge state={peer.state} />
                        <ModeBadge mode={peer.mode} />
                        <PresetBadge preset={peer.preset} />
                        <InboundListenerBadge active={peer.inboundListenerActive} />
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge tone="outline" className="font-mono">
                        {activeRules.length} active
                      </Badge>
                      {expiredRules.length > 0 ? (
                        <Badge tone="neutral" className="font-mono">
                          {expiredRules.length} expired
                        </Badge>
                      ) : null}
                      <Badge tone={pending.length > 0 ? "warning" : "outline"} className="font-mono">
                        {pending.length} pending
                      </Badge>
                      {suggestions.length > 0 ? (
                        <Badge tone="info" className="font-mono">
                          {suggestions.length} suggestion(s)
                        </Badge>
                      ) : null}
                      <Button asChild size="sm" variant="secondary">
                        <Link to={settingsPath}>
                          Open Settings <ArrowRight className="h-3.5 w-3.5" />
                        </Link>
                      </Button>
                    </div>
                  </div>
                  <div className="space-y-4 px-4 py-4 sm:px-5">
                    {query?.error ? (
                      <Notice tone="danger">
                        <div className="space-y-2">
                          <p>{errorMessage(query.error)}</p>
                          <Button variant="secondary" size="sm" onClick={() => void query.refetch()}>
                            Retry
                          </Button>
                        </div>
                      </Notice>
                    ) : (
                      <>
                        {pending.length > 0 ? (
                          <div>
                            <h3 className="mb-2 text-[13px] font-medium text-ink">
                              Pending previews ({pending.length}) — nothing active yet
                            </h3>
                            <ul className="space-y-2">
                              {pending.map((proposal) => (
                                <li
                                  key={proposal.proposalId}
                                  className="rounded-[10px] border border-border bg-surface px-3.5 py-2.5"
                                >
                                  <div className="flex flex-wrap items-center gap-2">
                                    <EffectBadge effect={proposal.effect} />
                                    <span className="font-mono text-[10px] text-muted">
                                      {originLabel(proposal.origin)}
                                    </span>
                                    <span className="font-mono text-[10px] text-muted">
                                      {formatUtc(proposal.createdAtMs)} ({formatRelative(proposal.createdAtMs)})
                                    </span>
                                    {proposal.expired ? <Badge tone="danger">Expired</Badge> : null}
                                  </div>
                                  <div className="mt-1.5 text-[12px] leading-5 break-words whitespace-pre-wrap text-text">
                                    {displaySafeText(proposal.ruleText)}
                                  </div>
                                </li>
                              ))}
                            </ul>
                            <p className="mt-2 text-[11px] text-muted">
                              Confirm, edit, or reject pending previews in{" "}
                              <Link to={settingsPath} className="font-medium text-focus underline-offset-4 hover:underline">
                                Settings → Permissions &amp; rules
                              </Link>
                              .
                            </p>
                          </div>
                        ) : null}
                        <div>
                          <h3 className="mb-2 text-[13px] font-medium text-ink">
                            Rules ({activeRules.length} active{expiredRules.length > 0 ? `, ${expiredRules.length} expired` : ""})
                          </h3>
                          {activeRules.length === 0 ? (
                            <p className="rounded-[10px] border border-dashed border-border px-3.5 py-3 text-[12px] leading-5 text-muted">
                              {expiredRules.length > 0
                                ? "No active standing rules for this connection; expired rules are kept for history below."
                                : peer.mode === "direct"
                                  ? "No standing rules. Direct mode is on: benign outbound drafts bypass the reviewer and human hold/approval."
                                  : "No standing rules. Strict hold-all applies: every non-Direct draft is held for human approval."}
                            </p>
                          ) : (
                            <div className="space-y-2">
                              {activeRules.map((rule) => (
                                <RuleCard key={rule.id} rule={rule} />
                              ))}
                            </div>
                          )}
                          {expiredRules.length > 0 ? (
                            <div className="mt-3 space-y-2">
                              {expiredRules.map((rule) => (
                                <RuleCard key={rule.id} rule={rule} />
                              ))}
                            </div>
                          ) : null}
                        </div>
                      </>
                    )}
                  </div>
                </section>
              );
            })}
          </div>
        </>
      )}
    </div>
  );
}
