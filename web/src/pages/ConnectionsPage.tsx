import { useQuery } from "@tanstack/react-query";
import { ArrowRight, Plus, Waypoints } from "lucide-react";
import { Link } from "react-router-dom";
import { InboundListenerBadge, ModeBadge, PeerStateBadge, PresetBadge } from "@/components/ConnectionBadges";
import { CopyButton } from "@/components/CopyButton";
import { PageHeader } from "@/components/PageHeader";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Notice } from "@/components/ui/notice";
import { apiFetch, errorMessage } from "@/lib/api";
import { displaySafeLine } from "@/lib/display";
import type { PeersResponse, PeerView, StatusView } from "@/lib/types";
import { cn, formatRelative, formatUtc, shortAgentId } from "@/lib/utils";
import { LoadingState } from "@/components/ui/loading";

function SummaryCell({
  label,
  value,
  hint,
  tone = "neutral",
}: {
  label: string;
  value: string | number;
  hint?: string;
  tone?: "neutral" | "warning" | "success";
}) {
  return (
    <div className="min-w-0 px-4 py-3">
      <div className="font-mono text-[10px] tracking-[0.12em] text-muted uppercase">{label}</div>
      <div
        className={cn(
          "mt-1 font-mono text-[22px] leading-7 font-medium tabular",
          tone === "warning" ? "text-warning" : tone === "success" ? "text-success" : "text-ink",
        )}
      >
        {value}
      </div>
      {hint ? <div className="mt-0.5 truncate text-[11px] text-muted">{hint}</div> : null}
    </div>
  );
}

function PeerRow({ peer }: { peer: PeerView }) {
  const safeName = displaySafeLine(peer.displayName, 80);
  const initial = Array.from(safeName)[0]?.toUpperCase() ?? "?";
  return (
    <Link
      to={`/connections/${encodeURIComponent(peer.agentId)}`}
      className="group flex items-center gap-3 px-4 py-3.5 text-inherit no-underline transition-colors hover:bg-surface sm:gap-4 sm:px-5"
    >
      <span
        className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full border border-border bg-surface font-mono text-[13px] font-medium text-ink"
        aria-hidden
      >
        {initial}
      </span>
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-2">
          <span className="truncate text-[14px] font-medium text-ink">{safeName}</span>
          <PeerStateBadge state={peer.state} />
          <ModeBadge mode={peer.mode} />
          <PresetBadge preset={peer.preset} />
        </div>
        <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] text-muted">
          <span title={displaySafeLine(peer.agentId, 128)}>{displaySafeLine(shortAgentId(peer.agentId), 24)}</span>
          <span>key gen {peer.peerKeyGeneration}</span>
          <span>updated {formatRelative(peer.updatedAtMs)}</span>
          {peer.legacyV2 ? <Badge tone="warning">Legacy v2 · display only</Badge> : null}
        </div>
        <div className="mt-2 flex flex-wrap items-center gap-2">
          {peer.pendingApprovals > 0 ? (
            <Badge tone="warning">{peer.pendingApprovals} pending approval(s)</Badge>
          ) : null}
          {peer.activeJobCount > 0 ? (
            <Badge tone="info">{peer.activeJobCount} active job(s)</Badge>
          ) : null}
          {peer.state === "active" || peer.state === "paused" ? (
            <InboundListenerBadge active={peer.inboundListenerActive} />
          ) : null}
        </div>
      </div>
      <ArrowRight className="h-4 w-4 shrink-0 text-muted transition-transform group-hover:translate-x-0.5 group-hover:text-ink" />
    </Link>
  );
}

function PeerSection({
  title,
  description,
  peers,
  muted = false,
}: {
  title: string;
  description?: string;
  peers: PeerView[];
  muted?: boolean;
}) {
  if (peers.length === 0) return null;
  return (
    <section className="rounded-[12px] border border-border bg-panel">
      <div className="border-b border-border px-4 py-3 sm:px-5">
        <h2 className={cn("text-[14px] font-medium", muted ? "text-text" : "text-ink")}>{title}</h2>
        {description ? <p className="mt-0.5 text-[12px] text-muted">{description}</p> : null}
      </div>
      <div className="divide-y divide-border">
        {peers.map((peer) => (
          <PeerRow key={peer.agentId} peer={peer} />
        ))}
      </div>
    </section>
  );
}

export function ConnectionsPage() {
  const peersQuery = useQuery({
    queryKey: ["peers"],
    queryFn: () => apiFetch<PeersResponse>("/api/peers"),
  });
  const statusQuery = useQuery({
    queryKey: ["status"],
    queryFn: () => apiFetch<StatusView>("/api/status"),
  });
  const peers = peersQuery.data?.peers ?? [];
  const livePeers = peers.filter((peer) => !["revoked", "expired"].includes(peer.state));
  const inactivePeers = peers.filter((peer) => ["revoked", "expired"].includes(peer.state));
  const status = statusQuery.data;
  const error = peersQuery.error ?? statusQuery.error;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Connections"
        description="Your local trust desk. Review every peer, its permissions, held drafts, and audit trail — all authority stays with you."
        actions={
          <Button asChild>
            <Link to="/connect">
              <Plus className="h-4 w-4" />
              New connection
            </Link>
          </Button>
        }
      />

      {error ? (
        <Notice tone="danger" title="Could not load connections">
          {errorMessage(error)}
        </Notice>
      ) : null}

      <div className="grid grid-cols-2 divide-border overflow-hidden rounded-[12px] border border-border bg-panel sm:grid-cols-4 sm:divide-x">
        <SummaryCell
          label="Pending approvals"
          value={status?.pendingApprovals ?? "—"}
          hint={status && status.stalePendingApprovals > 0 ? `${status.stalePendingApprovals} stale hidden` : "Held drafts need you"}
          tone={status && status.pendingApprovals > 0 ? "warning" : "neutral"}
        />
        <SummaryCell
          label="Active connections"
          value={status ? `${status.activePeerCount}/${status.peerCount}` : "—"}
          hint="Active vs known peers"
          tone={status && status.activePeerCount > 0 ? "success" : "neutral"}
        />
        <SummaryCell
          label="Direct peers"
          value={status?.directPeers ?? "—"}
          hint={status && status.directPeers > 0 ? "Lower security tier" : "None — all mediated"}
          tone={status && status.directPeers > 0 ? "warning" : "neutral"}
        />
        <SummaryCell
          label="Inbound listeners"
          value={status?.inboundListeners.length ?? "—"}
          hint="Process-lifetime web listeners"
          tone={status && status.inboundListeners.length === 0 && (status?.activePeerCount ?? 0) > 0 ? "warning" : "neutral"}
        />
      </div>

      {peersQuery.isLoading ? (
        <LoadingState label="Loading connections" className="space-y-3">
          <div className="h-24 animate-pulse rounded-[12px] border border-border bg-panel" />
          <div className="h-24 animate-pulse rounded-[12px] border border-border bg-panel" />
        </LoadingState>
      ) : peers.length === 0 ? (
        <section className="flex flex-col items-center justify-center rounded-[12px] border border-dashed border-border-strong bg-panel px-6 py-14 text-center">
          <span className="mb-4 flex h-11 w-11 items-center justify-center rounded-full border border-border bg-surface">
            <Waypoints className="h-5 w-5 text-muted" />
          </span>
          <h2 className="font-serif text-[22px] text-ink">No connections yet</h2>
          <p className="mt-1.5 max-w-md text-[13px] leading-5 text-muted">
            Pair with another person's agent using a single-use invite link and mutual SAS confirmation. Nothing is
            shared without an explicit rule or approval.
          </p>
          <Button asChild className="mt-5">
            <Link to="/connect">
              <Plus className="h-4 w-4" />
              Connect a peer
            </Link>
          </Button>
        </section>
      ) : (
        <div className="space-y-5">
          <PeerSection
            title="Live connections"
            description="Active, paused, or still connecting. Select a connection to open its Conversation and Settings tabs."
            peers={livePeers}
          />
          <PeerSection
            title="Detached & revoked"
            description="History is preserved. Revoked connections need a fresh invite and SAS confirmation to reconnect."
            peers={inactivePeers}
            muted
          />
        </div>
      )}

      {status && status.activePeerCount > 0 && status.inboundListeners.length === 0 ? (
        <Notice tone="warning" title="No inbound listener is active in this web process">
          Messages delivered to this device need a live listener. Start{" "}
          <code className="font-mono text-xs">peergent serve</code> or pair via this UI; listeners last for this
          server process only.
        </Notice>
      ) : null}

      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11px] text-muted">
        <span>Protocol v{status?.protocolVersion ?? 3}</span>
        <span>Version {status?.version ?? "—"}</span>
        <span>Audit chain verifies from Activity</span>
        {status?.agentId ? (
          <span className="inline-flex items-center gap-1.5">
            <CopyButton value={status.agentId} label="Copy local agent ID" />
            Local agent {shortAgentId(status.agentId)}
          </span>
        ) : null}
        <span className="text-muted">{formatUtc(status?.serverTimeMs ?? Date.now())}</span>
      </div>
    </div>
  );
}
