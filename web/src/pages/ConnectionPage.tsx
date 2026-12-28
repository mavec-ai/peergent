import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, BellRing, Link2, Power, RotateCcw, ShieldAlert, Unplug } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { InboundListenerBadge, ModeBadge, PeerStateBadge, PresetBadge } from "@/components/ConnectionBadges";
import { CopyButton } from "@/components/CopyButton";
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input, Label } from "@/components/ui/input";
import { Notice } from "@/components/ui/notice";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { apiFetch, errorMessage } from "@/lib/api";
import type { EndpointDto, PeerResponse, PeerView } from "@/lib/types";
import { formatRelative, formatUtc, shortAgentId } from "@/lib/utils";
import { useAuthenticatedSession } from "@/providers/SessionProvider";

function endpointText(endpoint: EndpointDto): string {
  if (endpoint.type === "tcp") return `tcp://${endpoint.addr}`;
  const relay = endpoint.relayUrl ? ` relay=${endpoint.relayUrl}` : "";
  const direct = endpoint.directAddrs.length > 0 ? ` direct=${endpoint.directAddrs.join(",")}` : "";
  return `iroh://${endpoint.endpointId}${relay}${direct}`;
}

function ConnectionDetails({ peer }: { peer: PeerView }) {
  return (
    <section className="rounded-[12px] border border-border bg-panel">
      <div className="border-b border-border px-4 py-3 sm:px-5">
        <h2 className="text-[14px] font-medium text-ink">Connection details</h2>
        <p className="mt-0.5 text-[12px] text-muted">
          Pinned identity and transport facts for this relationship. Identity and keys are established at pairing.
        </p>
      </div>
      <dl className="grid gap-x-5 gap-y-3 px-4 py-4 text-[13px] sm:grid-cols-[170px_1fr] sm:px-5">
        <dt className="text-muted">Peer agent ID</dt>
        <dd className="flex min-w-0 items-center gap-1.5 font-mono text-[12px] text-ink">
          <span className="break-all">{peer.agentId}</span>
          <CopyButton value={peer.agentId} label="Copy peer agent ID" />
        </dd>
        <dt className="text-muted">Relationship ID</dt>
        <dd className="flex min-w-0 items-center gap-1.5 font-mono text-[12px] text-ink">
          <span className="break-all">{peer.relationshipId}</span>
          <CopyButton value={peer.relationshipId} label="Copy relationship ID" />
        </dd>
        <dt className="text-muted">Status</dt>
        <dd className="flex flex-wrap items-center gap-2">
          <PeerStateBadge state={peer.state} />
          <ModeBadge mode={peer.mode} />
          <PresetBadge preset={peer.preset} />
          <InboundListenerBadge active={peer.inboundListenerActive} />
          {peer.spaceOnly ? <Badge tone="outline">Space-only</Badge> : null}
        </dd>
        <dt className="text-muted">ML-DSA fingerprint</dt>
        <dd className="flex min-w-0 items-center gap-1.5 font-mono text-[12px] text-ink">
          <span className="break-all">{peer.mlDsaFingerprint}</span>
          <CopyButton value={peer.mlDsaFingerprint} label="Copy ML-DSA fingerprint" />
        </dd>
        <dt className="text-muted">Key state</dt>
        <dd className="flex flex-wrap items-center gap-2 font-mono text-[12px] text-ink">
          {peer.keyState}
          {peer.legacyV2 ? <Badge tone="warning">Legacy v2 · display only</Badge> : null}
          <span className="text-muted">peer key generation {peer.peerKeyGeneration}</span>
        </dd>
        <dt className="text-muted">Endpoints</dt>
        <dd className="min-w-0 space-y-1">
          {peer.endpoints.length === 0 ? (
            <span className="text-muted">No advertised endpoint.</span>
          ) : (
            peer.endpoints.map((endpoint, index) => (
              <div key={index} className="flex items-start gap-1.5 font-mono text-[11px] leading-5 break-all text-ink">
                <Link2 className="mt-1 h-3 w-3 shrink-0 text-muted" />
                <span>{endpointText(endpoint)}</span>
              </div>
            ))
          )}
        </dd>
        <dt className="text-muted">Generation / revision</dt>
        <dd className="font-mono text-[12px] text-ink">
          generation {peer.generation} · revision {peer.revision}
        </dd>
        <dt className="text-muted">Created</dt>
        <dd className="font-mono text-[12px] text-ink">
          {formatUtc(peer.createdAtMs)} <span className="text-muted">({formatRelative(peer.createdAtMs)})</span>
        </dd>
        <dt className="text-muted">Updated</dt>
        <dd className="font-mono text-[12px] text-ink">
          {formatUtc(peer.updatedAtMs)} <span className="text-muted">({formatRelative(peer.updatedAtMs)})</span>
        </dd>
      </dl>
    </section>
  );
}

export function ConnectionPage() {
  const { peer: peerParam } = useParams<{ peer: string }>();
  const peerId = peerParam ? decodeURIComponent(peerParam) : "";
  const { csrf } = useAuthenticatedSession();
  const queryClient = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();
  const rawTab = searchParams.get("tab");
  const tab = rawTab === "settings" ? "settings" : "conversation";

  const [detachOpen, setDetachOpen] = useState(false);
  const [resumeOpen, setResumeOpen] = useState(false);
  const [revokeOpen, setRevokeOpen] = useState(false);
  const [revokeInput, setRevokeInput] = useState("");
  const [actionNotice, setActionNotice] = useState<string | null>(null);

  useEffect(() => {
    if (rawTab !== null && rawTab !== "conversation" && rawTab !== "settings") {
      setSearchParams({ tab: "conversation" }, { replace: true });
    }
  }, [rawTab, setSearchParams]);

  const peerQuery = useQuery({
    queryKey: ["peer", peerId],
    queryFn: () => apiFetch<PeerResponse>(`/api/peers/${encodeURIComponent(peerId)}`),
    enabled: peerId.length > 0,
  });

  const peerMutation = useMutation({
    mutationFn: (variables: { path: string; body: Record<string, unknown> }) =>
      apiFetch<PeerResponse>(variables.path, { method: "POST", body: variables.body, csrf }),
    onSuccess: (data, variables) => {
      queryClient.setQueryData(["peer", peerId], data);
      void queryClient.invalidateQueries({ queryKey: ["peer", peerId] });
      void queryClient.invalidateQueries({ queryKey: ["peers"] });
      void queryClient.invalidateQueries({ queryKey: ["status"] });
      void queryClient.invalidateQueries({ queryKey: ["approvals"] });
      void queryClient.invalidateQueries({ queryKey: ["audit"] });
      if (variables.path.endsWith("/pause")) {
        setDetachOpen(false);
        setActionNotice("Connection detached. History is preserved; re-attach when ready.");
      } else if (variables.path.endsWith("/resume")) {
        setResumeOpen(false);
        setActionNotice("Connection re-attached and active.");
      } else if (variables.path.endsWith("/revoke")) {
        setRevokeOpen(false);
        setRevokeInput("");
        setActionNotice("Connection revoked permanently.");
      }
    },
  });

  const peer = peerQuery.data?.peer;
  const openDetach = () => {
    peerMutation.reset();
    setDetachOpen(true);
  };
  const openResume = () => {
    peerMutation.reset();
    setResumeOpen(true);
  };
  const openRevoke = () => {
    peerMutation.reset();
    setRevokeInput("");
    setRevokeOpen(true);
  };

  if (peerQuery.isLoading) {
    return (
      <div className="space-y-4" aria-label="Loading connection">
        <div className="h-8 w-48 animate-pulse rounded-[8px] bg-surface" />
        <div className="h-40 animate-pulse rounded-[12px] border border-border bg-panel" />
      </div>
    );
  }
  if (peerQuery.error || !peer) {
    return (
      <div className="space-y-4">
        <Link to="/" className="inline-flex items-center gap-1.5 text-[13px] text-muted hover:text-ink">
          <ArrowLeft className="h-3.5 w-3.5" /> Connections
        </Link>
        <Notice tone="danger" title="Connection not found">
          {peerQuery.error ? errorMessage(peerQuery.error) : "This peer is not in the local store."}
        </Notice>
        <Button asChild variant="secondary">
          <Link to="/">Back to Connections</Link>
        </Button>
      </div>
    );
  }

  const isInactive = peer.state === "revoked" || peer.state === "expired";
  const isPaused = peer.state === "paused";

  return (
    <div className="space-y-5">
      <div>
        <Link
          to="/"
          className="inline-flex items-center gap-1.5 text-[12px] font-medium text-muted underline-offset-4 hover:text-ink hover:underline"
        >
          <ArrowLeft className="h-3.5 w-3.5" /> Connections
        </Link>
      </div>

      <header className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
        <div className="min-w-0">
          <div className="mb-1.5 font-mono text-[10px] tracking-[0.14em] text-muted uppercase">
            Connection · {shortAgentId(peer.agentId)}
          </div>
          <h1 className="font-serif text-[30px] leading-[1.15] font-normal tracking-[-0.02em] break-words text-ink">
            {peer.displayName}
          </h1>
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <PeerStateBadge state={peer.state} />
            <ModeBadge mode={peer.mode} />
            <PresetBadge preset={peer.preset} />
            <InboundListenerBadge active={peer.inboundListenerActive} />
            {peer.pendingApprovals > 0 ? (
              <Badge tone="warning">{peer.pendingApprovals} pending approval(s)</Badge>
            ) : null}
          </div>
          <div className="mt-2 flex min-w-0 items-center gap-1.5 font-mono text-[11px] text-muted">
            <span className="break-all">{peer.agentId}</span>
            <CopyButton value={peer.agentId} label="Copy peer agent ID" />
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          {peer.canDetach ? (
            <Button variant="secondary" onClick={openDetach}>
              <Unplug className="h-4 w-4" />
              Detach
            </Button>
          ) : null}
          {peer.canResume ? (
            <Button onClick={openResume}>
              <Power className="h-4 w-4" />
              Re-attach
            </Button>
          ) : null}
          {peer.canRevoke ? (
            <Button variant="outline" className="text-danger hover:bg-danger-bg" onClick={openRevoke}>
              <RotateCcw className="h-4 w-4" />
              Revoke
            </Button>
          ) : null}
        </div>
      </header>

      {actionNotice ? (
        <Notice tone="success" role="status">
          {actionNotice}
        </Notice>
      ) : null}

      {peer.mode === "direct" ? (
        <Notice tone="warning" title="Direct mode is on — lower security tier">
          Outbound drafts to this peer bypass the reviewer and human hold/approval for benign turns. Precheck, signing,
          audit, revocation, and pinned keys still apply. Automatic broker drafts and Reply-watch jobs stay disabled.
        </Notice>
      ) : null}

      {isPaused ? (
        <Notice tone="warning" title="Connection detached">
          Inbound and outbound delivery, approving held drafts, and rule authoring/confirmation are blocked until you
          re-attach. History, active rules, and pending cards are preserved. Active jobs were cancelled; Postbox mail
          is deferred and suspended outbox rows resume automatically. Deny, drop, reject, delete, and mode/preset
          changes remain available.
        </Notice>
      ) : null}

      {isInactive ? (
        <Notice tone="danger" title={peer.state === "expired" ? "Connection expired" : "Connection revoked"}>
          <div className="space-y-2">
            <p>
              Messages, approvals, rules, and jobs cannot use this relationship. Transcript and history remain visible,
              and old approvals are hidden from the actionable Approval center. Reconnecting requires a fresh invite
              and mutual SAS confirmation.
            </p>
            <Button asChild size="sm" variant="secondary">
              <Link to="/connect">New connection</Link>
            </Button>
          </div>
        </Notice>
      ) : null}

      {!isInactive && !peer.inboundListenerActive ? (
        <Notice tone="info" title="No inbound listener is active in this web process">
          <span className="inline-flex items-start gap-1.5">
            <BellRing className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            Messages delivered to this device need a live listener. Start{" "}
            <code className="font-mono text-xs">peergent serve</code> or pair via this UI to receive messages. Web
            listeners are process-lifetime only.
          </span>
        </Notice>
      ) : null}

      {peer.keyState !== "v3" ? (
        <Notice tone="warning" title="Legacy or corrupt peer pins">
          Key state is <span className="font-mono">{peer.keyState}</span>. Legacy v2 history is display-only; re-pair
          both sides to establish protocol v3 hybrid keys.
        </Notice>
      ) : null}

      <Tabs
        value={tab}
        onValueChange={(value) => {
          setSearchParams({ tab: value === "settings" ? "settings" : "conversation" }, { replace: true });
        }}
      >
        <TabsList>
          <TabsTrigger value="conversation">Conversation</TabsTrigger>
          <TabsTrigger value="settings">Settings</TabsTrigger>
        </TabsList>
        <TabsContent value="conversation">
          <section className="rounded-[12px] border border-border bg-panel p-5">
            <h2 className="font-serif text-[22px] text-ink">Conversation</h2>
            <p className="mt-1 text-[13px] text-muted">
              The full transcript, untrusted peer labels, and “Ask your agent about this” handoff are connected in the
              next slice.
            </p>
          </section>
        </TabsContent>
        <TabsContent value="settings" className="space-y-5">
          <ConnectionDetails peer={peer} />
          <section className="rounded-[12px] border border-border bg-panel px-4 py-4 sm:px-5">
            <h2 className="text-[14px] font-medium text-ink">Connection lifecycle</h2>
            <p className="mt-1 text-[12px] leading-5 text-muted">
              Detach pauses this relationship locally without deleting history; re-attach resumes it. Revoke is
              permanent and requires a fresh invite to reconnect.
            </p>
            <div className="mt-3 flex flex-wrap gap-2">
              {peer.canDetach ? (
                <Button variant="secondary" onClick={openDetach}>
                  <Unplug className="h-4 w-4" /> Detach
                </Button>
              ) : null}
              {peer.canResume ? (
                <Button onClick={openResume}>
                  <Power className="h-4 w-4" /> Re-attach
                </Button>
              ) : null}
              {peer.canRevoke ? (
                <Button variant="outline" className="text-danger hover:bg-danger-bg" onClick={openRevoke}>
                  <RotateCcw className="h-4 w-4" /> Revoke permanently
                </Button>
              ) : null}
              {isInactive ? <span className="self-center text-[12px] text-muted">No lifecycle actions available.</span> : null}
            </div>
          </section>
          <section className="rounded-[12px] border border-border bg-panel p-5">
            <h2 className="text-[14px] font-medium text-ink">Mode, trust, rules &amp; jobs</h2>
            <p className="mt-1 text-[13px] text-muted">
              Mode and trust controls, rule previews, setup options, history, and jobs are connected in the next
              slice.
            </p>
          </section>
        </TabsContent>
      </Tabs>

      <AlertDialog open={detachOpen} onOpenChange={setDetachOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Detach {peer.displayName}?</AlertDialogTitle>
            <AlertDialogDescription>
              This pauses the relationship locally. Inbound/outbound delivery, approving drafts, and rule
              authoring/confirmation stop until you re-attach. Active Reply-watch jobs are cancelled and audited;
              Postbox mail is deferred and suspended outbox rows resume automatically. Transcript, rules, and pending
              cards stay stored.
            </AlertDialogDescription>
          </AlertDialogHeader>
          {peerMutation.error ? (
            <Notice tone="danger">{errorMessage(peerMutation.error)}</Notice>
          ) : null}
          <AlertDialogFooter>
            <AlertDialogCancel disabled={peerMutation.isPending}>Keep active</AlertDialogCancel>
            <AlertDialogAction
              disabled={peerMutation.isPending}
              onClick={(event) => {
                event.preventDefault();
                peerMutation.mutate({
                  path: `/api/peers/${encodeURIComponent(peer.agentId)}/pause`,
                  body: { confirm: true },
                });
              }}
            >
              {peerMutation.isPending ? "Detaching…" : "Detach connection"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog open={resumeOpen} onOpenChange={setResumeOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Re-attach {peer.displayName}?</AlertDialogTitle>
            <AlertDialogDescription>
              This resumes the paused relationship locally and re-enables delivery, approvals, and rule workflows.
              Pending approvals/rules remain subject to their own expiry and daemon checks.
            </AlertDialogDescription>
          </AlertDialogHeader>
          {peerMutation.error ? (
            <Notice tone="danger">{errorMessage(peerMutation.error)}</Notice>
          ) : null}
          <AlertDialogFooter>
            <AlertDialogCancel disabled={peerMutation.isPending}>Keep detached</AlertDialogCancel>
            <AlertDialogAction
              disabled={peerMutation.isPending}
              onClick={(event) => {
                event.preventDefault();
                peerMutation.mutate({
                  path: `/api/peers/${encodeURIComponent(peer.agentId)}/resume`,
                  body: { confirm: true },
                });
              }}
            >
              {peerMutation.isPending ? "Re-attaching…" : "Re-attach connection"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <Dialog open={revokeOpen} onOpenChange={setRevokeOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-danger" />
              Revoke {peer.displayName} permanently?
            </DialogTitle>
            <DialogDescription>
              Revocation is permanent and immediately blocks inbound/outbound delivery, cancels active jobs, and hides
              this relationship from actionable approvals. Transcript and history are preserved. Reconnecting requires
              a fresh invite and mutual SAS confirmation.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-1.5">
            <Label htmlFor="revoke-confirm">Type REVOKE to confirm</Label>
            <Input
              id="revoke-confirm"
              autoComplete="off"
              value={revokeInput}
              onChange={(event) => setRevokeInput(event.target.value)}
              placeholder="REVOKE"
              className="font-mono"
            />
          </div>
          {peerMutation.error ? (
            <Notice tone="danger">{errorMessage(peerMutation.error)}</Notice>
          ) : null}
          <DialogFooter>
            <Button variant="secondary" onClick={() => setRevokeOpen(false)} disabled={peerMutation.isPending}>
              Cancel
            </Button>
            <Button
              variant="danger"
              disabled={revokeInput !== "REVOKE" || peerMutation.isPending}
              onClick={() => {
                setActionNotice(null);
                peerMutation.mutate({
                  path: `/api/peers/${encodeURIComponent(peer.agentId)}/revoke`,
                  body: { confirm: "REVOKE" },
                });
              }}
            >
              {peerMutation.isPending ? "Revoking…" : "Revoke permanently"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
