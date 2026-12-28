import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowRight, LoaderCircle, Plus } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { PageHeader } from "@/components/PageHeader";
import { InvitePanel } from "@/components/InvitePanel";
import { SasConfirmationCard } from "@/components/SasConfirmationCard";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input, Label, Textarea } from "@/components/ui/input";
import { Notice } from "@/components/ui/notice";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { apiFetch, errorMessage } from "@/lib/api";
import { displaySafeLine, displaySafeText } from "@/lib/display";
import type {
  PairingSessionResponse,
  PairingSessionView,
  PairingSessionsResponse,
} from "@/lib/types";
import { formatRelative, formatUtc } from "@/lib/utils";
import { useAuthenticatedSession } from "@/providers/SessionProvider";

const TERMINAL_STATES = new Set(["paired", "rejected", "cancelled", "expired", "failed"]);
const CANCELABLE_STATES = new Set(["starting", "waiting", "dialing", "awaiting_confirmation"]);

function isActiveSession(session: PairingSessionView): boolean {
  return !TERMINAL_STATES.has(session.state);
}

function stateLabel(state: PairingSessionView["state"]): string {
  switch (state) {
    case "starting":
      return "Starting";
    case "waiting":
      return "Waiting for peer";
    case "dialing":
      return "Dialing";
    case "awaiting_confirmation":
      return "Awaiting confirmation";
    case "pairing":
      return "Completing pairing";
    case "paired":
      return "Paired";
    case "rejected":
      return "Rejected";
    case "cancelled":
      return "Cancelled";
    case "expired":
      return "Expired";
    case "failed":
      return "Failed";
  }
}

function sessionLabel(session: PairingSessionView): string {
  const peerName = session.prompt?.peer.displayName ?? session.peer?.displayName;
  if (peerName) return displaySafeLine(peerName, 80);
  return session.role === "host" ? "Waiting for invitee" : "Invite link";
}

export function ConnectPage() {
  const { csrf } = useAuthenticatedSession();
  const queryClient = useQueryClient();
  const [tab, setTab] = useState<"host" | "join">("host");
  const [currentSessionId, setCurrentSessionId] = useState<string | null>(null);
  const autoSelectedRef = useRef(false);

  // Host form
  const [displayName, setDisplayName] = useState("");
  const [ttlHours, setTtlHours] = useState("24");
  const [hostListen, setHostListen] = useState("127.0.0.1:0");
  const [hostAdvertise, setHostAdvertise] = useState("");
  // Join form
  const [invite, setInvite] = useState("");
  const [joinListen, setJoinListen] = useState("127.0.0.1:0");
  const [joinAdvertise, setJoinAdvertise] = useState("");
  const [formError, setFormError] = useState<string | null>(null);

  const sessionsQuery = useQuery({
    queryKey: ["pairing-sessions"],
    queryFn: () => apiFetch<PairingSessionsResponse>("/api/pairing/sessions"),
    refetchInterval: 700,
  });
  const sessions = sessionsQuery.data?.sessions ?? [];

  useEffect(() => {
    if (autoSelectedRef.current) return;
    if (!sessionsQuery.isSuccess) return;
    autoSelectedRef.current = true;
    if (!currentSessionId) {
      const active = sessions.find(isActiveSession);
      if (active) {
        setCurrentSessionId(active.sessionId);
        setTab(active.role);
      }
    }
  }, [sessionsQuery.isSuccess, sessions, currentSessionId]);

  const applySession = (session: PairingSessionView) => {
    queryClient.setQueryData<PairingSessionsResponse>(["pairing-sessions"], (old) => ({
      sessions: [
        session,
        ...(old?.sessions ?? []).filter((entry) => entry.sessionId !== session.sessionId),
      ],
    }));
    void queryClient.invalidateQueries({ queryKey: ["pairing-sessions"] });
  };

  const hostMutation = useMutation({
    mutationFn: (body: Record<string, unknown>) =>
      apiFetch<PairingSessionResponse>("/api/pairing/host", { method: "POST", body, csrf }),
    onSuccess: (data) => {
      applySession(data.session);
      setCurrentSessionId(data.session.sessionId);
      setFormError(null);
    },
  });

  const joinMutation = useMutation({
    mutationFn: (body: Record<string, unknown>) =>
      apiFetch<PairingSessionResponse>("/api/pairing/join", { method: "POST", body, csrf }),
    onSuccess: (data) => {
      applySession(data.session);
      setCurrentSessionId(data.session.sessionId);
      setFormError(null);
    },
  });

  const decisionMutation = useMutation({
    mutationFn: (variables: { id: string; accept: boolean }) =>
      apiFetch<PairingSessionResponse>(`/api/pairing/sessions/${encodeURIComponent(variables.id)}/decision`, {
        method: "POST",
        body: { accept: variables.accept },
        csrf,
      }),
    onSuccess: (data) => {
      applySession(data.session);
      void queryClient.invalidateQueries({ queryKey: ["peers"] });
      void queryClient.invalidateQueries({ queryKey: ["status"] });
    },
  });

  const cancelMutation = useMutation({
    mutationFn: (id: string) =>
      apiFetch<PairingSessionResponse>(`/api/pairing/sessions/${encodeURIComponent(id)}/cancel`, {
        method: "POST",
        body: {},
        csrf,
      }),
    onSuccess: (data) => applySession(data.session),
  });

  const currentSession = sessions.find((session) => session.sessionId === currentSessionId) ?? null;
  const visibleSession = currentSession && currentSession.role === tab ? currentSession : null;
  const activeSessions = sessions.filter(isActiveSession);
  const actionError =
    formError ??
    (hostMutation.error
      ? errorMessage(hostMutation.error)
      : joinMutation.error
        ? errorMessage(joinMutation.error)
        : decisionMutation.error
          ? errorMessage(decisionMutation.error)
          : cancelMutation.error
            ? errorMessage(cancelMutation.error)
            : null);
  const busy =
    hostMutation.isPending ||
    joinMutation.isPending ||
    decisionMutation.isPending ||
    cancelMutation.isPending;

  const resetCurrent = () => {
    setFormError(null);
    hostMutation.reset();
    joinMutation.reset();
    decisionMutation.reset();
    cancelMutation.reset();
    setCurrentSessionId(null);
  };

  const submitHost = (event: FormEvent) => {
    event.preventDefault();
    const hours = Number(ttlHours);
    if (!Number.isInteger(hours) || hours < 1 || hours > 168) {
      setFormError("Invite lifetime must be a whole number of hours between 1 and 168.");
      return;
    }
    setFormError(null);
    const body: Record<string, unknown> = { ttlHours: hours };
    if (displayName.trim()) body.displayName = displayName.trim();
    if (hostListen.trim()) body.listen = hostListen.trim();
    if (hostAdvertise.trim()) body.advertise = hostAdvertise.trim();
    hostMutation.mutate(body);
  };

  const submitJoin = (event: FormEvent) => {
    event.preventDefault();
    if (!invite.trim()) {
      setFormError("Paste the invite link or code first.");
      return;
    }
    setFormError(null);
    const body: Record<string, unknown> = { invite: invite.trim() };
    if (joinListen.trim()) body.listen = joinListen.trim();
    if (joinAdvertise.trim()) body.advertise = joinAdvertise.trim();
    joinMutation.mutate(body);
  };

  const openSession = (session: PairingSessionView) => {
    setCurrentSessionId(session.sessionId);
    setTab(session.role);
    setFormError(null);
    hostMutation.reset();
    joinMutation.reset();
    decisionMutation.reset();
    cancelMutation.reset();
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="New connection"
        description="Pair directly with another person's agent. Invites are single-use, pairing requires an explicit SAS confirmation on both sides, and no relationship is active until both confirm."
        actions={
          <Link
            to="/"
            className="text-[13px] font-medium text-muted underline-offset-4 hover:text-ink hover:underline"
          >
            Back to Connections
          </Link>
        }
      />

      {activeSessions.length > 0 ? (
        <section className="rounded-[12px] border border-border bg-panel">
          <div className="border-b border-border px-4 py-2.5">
            <div className="font-mono text-[10px] tracking-[0.12em] text-muted uppercase">
              Active pairing sessions
            </div>
          </div>
          <div className="divide-y divide-border">
            {activeSessions.map((session) => (
              <div key={session.sessionId} className="flex flex-wrap items-center gap-2 px-4 py-2.5">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-[13px] font-medium text-ink">{sessionLabel(session)}</span>
                    <Badge tone={session.state === "awaiting_confirmation" ? "warning" : "info"}>
                      {stateLabel(session.state)}
                    </Badge>
                    <Badge tone="outline">{session.role === "host" ? "Host" : "Join"}</Badge>
                  </div>
                  <div className="mt-0.5 text-[11px] text-muted">
                    Started {formatUtc(session.createdAtMs)} ({formatRelative(session.createdAtMs)})
                  </div>
                </div>
                <Button variant="secondary" size="sm" onClick={() => openSession(session)}>
                  Open
                </Button>
                {CANCELABLE_STATES.has(session.state) ? (
                  <Button
                    variant="ghost"
                    size="sm"
                    disabled={cancelMutation.isPending}
                    onClick={() => {
                      setCurrentSessionId(session.sessionId);
                      setTab(session.role);
                      cancelMutation.mutate(session.sessionId);
                    }}
                  >
                    Cancel
                  </Button>
                ) : null}
              </div>
            ))}
          </div>
        </section>
      ) : null}

      <section className="rounded-[12px] border border-border bg-panel p-4 sm:p-5">
        <Tabs
          value={tab}
          onValueChange={(value) => {
            setTab(value as "host" | "join");
            setFormError(null);
            hostMutation.reset();
            joinMutation.reset();
            decisionMutation.reset();
            cancelMutation.reset();
          }}
        >
          <TabsList>
            <TabsTrigger value="host">Invite someone</TabsTrigger>
            <TabsTrigger value="join">Join an invite</TabsTrigger>
          </TabsList>
          {actionError ? (
            <Notice tone="danger" className="mt-4">
              {actionError}
            </Notice>
          ) : null}
          <TabsContent value="host" className="mt-4">
            {visibleSession ? (
              <SessionDetail
                session={visibleSession}
                busy={busy}
                onDecision={(accept) =>
                  decisionMutation.mutate({ id: visibleSession.sessionId, accept })
                }
                onCancel={() => cancelMutation.mutate(visibleSession.sessionId)}
                onReset={resetCurrent}
              />
            ) : (
              <form onSubmit={submitHost} noValidate className="space-y-4" aria-label="Create invite">
                <div className="grid gap-4 sm:grid-cols-2">
                  <div className="space-y-1.5">
                    <Label htmlFor="host-display-name">Display name (optional)</Label>
                    <Input
                      id="host-display-name"
                      value={displayName}
                      maxLength={80}
                      placeholder="Defaults to your local agent name"
                      onChange={(event) => setDisplayName(event.target.value)}
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="host-ttl">Invite lifetime (hours)</Label>
                    <Input
                      id="host-ttl"
                      type="number"
                      min={1}
                      max={168}
                      value={ttlHours}
                      onChange={(event) => setTtlHours(event.target.value)}
                    />
                    <p className="text-[11px] text-muted">1–168 hours. Default 24.</p>
                  </div>
                </div>
                <details className="rounded-[10px] border border-border bg-surface px-3 py-2.5">
                  <summary className="cursor-pointer text-[12px] font-medium text-ink">
                    Advanced transport settings
                  </summary>
                  <div className="mt-3 grid gap-3 sm:grid-cols-2">
                    <div className="space-y-1.5">
                      <Label htmlFor="host-listen">Listen address</Label>
                      <Input
                        id="host-listen"
                        value={hostListen}
                        onChange={(event) => setHostListen(event.target.value)}
                        className="font-mono text-xs"
                      />
                    </div>
                    <div className="space-y-1.5">
                      <Label htmlFor="host-advertise">Advertise address (optional)</Label>
                      <Input
                        id="host-advertise"
                        value={hostAdvertise}
                        placeholder="Reachable host:port when listening on a wildcard"
                        onChange={(event) => setHostAdvertise(event.target.value)}
                        className="font-mono text-xs"
                      />
                    </div>
                  </div>
                  <p className="mt-2 text-[11px] leading-4 text-muted">
                    Web pairing uses TCP v3 Noise listeners. When listening on a wildcard address, set a reachable
                    advertise host:port. iroh pairing remains available through the CLI.
                  </p>
                </details>
                <div className="flex justify-end">
                  <Button type="submit" disabled={busy}>
                    <Plus className="h-4 w-4" />
                    {hostMutation.isPending ? "Creating invite…" : "Create invite"}
                  </Button>
                </div>
              </form>
            )}
          </TabsContent>
          <TabsContent value="join" className="mt-4">
            {visibleSession ? (
              <SessionDetail
                session={visibleSession}
                busy={busy}
                onDecision={(accept) =>
                  decisionMutation.mutate({ id: visibleSession.sessionId, accept })
                }
                onCancel={() => cancelMutation.mutate(visibleSession.sessionId)}
                onReset={resetCurrent}
              />
            ) : (
              <form onSubmit={submitJoin} noValidate className="space-y-4" aria-label="Join invite">
                <div className="space-y-1.5">
                  <Label htmlFor="join-invite">Invite link or code</Label>
                  <Textarea
                    id="join-invite"
                    value={invite}
                    rows={4}
                    placeholder="peergent://pair#…"
                    onChange={(event) => setInvite(event.target.value)}
                    className="font-mono text-[11px] leading-4 break-all"
                  />
                  <p className="text-[11px] leading-4 text-muted">
                    Paste the full single-use link from the inviter. You confirm the SAS first; the inviter confirms
                    next.
                  </p>
                </div>
                <details className="rounded-[10px] border border-border bg-surface px-3 py-2.5">
                  <summary className="cursor-pointer text-[12px] font-medium text-ink">
                    Advanced transport settings
                  </summary>
                  <div className="mt-3 grid gap-3 sm:grid-cols-2">
                    <div className="space-y-1.5">
                      <Label htmlFor="join-listen">Listen address</Label>
                      <Input
                        id="join-listen"
                        value={joinListen}
                        onChange={(event) => setJoinListen(event.target.value)}
                        className="font-mono text-xs"
                      />
                    </div>
                    <div className="space-y-1.5">
                      <Label htmlFor="join-advertise">Advertise address (optional)</Label>
                      <Input
                        id="join-advertise"
                        value={joinAdvertise}
                        placeholder="Reachable host:port when listening on a wildcard"
                        onChange={(event) => setJoinAdvertise(event.target.value)}
                        className="font-mono text-xs"
                      />
                    </div>
                  </div>
                </details>
                <div className="flex justify-end">
                  <Button type="submit" disabled={busy}>
                    <ArrowRight className="h-4 w-4" />
                    {joinMutation.isPending ? "Starting…" : "Join invite"}
                  </Button>
                </div>
              </form>
            )}
          </TabsContent>
        </Tabs>
      </section>
    </div>
  );
}

function SessionDetail({
  session,
  busy,
  onDecision,
  onCancel,
  onReset,
}: {
  session: PairingSessionView;
  busy: boolean;
  onDecision: (accept: boolean) => void;
  onCancel: () => void;
  onReset: () => void;
}) {
  const role = session.role;
  const peerLink =
    session.peer !== null ? `/connections/${encodeURIComponent(session.peer.agentId)}` : null;
  const cancelable = CANCELABLE_STATES.has(session.state);
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone="outline">{role === "host" ? "Hosting invite" : "Joining invite"}</Badge>
        <Badge
          tone={
            session.state === "paired"
              ? "success"
              : session.state === "failed" ||
                  session.state === "rejected" ||
                  session.state === "expired"
                ? "danger"
                : session.state === "awaiting_confirmation"
                  ? "warning"
                  : "info"
          }
        >
          {stateLabel(session.state)}
        </Badge>
        <span className="font-mono text-[11px] text-muted">
          Session {session.sessionId.slice(0, 8)}… · created {formatUtc(session.createdAtMs)}
        </span>
      </div>

      {session.state === "waiting" && session.inviteLink ? (
        <>
          <InvitePanel inviteLink={session.inviteLink} expiresAtMs={session.expiresAtMs} />
          <Notice tone="info">
            <span className="inline-flex items-center gap-2">
              <LoaderCircle className="h-4 w-4 animate-spin" />
              Waiting for the peer to join. Keep this page open; the session is listed server-side if you reload.
            </span>
          </Notice>
        </>
      ) : null}

      {(session.state === "starting" || session.state === "dialing") && (
        <Notice tone="info">
          <span className="inline-flex items-center gap-2">
            <LoaderCircle className="h-4 w-4 animate-spin" />
            {session.state === "starting" ? "Starting pairing worker…" : "Dialing the inviter…"}
          </span>
        </Notice>
      )}

      {session.state === "awaiting_confirmation" && session.prompt ? (
        <SasConfirmationCard
          prompt={session.prompt}
          role={role}
          busy={busy}
          onConfirm={() => onDecision(true)}
          onReject={() => onDecision(false)}
        />
      ) : null}

      {session.state === "pairing" ? (
        <Notice tone="info">
          <span className="inline-flex items-center gap-2">
            <LoaderCircle className="h-4 w-4 animate-spin" />
            Completing pairing and starting the inbound listener… This cannot be cancelled once confirmation is
            accepted.
          </span>
        </Notice>
      ) : null}

      {session.state === "paired" ? (
        <Notice tone="success" title={
            session.peer
              ? `Paired with ${displaySafeLine(session.peer.displayName, 80)}`
              : "Pairing complete"
          }>
          <div className="space-y-2">
            <p>
              The relationship is active. Its inbound listener stays available while this web server process runs.
            </p>
            <div className="flex flex-wrap gap-2">
              {peerLink ? (
                <Button asChild size="sm">
                  <Link to={peerLink}>Open connection</Link>
                </Button>
              ) : null}
              <Button variant="secondary" size="sm" onClick={onReset}>
                Done — new connection
              </Button>
            </div>
          </div>
        </Notice>
      ) : null}

      {session.state === "rejected" || session.state === "cancelled" || session.state === "expired" || session.state === "failed" ? (
        <Notice
          tone={session.state === "cancelled" ? "info" : "danger"}
          title={
            session.state === "cancelled"
              ? "Pairing cancelled"
              : session.state === "expired"
                ? "Invite expired"
                : session.state === "rejected"
                  ? "Pairing rejected"
                  : "Pairing failed"
          }
        >
          <div className="space-y-2">
            <p>
              {session.error?.message
                ? displaySafeText(session.error.message)
                : (session.state === "cancelled"
                  ? "No relationship was created."
                  : "No relationship was created. Start a fresh session to try again.")}
              {session.error ? (
                <span className="ml-1 font-mono text-[11px] text-muted">({session.error.code})</span>
              ) : null}
            </p>
            <Button variant="secondary" size="sm" onClick={onReset}>
              New connection
            </Button>
          </div>
        </Notice>
      ) : null}

      {cancelable ? (
        <div className="flex justify-end">
          <Button variant="secondary" onClick={onCancel} disabled={busy}>
            Cancel pairing
          </Button>
        </div>
      ) : null}
    </div>
  );
}
