import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { MessageSquare, Plus, RefreshCw, ShieldAlert, Trash2 } from "lucide-react";
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { CopyButton } from "@/components/CopyButton";
import { PeerStateBadge } from "@/components/ConnectionBadges";
import { PageHeader } from "@/components/PageHeader";
import { showToast } from "@/components/Toast";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge, type BadgeTone } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input, Label, Textarea } from "@/components/ui/input";
import { LoadingState } from "@/components/ui/loading";
import { Notice } from "@/components/ui/notice";
import { ApiError, apiFetch, errorMessage } from "@/lib/api";
import { displaySafeLine, displaySafeText } from "@/lib/display";
import type {
  FlagLatchView,
  FlagsClearResponse,
  PeerView,
  PeersResponse,
  QuickReplyTemplateStatus,
  QuickReplyTemplateView,
  TemplatePreviewResponse,
  TemplatePreviewView,
  TemplateResponse,
  TemplateRevokeResponse,
  TemplatesResponse,
} from "@/lib/types";
import { formatRelative, formatUtc, shortAgentId } from "@/lib/utils";
import { useAuthenticatedSession } from "@/providers/SessionProvider";

function statusTone(status: QuickReplyTemplateStatus): BadgeTone {
  switch (status) {
    case "active":
      return "success";
    case "expired":
    case "exhausted":
      return "warning";
    case "revoked":
      return "danger";
    default:
      return "neutral";
  }
}

function useTemplateInvalidation(peerAgentId: string) {
  const queryClient = useQueryClient();
  return () => {
    void queryClient.invalidateQueries({ queryKey: ["templates", peerAgentId] });
    void queryClient.invalidateQueries({ queryKey: ["templates"] });
    void queryClient.invalidateQueries({ queryKey: ["status"] });
    void queryClient.invalidateQueries({ queryKey: ["audit"] });
    void queryClient.invalidateQueries({ queryKey: ["approvals"] });
    void queryClient.invalidateQueries({ queryKey: ["approval"] });
  };
}

function CreateTemplateDialog({
  peer,
  csrf,
  open,
  onOpenChange,
}: {
  peer: PeerView;
  csrf: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const invalidate = useTemplateInvalidation(peer.agentId);
  const [label, setLabel] = useState("");
  const [text, setText] = useState("");
  const [maxUses, setMaxUses] = useState("1");
  const [ttlHours, setTtlHours] = useState("24");
  const [preview, setPreview] = useState<TemplatePreviewView | null>(null);
  const [confirmed, setConfirmed] = useState(false);
  const [formError, setFormError] = useState<unknown>(null);

  useEffect(() => {
    if (!open) return;
    setLabel("");
    setText("");
    setMaxUses("1");
    setTtlHours("24");
    setPreview(null);
    setConfirmed(false);
    setFormError(null);
  }, [open]);

  const clearPreview = () => {
    setPreview(null);
    setConfirmed(false);
    setFormError(null);
  };

  const previewMutation = useMutation({
    mutationFn: () =>
      apiFetch<TemplatePreviewResponse>(`/api/peers/${encodeURIComponent(peer.agentId)}/templates/preview`, {
        method: "POST",
        body: {
          label,
          text,
          maxUses: Number(maxUses),
          expiresInHours: Number(ttlHours),
        },
        csrf,
      }),
    onSuccess: (data) => {
      setPreview(data.preview);
      setConfirmed(false);
      setFormError(null);
    },
    onError: (error) => {
      setPreview(null);
      setConfirmed(false);
      setFormError(error);
    },
  });

  const createMutation = useMutation({
    mutationFn: () => {
      if (!preview) throw new Error("preview is required before create");
      return apiFetch<TemplateResponse>(`/api/peers/${encodeURIComponent(peer.agentId)}/templates`, {
        method: "POST",
        body: {
          label,
          text,
          maxUses: Number(maxUses),
          expiresAtMs: preview.expiresAtMs,
          expectedTemplateHash: preview.templateHash,
          confirm: true,
        },
        csrf,
      });
    },
    onSuccess: () => {
      showToast("Quick reply created.");
      invalidate();
      onOpenChange(false);
    },
    onError: (error) => {
      setFormError(error);
      if (error instanceof ApiError && error.code === "template_stale") {
        setPreview(null);
        setConfirmed(false);
      }
    },
  });

  const busy = previewMutation.isPending || createMutation.isPending;
  const confirmId = `qr-confirm-${peer.agentId}`;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-2xl">
        <DialogHeader>
          <DialogTitle>New quick reply for {displaySafeLine(peer.displayName, 80)}</DialogTitle>
          <DialogDescription>
            Human-authored exact text. Quick replies may auto-send only as a reply to an unflagged inbound turn
            within the use and expiry limits you confirm here. Only create replies you would be fine sending
            unexpectedly.
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-3">
          <div className="grid gap-3 sm:grid-cols-[1fr_150px]">
            <div className="space-y-1.5">
              <Label htmlFor={`qr-label-${peer.agentId}`}>Label</Label>
              <Input
                id={`qr-label-${peer.agentId}`}
                value={label}
                maxLength={64}
                placeholder="Short name (1–64 characters)"
                onChange={(event) => {
                  setLabel(event.target.value);
                  clearPreview();
                }}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor={`qr-ttl-${peer.agentId}`}>Expires in hours (1–168)</Label>
              <Input
                id={`qr-ttl-${peer.agentId}`}
                type="number"
                min={1}
                max={168}
                value={ttlHours}
                onChange={(event) => {
                  setTtlHours(event.target.value);
                  clearPreview();
                }}
              />
            </div>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor={`qr-text-${peer.agentId}`}>Exact text</Label>
            <Textarea
              id={`qr-text-${peer.agentId}`}
              value={text}
              rows={4}
              placeholder="The exact bytes the peer will receive"
              onChange={(event) => {
                setText(event.target.value);
                clearPreview();
              }}
            />
          </div>
          <div className="max-w-[180px] space-y-1.5">
            <Label htmlFor={`qr-max-uses-${peer.agentId}`}>Max uses (1–10)</Label>
            <Input
              id={`qr-max-uses-${peer.agentId}`}
              type="number"
              min={1}
              max={10}
              value={maxUses}
              onChange={(event) => {
                setMaxUses(event.target.value);
                clearPreview();
              }}
            />
          </div>

          {formError ? (
            <Notice tone="danger" title="Quick reply was not saved">
              {errorMessage(formError)}
            </Notice>
          ) : null}

          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="secondary"
              onClick={() => previewMutation.mutate()}
              disabled={busy || label.trim().length === 0 || text.trim().length === 0}
            >
              Preview exact reply
            </Button>
            <span className="text-[12px] text-muted">Preview first; nothing is saved until you confirm and create.</span>
          </div>

          {preview ? (
            <div className="space-y-3 rounded-[10px] border border-border bg-surface px-3.5 py-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-[13px] font-medium text-ink">Preview: {displaySafeLine(preview.label, 80)}</div>
                <Badge tone="info">not saved yet</Badge>
              </div>
              <div className="rounded-[8px] border border-border bg-panel px-3 py-2 text-[13px] leading-6 break-words whitespace-pre-wrap text-ink">
                {displaySafeText(preview.text)}
              </div>
              <dl className="grid gap-x-4 gap-y-1.5 text-[12px] sm:grid-cols-[130px_1fr]">
                <dt className="text-muted">Characters</dt>
                <dd className="font-mono text-ink">
                  label {preview.labelChars} · text {preview.textChars}
                </dd>
                <dt className="text-muted">Data classes</dt>
                <dd className="font-mono text-ink">{preview.dataClasses.join(", ")}</dd>
                <dt className="text-muted">Auto-send limits</dt>
                <dd className="font-mono text-ink">
                  up to {preview.maxUses} use(s) · expires {formatUtc(preview.expiresAtMs)} (
                  {formatRelative(preview.expiresAtMs)})
                </dd>
                <dt className="text-muted">Template hash</dt>
                <dd className="min-w-0 font-mono text-[11px] break-all text-ink">{preview.templateHash}</dd>
                <dt className="text-muted">Draft hash</dt>
                <dd className="min-w-0 font-mono text-[11px] break-all text-ink">{preview.draftHash}</dd>
              </dl>
              <Notice tone="warning" title="Only create replies you would be fine sending unexpectedly">
                Auto-sends only as a reply to an unflagged inbound turn within these limits. Flagged inbound turns hold
                this reply for human approval. Each send attempt after reservation consumes one use and uses are never
                refunded.
              </Notice>
              <div className="flex items-start gap-2">
                <Checkbox
                  id={confirmId}
                  checked={confirmed}
                  onCheckedChange={(value) => setConfirmed(value === true)}
                />
                <Label htmlFor={confirmId} className="leading-5">
                  I confirm this exact text, {preview.maxUses} maximum use(s), and the expiry shown above.
                </Label>
              </div>
            </div>
          ) : null}
        </div>
        <DialogFooter>
          <Button variant="secondary" onClick={() => onOpenChange(false)} disabled={busy}>
            Cancel
          </Button>
          <Button
            onClick={() => createMutation.mutate()}
            disabled={!preview || !confirmed || busy}
          >
            Create quick reply
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function ClearLatchDialog({
  peer,
  latch,
  csrf,
  open,
  onOpenChange,
}: {
  peer: PeerView;
  latch: FlagLatchView;
  csrf: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const invalidate = useTemplateInvalidation(peer.agentId);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    if (open) setError(null);
  }, [open]);

  const mutation = useMutation({
    mutationFn: () =>
      apiFetch<FlagsClearResponse>(`/api/peers/${encodeURIComponent(peer.agentId)}/flags/clear`, {
        method: "POST",
        body: {
          confirm: true,
          expectedFlaggedMessageId: latch.flaggedMessageId,
          expectedSetAtMs: latch.setAtMs,
        },
        csrf,
      }),
    onSuccess: (data) => {
      showToast(data.cleared ? "Flagged-inbound hold cleared." : "No flagged-inbound hold was active.");
      invalidate();
      onOpenChange(false);
    },
    onError: (failure) => {
      setError(failure);
      if (failure instanceof ApiError && failure.code === "flag_latch_changed") {
        invalidate();
      }
    },
  });

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Clear flagged-inbound hold for {displaySafeLine(peer.displayName, 80)}?</DialogTitle>
          <DialogDescription>
            Clearing does not send or approve the flagged message. The latest flagged inbound message itself still
            holds quick replies until a human reply/approval or a newer benign inbound turn.
          </DialogDescription>
        </DialogHeader>
        <dl className="grid gap-x-4 gap-y-2 rounded-[10px] border border-border bg-surface px-3.5 py-3 text-[12px] sm:grid-cols-[140px_1fr]">
          <dt className="text-muted">Flagged message</dt>
          <dd className="font-mono break-all text-ink">{displaySafeLine(latch.flaggedMessageId, 128)}</dd>
          <dt className="text-muted">Hold set at</dt>
          <dd className="font-mono text-ink">
            {formatUtc(latch.setAtMs)} ({formatRelative(latch.setAtMs)})
          </dd>
        </dl>
        {error ? (
          <Notice tone="danger" title="Hold was not cleared">
            {errorMessage(error)}
          </Notice>
        ) : null}
        <DialogFooter>
          <Button variant="secondary" onClick={() => onOpenChange(false)} disabled={mutation.isPending}>
            Cancel
          </Button>
          <Button onClick={() => mutation.mutate()} disabled={mutation.isPending}>
            Clear hold
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function RevokeTemplateDialog({
  peerAgentId,
  template,
  csrf,
}: {
  peerAgentId: string;
  template: QuickReplyTemplateView;
  csrf: string;
}) {
  const [open, setOpen] = useState(false);
  const invalidate = useTemplateInvalidation(peerAgentId);
  const mutation = useMutation({
    mutationFn: () =>
      apiFetch<TemplateRevokeResponse>(`/api/templates/${encodeURIComponent(template.choiceId)}/revoke`, {
        method: "POST",
        body: { confirm: true },
        csrf,
      }),
    onSuccess: (data) => {
      showToast(
        data.alreadyRevoked
          ? "Quick reply was already revoked."
          : `Quick reply revoked (${data.cancelledOutbox} queued copy(ies) withdrawn, ${data.pendingHolds} held draft(s) kept pending).`,
      );
      invalidate();
    },
    onError: (error) => {
      showToast(`Revoke failed: ${errorMessage(error)}`);
      invalidate();
    },
  });

  return (
    <AlertDialog open={open} onOpenChange={setOpen}>
      <Button variant="secondary" size="sm" onClick={() => setOpen(true)} aria-label={`Revoke ${template.label}`}>
        <Trash2 className="h-3.5 w-3.5" /> Revoke
      </Button>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>Revoke this quick reply?</AlertDialogTitle>
          <AlertDialogDescription>
            Revoking is immediate and idempotent. Queued Postbox copies are withdrawn (never deleted), and already-held
            drafts stay pending for explicit human approval. The template cannot be re-enabled; create a new quick reply
            if needed.
          </AlertDialogDescription>
        </AlertDialogHeader>
        <div className="rounded-[10px] border border-border bg-surface px-3.5 py-3 text-[12px]">
          <div className="font-medium break-words text-ink">{displaySafeLine(template.label, 80)}</div>
          <div className="mt-1 font-mono text-[11px] break-all text-muted">{template.choiceId}</div>
        </div>
        <AlertDialogFooter>
          <AlertDialogCancel>Keep quick reply</AlertDialogCancel>
          <AlertDialogAction onClick={() => mutation.mutate()}>Revoke quick reply</AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

function TemplateCard({
  peer,
  template,
  csrf,
}: {
  peer: PeerView;
  template: QuickReplyTemplateView;
  csrf: string;
}) {
  return (
    <li className="rounded-[10px] border border-border bg-panel px-4 py-3.5">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <h3 className="text-[14px] font-medium break-words text-ink">{displaySafeLine(template.label, 80)}</h3>
          <div className="mt-0.5 flex flex-wrap items-center gap-1.5 font-mono text-[11px] text-muted">
            <span className="break-all">{displaySafeLine(template.choiceId, 80)}</span>
            <CopyButton value={template.choiceId} label="Copy choice ID" />
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <Badge tone={statusTone(template.status)}>{template.status}</Badge>
          {template.integrityOk ? (
            <Badge tone="success">integrity ok</Badge>
          ) : (
            <Badge tone="danger">integrity failed</Badge>
          )}
          <Badge tone={template.usable ? "info" : "neutral"}>
            {template.usable ? "usable" : "not usable"}
          </Badge>
        </div>
      </div>
      <div className="mt-3 rounded-[8px] border border-border bg-surface px-3 py-2 text-[13px] leading-6 break-words whitespace-pre-wrap text-ink">
        {displaySafeText(template.text)}
      </div>
      {!template.integrityOk ? (
        <Notice tone="danger" title="Integrity check failed" className="mt-3">
          This stored row no longer matches its template or draft hash and cannot be used. Revoke it to make it
          terminal.
        </Notice>
      ) : null}
      <dl className="mt-3 grid gap-x-4 gap-y-1.5 text-[12px] sm:grid-cols-[160px_1fr]">
        <dt className="text-muted">Uses</dt>
        <dd className="font-mono text-ink">
          {template.remainingUses} remaining of {template.maxUses} ({template.usesCount} used)
        </dd>
        <dt className="text-muted">Expiry</dt>
        <dd className="font-mono text-ink">
          {formatUtc(template.expiresAtMs)} ({formatRelative(template.expiresAtMs)})
        </dd>
        <dt className="text-muted">Created</dt>
        <dd className="font-mono text-ink">
          {formatUtc(template.createdAtMs)} ({formatRelative(template.createdAtMs)})
        </dd>
        {template.revokedAtMs !== null ? (
          <>
            <dt className="text-muted">Revoked</dt>
            <dd className="font-mono text-ink">
              {formatUtc(template.revokedAtMs)} · {displaySafeLine(template.revokeReason ?? "revoked", 40)}
            </dd>
          </>
        ) : null}
        <dt className="text-muted">Data classes</dt>
        <dd className="font-mono text-ink">{template.dataClasses.join(", ")}</dd>
        <dt className="text-muted">Capability</dt>
        <dd className="font-mono text-ink">{displaySafeLine(template.capability, 40)}</dd>
        <dt className="text-muted">Template hash</dt>
        <dd className="min-w-0 font-mono text-[11px] break-all text-ink">{displaySafeLine(template.templateHash, 200)}</dd>
      </dl>
      <p className="mt-2 text-[12px] leading-5 text-muted">
        Auto-sends only as a reply to an unflagged inbound turn within these limits; flagged inbound turns hold it for
        human approval.
      </p>
      {template.status !== "revoked" ? (
        <div className="mt-3 flex justify-end">
          <RevokeTemplateDialog peerAgentId={peer.agentId} template={template} csrf={csrf} />
        </div>
      ) : null}
    </li>
  );
}

function PeerTemplatesCard({
  peer,
  csrf,
}: {
  peer: PeerView;
  csrf: string;
}) {
  const [createOpen, setCreateOpen] = useState(false);
  const [clearOpen, setClearOpen] = useState(false);
  const templatesQuery = useQuery({
    queryKey: ["templates", peer.agentId],
    queryFn: () =>
      apiFetch<TemplatesResponse>(`/api/peers/${encodeURIComponent(peer.agentId)}/templates`),
  });
  const data = templatesQuery.data;
  const latch = data?.flaggedInbound ?? null;
  const templates = data?.templates ?? [];
  const active = peer.state === "active";

  return (
    <section
      className="rounded-[12px] border border-border bg-panel"
      aria-label={`Quick replies for ${displaySafeLine(peer.displayName, 80)}`}
    >
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-border px-4 py-3.5 sm:px-5">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-[15px] font-medium break-words text-ink">{displaySafeLine(peer.displayName, 80)}</h2>
            <PeerStateBadge state={peer.state} />
          </div>
          <div className="mt-1 flex items-center gap-1 font-mono text-[11px] text-muted">
            <span title={peer.agentId}>{displaySafeLine(shortAgentId(peer.agentId), 32)}</span>
            <CopyButton value={peer.agentId} label="Copy peer agent ID" />
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="secondary"
            size="sm"
            onClick={() => void templatesQuery.refetch()}
            aria-label={`Refresh quick replies for ${displaySafeLine(peer.displayName, 80)}`}
          >
            <RefreshCw className="h-3.5 w-3.5" /> Refresh
          </Button>
          {active ? (
            <Button size="sm" onClick={() => setCreateOpen(true)}>
              <Plus className="h-3.5 w-3.5" /> New quick reply
            </Button>
          ) : null}
        </div>
      </div>

      <div className="space-y-4 px-4 py-4 sm:px-5">
        {templatesQuery.error ? (
          <Notice tone="danger" title="Could not load quick replies">
            <div className="space-y-2">
              <p>{errorMessage(templatesQuery.error)}</p>
              <Button variant="secondary" size="sm" onClick={() => void templatesQuery.refetch()}>
                Retry
              </Button>
            </div>
          </Notice>
        ) : null}

        {latch ? (
          <Notice tone="warning" title="Flagged inbound hold active">
            <div className="space-y-2">
              <p>
                Inbound message{" "}
                <span className="font-mono break-all">{displaySafeLine(latch.flaggedMessageId, 128)}</span> was flagged
                at {formatUtc(latch.setAtMs)} ({formatRelative(latch.setAtMs)}). Quick replies are held for human
                approval until you clear this hold and the latest flagged inbound is no longer the current turn.
                Clearing the hold does not send or approve the flagged message; the latest flagged inbound still holds
                until a human reply/approval or a newer benign turn.
              </p>
              <Button variant="secondary" size="sm" onClick={() => setClearOpen(true)}>
                Clear flagged hold
              </Button>
            </div>
          </Notice>
        ) : null}

        {templatesQuery.isLoading ? (
          <LoadingState label="Loading quick replies">
            <div className="h-24 animate-pulse rounded-[10px] border border-border bg-surface" />
          </LoadingState>
        ) : null}

        {!templatesQuery.isLoading && data && templates.length === 0 ? (
          <div className="rounded-[10px] border border-dashed border-border px-4 py-6 text-center text-[13px] text-muted">
            No quick replies for this connection.
            {active ? " Create one with a preview so you can confirm the exact text." : " Re-attach this connection to create quick replies."}
          </div>
        ) : null}

        {templates.length > 0 ? (
          <ul className="space-y-3">
            {templates.map((template) => (
              <TemplateCard key={template.choiceId} peer={peer} template={template} csrf={csrf} />
            ))}
          </ul>
        ) : null}

        {!active ? (
          <p className="text-[12px] leading-5 text-muted">
            This connection is not active; existing quick replies are shown for history only and cannot be used until
            the relationship is active again (re-pairing creates a new relationship and does not inherit them).
          </p>
        ) : null}
      </div>

      {active ? (
        <CreateTemplateDialog peer={peer} csrf={csrf} open={createOpen} onOpenChange={setCreateOpen} />
      ) : null}
      {latch ? (
        <ClearLatchDialog peer={peer} latch={latch} csrf={csrf} open={clearOpen} onOpenChange={setClearOpen} />
      ) : null}
    </section>
  );
}

export function TemplatesPage() {
  const { csrf } = useAuthenticatedSession();
  const peersQuery = useQuery({
    queryKey: ["peers"],
    queryFn: () => apiFetch<PeersResponse>("/api/peers"),
  });
  const peers = peersQuery.data?.peers ?? [];

  return (
    <div className="space-y-5">
      <PageHeader
        title="Quick replies"
        description="Human-authored exact-text replies. Quick replies may auto-send only as a reply to an unflagged inbound turn within their use and expiry limits; flagged inbound turns hold them for human approval. ACP agents cannot use quick replies, and only humans can create, revoke, or clear holds."
        actions={
          <Button variant="secondary" onClick={() => void peersQuery.refetch()}>
            <RefreshCw className="h-4 w-4" /> Refresh
          </Button>
        }
      />

      <Notice tone="info" title="How quick replies work">
        Free-text drafts always wait for your explicit approval. A quick reply is exact immutable text scoped to one
        connection, with a maximum number of uses and an expiry (1–168 hours). The host agent or broker may select one
        by choice ID; it auto-sends only when the inbound turn is unflagged, no approval is pending, and the last
        outbound message was not automatic. Flagged inbound turns hold it as an ordinary approval, with provenance. Each
        send attempt after reservation consumes one use and uses are never refunded. Revoking is immediate; held drafts
        stay pending, and queued Postbox copies are withdrawn rather than deleted.
      </Notice>

      {peersQuery.error ? (
        <Notice tone="danger" title="Could not load connections">
          <div className="space-y-2">
            <p>{errorMessage(peersQuery.error)}</p>
            <Button variant="secondary" size="sm" onClick={() => void peersQuery.refetch()}>
              Retry
            </Button>
          </div>
        </Notice>
      ) : null}

      {peersQuery.isLoading ? (
        <LoadingState label="Loading connections for quick replies">
          <div className="h-40 animate-pulse rounded-[12px] border border-border bg-panel" />
        </LoadingState>
      ) : null}

      {!peersQuery.isLoading && peersQuery.data && peers.length === 0 ? (
        <section className="rounded-[12px] border border-border bg-panel px-5 py-8 text-center">
          <MessageSquare className="mx-auto h-6 w-6 text-muted" />
          <h2 className="mt-2 text-[15px] font-medium text-ink">No connections yet</h2>
          <p className="mx-auto mt-1 max-w-md text-[13px] leading-5 text-muted">
            Quick replies are scoped to one paired connection. Pair a peer first, then create exact replies here.
          </p>
          <div className="mt-3">
            <Link to="/connect" className="text-[13px] text-focus underline-offset-2 hover:underline">
              Go to Connect
            </Link>
          </div>
        </section>
      ) : null}

      {peersQuery.data && peers.length > 0 ? (
        <div className="space-y-4">
          <div className="flex items-start gap-2 text-[12px] leading-5 text-muted">
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
            <span>
              Only create replies you would be fine sending unexpectedly. Template text is visible to host agents and
              their model providers for selection; quick replies are not secrets.
            </span>
          </div>
          {peers.map((peer) => (
            <PeerTemplatesCard key={peer.agentId} peer={peer} csrf={csrf} />
          ))}
        </div>
      ) : null}
    </div>
  );
}
