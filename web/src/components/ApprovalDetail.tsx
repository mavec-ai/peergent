import { useIsFetching, useMutation, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, FileText, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import { CopyButton } from "@/components/CopyButton";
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
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Label, Textarea } from "@/components/ui/input";
import { Notice } from "@/components/ui/notice";
import { ApiError, apiFetch, errorMessage } from "@/lib/api";
import { displaySafeLine, displaySafeText } from "@/lib/display";
import type { ApprovalView, ApproveResponse, OutcomeResponse } from "@/lib/types";
import { formatRelative, formatUtc } from "@/lib/utils";
import { useAuthenticatedSession } from "@/providers/SessionProvider";

function formatBytes(size: number): string {
  if (size < 1024) return `${size} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KiB`;
  return `${(size / (1024 * 1024)).toFixed(1)} MiB`;
}

function statusTone(status: ApprovalView["status"]): "warning" | "info" | "success" | "danger" | "neutral" {
  switch (status) {
    case "pending":
      return "warning";
    case "sending":
      return "info";
    case "approved":
      return "success";
    case "denied":
    case "dropped":
      return "danger";
    default:
      return "neutral";
  }
}

function ExactDraftParts({ approval }: { approval: ApprovalView }) {
  return (
    <div className="space-y-2 rounded-[10px] border border-border bg-surface px-3.5 py-3">
      {approval.parts.map((part, index) =>
        part.type === "text" ? (
          <div key={index} className="text-[13px] leading-6 break-words whitespace-pre-wrap text-ink">
            {displaySafeText(part.text)}
          </div>
        ) : (
          <div key={index} className="flex items-start gap-2.5 rounded-[8px] border border-border bg-panel px-3 py-2">
            <FileText className="mt-0.5 h-4 w-4 shrink-0 text-muted" />
            <div className="min-w-0 text-[12px] leading-5">
              <div className="font-medium break-all text-ink">{displaySafeText(part.name)}</div>
              <div className="text-muted">
                {displaySafeText(part.mime)} · {formatBytes(part.size)}
              </div>
              <div className="font-mono text-[10px] break-all text-muted">sha256 {displaySafeText(part.sha256)}</div>
            </div>
          </div>
        ),
      )}
    </div>
  );
}

export function ApprovalDetail({ approval }: { approval: ApprovalView }) {
  const { csrf } = useAuthenticatedSession();
  const queryClient = useQueryClient();
  const approvalsRefetching = useIsFetching({ queryKey: ["approvals"] }) > 0;
  const [approveOpen, setApproveOpen] = useState(false);
  const [approveReason, setApproveReason] = useState("");
  const [denyOpen, setDenyOpen] = useState(false);
  const [dropOpen, setDropOpen] = useState(false);
  const [denyReason, setDenyReason] = useState("");
  const [dropReason, setDropReason] = useState("");

  useEffect(() => {
    setApproveOpen(false);
    setApproveReason("");
    setDenyOpen(false);
    setDropOpen(false);
    setDenyReason("");
    setDropReason("");
  }, [approval.approvalId]);

  const invalidateAll = () => {
    void queryClient.invalidateQueries({ queryKey: ["approvals"] });
    void queryClient.invalidateQueries({ queryKey: ["approval", approval.approvalId] });
    void queryClient.invalidateQueries({ queryKey: ["status"] });
    void queryClient.invalidateQueries({ queryKey: ["peers"] });
    void queryClient.invalidateQueries({ queryKey: ["peer", approval.peerAgentId] });
    void queryClient.invalidateQueries({ queryKey: ["messages", approval.peerAgentId] });
    void queryClient.invalidateQueries({ queryKey: ["audit"] });
    void queryClient.invalidateQueries({ queryKey: ["rules", approval.peerAgentId] });
  };

  const approveMutation = useMutation({
    mutationFn: (payload: { expectedDraftHash: string; reason?: string }) =>
      apiFetch<ApproveResponse>(`/api/approvals/${encodeURIComponent(approval.approvalId)}/approve`, {
        method: "POST",
        body: payload,
        csrf,
      }),
    onSuccess: (data) => {
      setApproveOpen(false);
      setApproveReason("");
      showToast(
        data.outcome.status === "sent"
          ? "Draft sent."
          : data.outcome.status === "queued"
            ? "Draft queued in Postbox."
            : `Draft ${data.outcome.status}.`,
      );
      invalidateAll();
    },
    onError: (error) => {
      if (error instanceof ApiError && (error.status === 409 || error.code === "delivery_failed")) {
        invalidateAll();
      }
    },
  });

  const terminalMutation = useMutation({
    mutationFn: (variables: { decision: "deny" | "drop"; reason: string }) =>
      apiFetch<OutcomeResponse>(`/api/approvals/${encodeURIComponent(approval.approvalId)}/${variables.decision}`, {
        method: "POST",
        body: variables.reason.trim() ? { reason: variables.reason.trim() } : {},
        csrf,
      }),
    onSuccess: (data, variables) => {
      if (variables.decision === "deny") {
        setDenyOpen(false);
        setDenyReason("");
        showToast("Draft denied.");
      } else {
        setDropOpen(false);
        setDropReason("");
        showToast("Draft dropped.");
      }
      void data;
      invalidateAll();
    },
    onError: (error) => {
      if (error instanceof ApiError && error.status === 409) invalidateAll();
    },
  });

  const isPending = approval.status === "pending";
  const blocked = approval.blockedReason !== null;
  const integrityBlocked = !approval.integrityOk;
  const inactiveReadOnly =
    approval.blockedReason === "relationship_inactive" ||
    approval.blockedReason === "relationship_superseded";
  const approveDisabled =
    !isPending || blocked || integrityBlocked || approveMutation.isPending || approvalsRefetching;
  const terminalDisabled = terminalMutation.isPending || approvalsRefetching;
  const trimmedApproveReason = approveReason.trim();
  const canSubmitApprove = !approveDisabled;
  const approveError = approveMutation.error;
  const staleError =
    approveError instanceof ApiError &&
    (approveError.code === "approval_stale" || approveError.code === "approval_resolved");
  const deliveryFailed =
    approveError instanceof ApiError &&
    (approveError.code === "delivery_failed" || approveError.status === 503);
  const approveErrorTitle = staleError
    ? "This approval changed; refreshed."
    : deliveryFailed
      ? "Draft remains pending"
      : "Approval was not sent";
  const denialError = terminalMutation.error;

  const blockedNotice = (() => {
    switch (approval.blockedReason) {
      case "relationship_paused":
        return {
          tone: "warning" as const,
          title: "Relationship is paused (detached)",
          text: "Approving and delivering this draft is blocked until you re-attach the connection. Deny and Drop remain available.",
        };
      case "relationship_inactive":
        return {
          tone: "danger" as const,
          title: "Relationship is inactive",
          text: "This approval belongs to a revoked, expired, or inactive relationship. It is read-only: no delivery or resolution action is available.",
        };
      case "relationship_superseded":
        return {
          tone: "danger" as const,
          title: "Approval belongs to a superseded relationship",
          text: "Re-pairing replaced this relationship. This approval is read-only: no delivery or resolution action is available.",
        };
      default:
        return null;
    }
  })();

  return (
    <div className="space-y-4">
      <section className="rounded-[12px] border border-border bg-panel">
        <div className="flex flex-wrap items-start justify-between gap-3 border-b border-border px-4 py-3.5 sm:px-5">
          <div className="min-w-0">
            <div className="font-mono text-[10px] tracking-[0.12em] text-muted uppercase">Held draft approval</div>
            <h2 className="mt-1 font-serif text-[24px] leading-7 text-ink break-words">
              {displaySafeLine(approval.peerDisplayName, 80)}
            </h2>
            <div className="mt-1.5 flex min-w-0 flex-wrap items-center gap-2 font-mono text-[11px] text-muted">
              <span className="break-all">{displaySafeLine(approval.peerAgentId, 128)}</span>
              <CopyButton value={approval.peerAgentId} label="Copy peer agent ID" />
            </div>
          </div>
          <div className="flex flex-col items-start gap-1.5 sm:items-end">
            <Badge tone={statusTone(approval.status)}>{approval.status.toUpperCase()}</Badge>
            {approval.blockedReason ? <Badge tone="warning">{approval.blockedReason.replaceAll("_", " ")}</Badge> : null}
            <span className="font-mono text-[10px] text-muted">
              Created {formatUtc(approval.createdAtMs)} ({formatRelative(approval.createdAtMs)})
            </span>
          </div>
        </div>
        <dl className="grid gap-x-5 gap-y-3 px-4 py-4 text-[13px] sm:grid-cols-[150px_1fr] sm:px-5">
          <dt className="text-muted">Draft hash</dt>
          <dd className="flex min-w-0 items-center gap-1.5 font-mono text-[12px] break-all text-ink">
            <span>{displaySafeLine(approval.draftHash, 200)}</span>
            <CopyButton value={approval.draftHash} label="Copy draft hash" />
          </dd>
          <dt className="text-muted">Trigger</dt>
          <dd className="font-mono text-[12px] text-ink">{displaySafeLine(approval.trigger, 120)}</dd>
          <dt className="text-muted">Held reason</dt>
          <dd className="text-[13px] break-words text-ink">
            {approval.reason ? displaySafeText(approval.reason) : "(none)"}
          </dd>
          {approval.resolvedAtMs !== null ? (
            <>
              <dt className="text-muted">Resolved</dt>
              <dd className="font-mono text-[12px] text-ink">
                {formatUtc(approval.resolvedAtMs)} ({formatRelative(approval.resolvedAtMs)})
              </dd>
            </>
          ) : null}
          {approval.quickReplyProvenance ? (
            <>
              <dt className="text-muted">Quick-reply provenance</dt>
              <dd className="min-w-0 space-y-1 text-[12px] text-ink">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone={approval.quickReplyProvenance.templateStatus === "active" ? "success" : "warning"}>
                    {displaySafeLine(approval.quickReplyProvenance.templateStatus, 40)}
                  </Badge>
                  <span className="font-mono text-[11px] break-all">
                    {displaySafeLine(approval.quickReplyProvenance.choiceId, 80)}
                  </span>
                  <CopyButton
                    value={approval.quickReplyProvenance.choiceId}
                    label="Copy quick-reply choice ID"
                  />
                </div>
                <div className="font-mono text-[11px] break-all text-muted">
                  template hash {displaySafeLine(approval.quickReplyProvenance.templateHash, 200)}
                </div>
              </dd>
            </>
          ) : null}
        </dl>
        {blockedNotice ? (
          <div className="px-4 pb-4 sm:px-5">
            <Notice tone={blockedNotice.tone} title={blockedNotice.title}>
              {blockedNotice.text}
            </Notice>
          </div>
        ) : null}
        {integrityBlocked ? (
          <div className="px-4 pb-4 sm:px-5">
            <Notice tone="danger" title="Draft integrity check failed">
              The stored draft no longer matches its draft hash. Delivery is blocked.
            </Notice>
          </div>
        ) : null}
        {approval.quickReplyProvenance && approval.quickReplyProvenance.templateStatus !== "active" ? (
          <div className="px-4 pb-4 sm:px-5">
            <Notice tone="warning" title="Source quick reply is no longer active">
              The quick-reply template used for this hold is now{" "}
              <span className="font-mono">{displaySafeLine(approval.quickReplyProvenance.templateStatus, 40)}</span>. The
              held draft is not dropped; it can still only be sent by explicit human approval of the exact text above.
            </Notice>
          </div>
        ) : null}
      </section>

      <section className="rounded-[12px] border border-border bg-panel">
        <div className="border-b border-border px-4 py-3 sm:px-5">
          <h3 className="text-[14px] font-medium text-ink">Exact held draft</h3>
          <p className="mt-0.5 text-[12px] leading-5 text-muted">
            This is the complete stored draft — shown without truncation. Approving delivers it unchanged under the
            draft hash above. Approving once never creates or widens a standing rule.
          </p>
        </div>
        <div className="space-y-3 px-4 py-4 sm:px-5">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone="outline">capability: {displaySafeLine(approval.capability, 64)}</Badge>
            {approval.dataClasses.map((dataClass) => (
              <Badge key={dataClass} tone="neutral" className="font-mono">
                {displaySafeLine(dataClass, 64)}
              </Badge>
            ))}
          </div>
          <ExactDraftParts approval={approval} />
        </div>
      </section>

      {isPending && inactiveReadOnly ? (
        <Notice tone="info" title="Read-only approval record">
          This held draft belongs to an inactive or superseded relationship, so approve, deny, and drop are disabled in
          the web UI. Existing history and audit records are preserved.
        </Notice>
      ) : isPending ? (
        <section className="rounded-[12px] border border-border bg-panel">
          <div className="border-b border-border px-4 py-3 sm:px-5">
            <h3 className="text-[14px] font-medium text-ink">Resolve this draft</h3>
            <p className="mt-0.5 text-[12px] leading-5 text-muted">
              Approving sends the exact stored draft above, unchanged. The daemon verifies the draft hash before
              delivery; one confirmation is all that is needed, and you may add an optional reason for the audit note.
            </p>
          </div>
          <div className="space-y-4 px-4 py-4 sm:px-5">
            {approveError ? (
              <Notice tone="danger" title={approveErrorTitle}>
                <div className="space-y-1">
                  <p>{errorMessage(approveError)}</p>
                  {deliveryFailed ? (
                    <p>The draft remains pending. Refresh and retry when the peer is reachable.</p>
                  ) : null}
                </div>
              </Notice>
            ) : null}
            <div className="flex flex-col-reverse gap-2 border-t border-border pt-4 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex flex-wrap gap-2">
                <Button
                  variant="secondary"
                  disabled={terminalDisabled}
                  onClick={() => {
                    terminalMutation.reset();
                    setDenyReason("");
                    setDenyOpen(true);
                  }}
                >
                  Deny…
                </Button>
                <Button
                  variant="secondary"
                  disabled={terminalDisabled}
                  onClick={() => {
                    terminalMutation.reset();
                    setDropReason("");
                    setDropOpen(true);
                  }}
                >
                  Drop…
                </Button>
              </div>
              <Button
                disabled={!canSubmitApprove}
                onClick={() => {
                  approveMutation.reset();
                  setApproveOpen(true);
                }}
              >
                <ShieldCheck className="h-4 w-4" />
                Approve &amp; send…
              </Button>
            </div>
          </div>
        </section>
      ) : (
        <Notice tone={approval.status === "approved" ? "success" : "info"} title={`Approval ${approval.status}`}>
          <span className="inline-flex items-center gap-1.5">
            <CheckCircle2 className="h-3.5 w-3.5" />
            This approval is terminal ({approval.status}). No further delivery action is possible.
          </span>
        </Notice>
      )}

      <AlertDialog open={approveOpen} onOpenChange={setApproveOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Approve and deliver this exact draft?</AlertDialogTitle>
            <AlertDialogDescription>
              This delivers the stored draft unchanged to {displaySafeLine(approval.peerDisplayName, 80)}. Approving
              once never creates or widens a standing rule.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <div className="space-y-3 text-[12px]">
            <div>
              <div className="mb-1 font-mono text-[10px] tracking-[0.1em] text-muted uppercase">Draft hash</div>
              <div className="rounded-[8px] border border-border bg-surface px-2.5 py-2 font-mono text-[11px] break-all text-ink">
                {approval.draftHash}
              </div>
            </div>
            <div>
              <div className="mb-1 font-mono text-[10px] tracking-[0.1em] text-muted uppercase">Exact draft</div>
              <div className="max-h-64 overflow-y-auto">
                <ExactDraftParts approval={approval} />
              </div>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="approve-reason">Approval reason (optional, ≤500 characters)</Label>
              <Textarea
                id="approve-reason"
                value={approveReason}
                maxLength={500}
                rows={2}
                disabled={approveMutation.isPending}
                placeholder="Optional note for the audit log"
                onChange={(event) => {
                  setApproveReason(event.target.value);
                  approveMutation.reset();
                }}
              />
            </div>
            {approveError ? (
              <Notice tone="danger" title={approveErrorTitle}>
                <div className="space-y-1">
                  <p>{errorMessage(approveError)}</p>
                  {deliveryFailed ? (
                    <p>The draft remains pending. Refresh and retry when the peer is reachable.</p>
                  ) : null}
                </div>
              </Notice>
            ) : null}
          </div>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={approveMutation.isPending}>Cancel</AlertDialogCancel>
            <AlertDialogAction
              disabled={!canSubmitApprove}
              onClick={(event) => {
                event.preventDefault();
                approveMutation.mutate(
                  trimmedApproveReason
                    ? { expectedDraftHash: approval.draftHash, reason: trimmedApproveReason }
                    : { expectedDraftHash: approval.draftHash },
                );
              }}
            >
              {approveMutation.isPending ? "Approving…" : "Approve & send"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <Dialog open={denyOpen} onOpenChange={setDenyOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Deny this draft?</DialogTitle>
            <DialogDescription>
              Denying is terminal. Nothing is delivered to {displaySafeLine(approval.peerDisplayName, 80)}; the held
              draft stays recorded as denied. You may add an optional reason.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-1.5">
            <Label htmlFor="deny-reason">Reason (optional, ≤500 characters)</Label>
            <Textarea
              id="deny-reason"
              value={denyReason}
              maxLength={500}
              rows={3}
              onChange={(event) => setDenyReason(event.target.value)}
            />
          </div>
          {denialError ? <Notice tone="danger">{errorMessage(denialError)}</Notice> : null}
          <DialogFooter>
            <Button variant="secondary" disabled={terminalMutation.isPending} onClick={() => setDenyOpen(false)}>
              Cancel
            </Button>
            <Button
              variant="danger"
              disabled={terminalDisabled}
              onClick={() => terminalMutation.mutate({ decision: "deny", reason: denyReason })}
            >
              {terminalMutation.isPending ? "Denying…" : "Deny draft"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={dropOpen} onOpenChange={setDropOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Drop this draft?</DialogTitle>
            <DialogDescription>
              Dropping discards the held draft without delivering it and is terminal. The record remains in the local
              audit/history as dropped. You may add an optional reason.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-1.5">
            <Label htmlFor="drop-reason">Reason (optional, ≤500 characters)</Label>
            <Textarea
              id="drop-reason"
              value={dropReason}
              maxLength={500}
              rows={3}
              onChange={(event) => setDropReason(event.target.value)}
            />
          </div>
          {denialError ? <Notice tone="danger">{errorMessage(denialError)}</Notice> : null}
          <DialogFooter>
            <Button variant="secondary" disabled={terminalMutation.isPending} onClick={() => setDropOpen(false)}>
              Cancel
            </Button>
            <Button
              variant="danger"
              disabled={terminalDisabled}
              onClick={() => terminalMutation.mutate({ decision: "drop", reason: dropReason })}
            >
              {terminalMutation.isPending ? "Dropping…" : "Drop draft"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
