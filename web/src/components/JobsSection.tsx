import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Clock3, Play, Square } from "lucide-react";
import { useState } from "react";
import { CopyButton } from "@/components/CopyButton";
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
import { Input, Label } from "@/components/ui/input";
import { Notice } from "@/components/ui/notice";
import { ApiError, apiFetch, errorMessage } from "@/lib/api";
import { displaySafeLine, displaySafeText } from "@/lib/display";
import type { JobResponse, JobsResponse, JobView, PeerView, StatusView } from "@/lib/types";
import { formatRelative, formatUtc } from "@/lib/utils";
import { useAuthenticatedSession } from "@/providers/SessionProvider";

export const ONGOING_JOB_TASK =
  "Draft a concise, helpful reply to the peer's latest message. Do not claim anything is approved. If no useful reply is possible, choose no_reply.";

function jobStatusTone(status: JobView["effectiveStatus"]): "success" | "info" | "warning" | "neutral" {
  switch (status) {
    case "active":
      return "success";
    case "cancelled":
      return "neutral";
    case "exhausted":
      return "warning";
    case "expired":
      return "neutral";
  }
}

export function JobsSection({ peer }: { peer: PeerView }) {
  const { csrf } = useAuthenticatedSession();
  const queryClient = useQueryClient();
  const [maxTriggers, setMaxTriggers] = useState("3");
  const [ttlHours, setTtlHours] = useState("24");
  const [formError, setFormError] = useState<string | null>(null);
  const [createTarget, setCreateTarget] = useState<{ maxTriggers: number; ttlHours: number } | null>(null);
  const [cancelTarget, setCancelTarget] = useState<JobView | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const jobsQuery = useQuery({
    queryKey: ["jobs", peer.agentId],
    queryFn: () => apiFetch<JobsResponse>(`/api/peers/${encodeURIComponent(peer.agentId)}/jobs`),
  });
  const statusQuery = useQuery({
    queryKey: ["status"],
    queryFn: () => apiFetch<StatusView>("/api/status"),
  });

  const brokerMode = statusQuery.data?.brokerMode;
  const brokerOff = brokerMode === "off";
  const active = peer.state === "active";
  const canCreate = active && !brokerOff;

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: ["jobs", peer.agentId] });
    void queryClient.invalidateQueries({ queryKey: ["status"] });
    void queryClient.invalidateQueries({ queryKey: ["audit"] });
    void queryClient.invalidateQueries({ queryKey: ["peer", peer.agentId] });
    void queryClient.invalidateQueries({ queryKey: ["peers"] });
  };

  const createMutation = useMutation({
    mutationFn: (body: { maxTriggers: number; ttlHours: number }) =>
      apiFetch<JobResponse>(`/api/peers/${encodeURIComponent(peer.agentId)}/jobs`, {
        method: "POST",
        body,
        csrf,
      }),
    onSuccess: () => {
      setCreateTarget(null);
      setNotice("Reply-watch job created. Every trigger flows through precheck, reviewer triage for free text, and human approval for free-text drafts; quick replies may auto-send only on unflagged inbound turns within their limits.");
      invalidate();
    },
    onError: (error) => {
      if (error instanceof ApiError && error.status === 409) invalidate();
    },
  });

  const cancelMutation = useMutation({
    mutationFn: (jobId: string) =>
      apiFetch<JobResponse>(`/api/jobs/${encodeURIComponent(jobId)}/cancel`, {
        method: "POST",
        body: {},
        csrf,
      }),
    onSuccess: () => {
      setCancelTarget(null);
      setNotice("Reply-watch job cancelled.");
      invalidate();
    },
    onError: (error) => {
      if (error instanceof ApiError && error.status === 409) invalidate();
    },
  });

  const jobs = jobsQuery.data?.jobs ?? [];

  const reviewCreate = () => {
    const triggers = Number(maxTriggers);
    const hours = Number(ttlHours);
    if (!Number.isInteger(triggers) || triggers < 1 || triggers > 10) {
      setFormError("Max triggers must be a whole number between 1 and 10.");
      return;
    }
    if (!Number.isInteger(hours) || hours < 1 || hours > 168) {
      setFormError("Expiry must be a whole number of hours between 1 and 168 (7 days max).");
      return;
    }
    setFormError(null);
    createMutation.reset();
    setCreateTarget({ maxTriggers: triggers, ttlHours: hours });
  };

  return (
    <section className="rounded-[12px] border border-border bg-panel">
      <div className="border-b border-border px-4 py-3 sm:px-5">
        <h2 className="flex items-center gap-2 text-[14px] font-medium text-ink">
          <Play className="h-4 w-4 text-muted" /> Ongoing jobs
        </h2>
        <p className="mt-0.5 text-[12px] leading-5 text-muted">
          The only supported job is a bounded Reply-watch: on a new inbound message from this peer, ask the broker to
          draft a reply, at most 1–10 times and for at most 7 days. It uses a fixed task and trigger; free-text drafts
          never send without your approval, while human-authored quick replies may auto-send only on unflagged inbound
          turns within their use/expiry limits. Every trigger/suppression/cancellation is audited.
        </p>
      </div>
      <div className="space-y-4 px-4 py-4 sm:px-5">
        {notice ? (
          <Notice tone="success" role="status">
            {notice}
          </Notice>
        ) : null}
        {!active ? (
          <Notice tone="warning">Jobs require an active connection; this connection is {peer.state}.</Notice>
        ) : brokerOff ? (
          <Notice tone="warning" title="Broker model is not configured">
            Set <code className="font-mono text-xs">PEERGENT_BROKER_BASE_URL</code> /{" "}
            <code className="font-mono text-xs">PEERGENT_BROKER_MODEL</code> (or the{" "}
            <code className="font-mono text-xs">PEERGENT_REVIEWER_*</code> equivalents) and restart{" "}
            <code className="font-mono text-xs">peergent web</code>. Job creation is disabled until the broker is
            available.
          </Notice>
        ) : null}

        <div className="rounded-[10px] border border-border bg-surface px-3.5 py-3.5">
          <div className="grid gap-3 sm:grid-cols-[140px_140px_1fr] sm:items-end">
            <div className="space-y-1.5">
              <Label htmlFor="job-max-triggers">Max triggers (1–10)</Label>
              <Input
                id="job-max-triggers"
                type="number"
                min={1}
                max={10}
                value={maxTriggers}
                disabled={!canCreate}
                onChange={(event) => setMaxTriggers(event.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="job-ttl-hours">Expires in hours (1–168)</Label>
              <Input
                id="job-ttl-hours"
                type="number"
                min={1}
                max={168}
                value={ttlHours}
                disabled={!canCreate}
                onChange={(event) => setTtlHours(event.target.value)}
              />
            </div>
            <div className="flex sm:justify-end">
              <Button disabled={!canCreate} onClick={reviewCreate}>
                <Clock3 className="h-4 w-4" /> Review &amp; create job…
              </Button>
            </div>
          </div>
          {formError ? (
            <Notice tone="danger" className="mt-3">
              {formError}
            </Notice>
          ) : null}
          <p className="mt-2 text-[11px] leading-4 text-muted">
            Trigger: new inbound message. Task: fixed built-in Reply-watch prompt. One active job per connection.
          </p>
        </div>

        <div>
          <div className="mb-2 flex items-center justify-between gap-2">
            <h3 className="text-[13px] font-medium text-ink">Jobs ({jobs.length})</h3>
            <span className="font-mono text-[10px] text-muted">broker: {brokerMode ?? "…"}</span>
          </div>
          {jobsQuery.isLoading ? (
            <div className="h-20 animate-pulse rounded-[10px] bg-surface" />
          ) : jobsQuery.error ? (
            <Notice tone="danger">
              <div className="space-y-2">
                <p>{errorMessage(jobsQuery.error)}</p>
                <Button variant="secondary" size="sm" onClick={() => void jobsQuery.refetch()}>
                  Retry
                </Button>
              </div>
            </Notice>
          ) : jobs.length === 0 ? (
            <p className="rounded-[10px] border border-dashed border-border px-3.5 py-3 text-[12px] text-muted">
              No jobs for this connection.
            </p>
          ) : (
            <div className="space-y-2">
              {jobs.map((job) => (
                <div key={job.id} className="rounded-[10px] border border-border bg-panel px-3.5 py-3">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge tone={jobStatusTone(job.effectiveStatus)}>{job.effectiveStatus}</Badge>
                      <span className="font-mono text-[10px] text-muted">stored {job.status}</span>
                      <Badge tone="outline">Reply-watch</Badge>
                      <span className="font-mono text-[11px] text-text tabular">
                        triggers {job.triggersUsed}/{job.maxTriggers}
                      </span>
                      <span className="font-mono text-[10px] text-muted" title={formatUtc(job.expiresAtMs)}>
                        expires {formatUtc(job.expiresAtMs)} ({formatRelative(job.expiresAtMs)})
                      </span>
                    </div>
                    {job.effectiveStatus === "active" ? (
                      <Button
                        variant="outline"
                        size="sm"
                        className="text-danger hover:bg-danger-bg"
                        onClick={() => {
                          cancelMutation.reset();
                          setCancelTarget(job);
                        }}
                      >
                        <Square className="h-3 w-3" /> Cancel job…
                      </Button>
                    ) : null}
                  </div>
                  <div className="mt-2 rounded-[8px] border border-border bg-surface px-2.5 py-2 text-[11px] leading-4 text-muted">
                    <span className="font-mono text-[10px] tracking-[0.08em] uppercase">Fixed task</span>
                    <div className="mt-0.5 break-words text-text">{displaySafeText(job.task)}</div>
                  </div>
                  <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[10px] text-muted">
                    <span>trigger {displaySafeLine(job.trigger, 32)}</span>
                    <span>{displaySafeLine(job.id, 44)}</span>
                    <CopyButton value={job.id} label="Copy job ID" />
                    <span>created {formatUtc(job.createdAtMs)}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      <Dialog
        open={createTarget !== null}
        onOpenChange={(open) => {
          if (!open) setCreateTarget(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Create Reply-watch job?</DialogTitle>
            <DialogDescription>
              Each new inbound message from {displaySafeLine(peer.displayName, 80)} triggers one broker draft attempt
              (as long as budget remains). Free-text drafts flow through precheck and reviewer triage, then wait for
              your human approval; quick replies may auto-send only on unflagged inbound turns within their limits.
            </DialogDescription>
          </DialogHeader>
          {createTarget ? (
            <div className="space-y-3 text-[12px]">
              <dl className="grid gap-x-4 gap-y-2 rounded-[10px] border border-border bg-surface px-3 py-3 sm:grid-cols-[130px_1fr]">
                <dt className="text-muted">Kind</dt>
                <dd className="font-mono text-ink">reply_watch</dd>
                <dt className="text-muted">Trigger</dt>
                <dd className="font-mono text-ink">new_inbound</dd>
                <dt className="text-muted">Budget</dt>
                <dd className="font-mono text-ink">max {createTarget.maxTriggers} trigger(s)</dd>
                <dt className="text-muted">Lifetime</dt>
                <dd className="font-mono text-ink">{createTarget.ttlHours} hour(s) (≤ 7 days)</dd>
                <dt className="text-muted">Fixed task</dt>
                <dd className="break-words text-ink">{displaySafeText(ONGOING_JOB_TASK)}</dd>
              </dl>
              <Notice tone="info">
                No rule is created. Inbound suppression such as pending approvals, automatic-reply limits, or flagged
                inbound turns does not consume a trigger. Cancel is immediate and audited; revoke/re-pair/key rotation
                also cancels the job.
              </Notice>
              {createMutation.error ? <Notice tone="danger">{errorMessage(createMutation.error)}</Notice> : null}
            </div>
          ) : null}
          <DialogFooter>
            <Button variant="secondary" disabled={createMutation.isPending} onClick={() => setCreateTarget(null)}>
              Cancel
            </Button>
            <Button
              disabled={!createTarget || createMutation.isPending}
              onClick={() => {
                if (createTarget) createMutation.mutate(createTarget);
              }}
            >
              {createMutation.isPending ? "Creating…" : "Create job"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <AlertDialog
        open={cancelTarget !== null}
        onOpenChange={(open) => {
          if (!open) {
            setCancelTarget(null);
            cancelMutation.reset();
          }
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Cancel this Reply-watch job?</AlertDialogTitle>
            <AlertDialogDescription>
              Cancellation is immediate and terminal. The job will no longer trigger on new inbound messages; the
              cancellation is audited.
            </AlertDialogDescription>
          </AlertDialogHeader>
          {cancelTarget ? (
            <div className="rounded-[8px] border border-border bg-surface px-3 py-2 font-mono text-[11px] text-ink">
              {displaySafeLine(cancelTarget.id, 64)} · triggers {cancelTarget.triggersUsed}/{cancelTarget.maxTriggers}
            </div>
          ) : null}
          {cancelMutation.error ? <Notice tone="danger">{errorMessage(cancelMutation.error)}</Notice> : null}
          <AlertDialogFooter>
            <AlertDialogCancel disabled={cancelMutation.isPending}>Keep job</AlertDialogCancel>
            <AlertDialogAction
              className="bg-danger text-white hover:opacity-90 dark:text-[#1a0505]"
              disabled={!cancelTarget || cancelMutation.isPending}
              onClick={(event) => {
                event.preventDefault();
                if (cancelTarget) cancelMutation.mutate(cancelTarget.id);
              }}
            >
              {cancelMutation.isPending ? "Cancelling…" : "Cancel job"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </section>
  );
}
