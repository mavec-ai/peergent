import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { GitBranch, Plus, Sparkles } from "lucide-react";
import { useState } from "react";
import { RuleCard } from "@/components/RuleCard";
import { ProposalStatusBadge, RuleProposalCard } from "@/components/RuleProposalCard";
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
import type {
  ConfirmProposalResponse,
  ProposalResponse,
  ProposalView,
  RuleView,
  RulesResponse,
  SetupResponse,
} from "@/lib/types";
import { effectLabel, effectMeaning, expiryLabel, originLabel } from "@/lib/utils";
import { useAuthenticatedSession } from "@/providers/SessionProvider";
import type { PeerView } from "@/lib/types";

export function RulesSection({ peer }: { peer: PeerView }) {
  const { csrf } = useAuthenticatedSession();
  const queryClient = useQueryClient();
  const [authorText, setAuthorText] = useState("");
  const [notice, setNotice] = useState<string | null>(null);
  const [confirmTarget, setConfirmTarget] = useState<ProposalView | null>(null);
  const [confirmationText, setConfirmationText] = useState("");
  const [editTarget, setEditTarget] = useState<ProposalView | null>(null);
  const [editText, setEditText] = useState("");
  const [rejectTarget, setRejectTarget] = useState<ProposalView | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<RuleView | null>(null);

  const active = peer.state === "active";

  const rulesQuery = useQuery({
    queryKey: ["rules", peer.agentId],
    queryFn: () => apiFetch<RulesResponse>(`/api/peers/${encodeURIComponent(peer.agentId)}/rules`),
  });

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: ["rules", peer.agentId] });
    void queryClient.invalidateQueries({ queryKey: ["peer", peer.agentId] });
    void queryClient.invalidateQueries({ queryKey: ["peers"] });
    void queryClient.invalidateQueries({ queryKey: ["status"] });
    void queryClient.invalidateQueries({ queryKey: ["audit"] });
    void queryClient.invalidateQueries({ queryKey: ["doctor"] });
  };

  const authorMutation = useMutation({
    mutationFn: (text: string) =>
      apiFetch<ProposalResponse>(`/api/peers/${encodeURIComponent(peer.agentId)}/rules/propose`, {
        method: "POST",
        body: { text },
        csrf,
      }),
    onSuccess: () => {
      setAuthorText("");
      setNotice("Preview created — nothing is active until you confirm the exact card.");
      invalidate();
    },
  });

  const setupMutation = useMutation({
    mutationFn: () =>
      apiFetch<SetupResponse>(`/api/peers/${encodeURIComponent(peer.agentId)}/setup`, {
        method: "POST",
        body: {},
        csrf,
      }),
    onSuccess: (data) => {
      setNotice(
        `Setup options created (${data.view.options.length} pending previews). Nothing is active yet; confirming one supersedes its siblings.`,
      );
      invalidate();
    },
  });

  const promoteMutation = useMutation({
    mutationFn: (suggestionId: string) =>
      apiFetch<ProposalResponse>(
        `/api/peers/${encodeURIComponent(peer.agentId)}/suggestions/${encodeURIComponent(suggestionId)}/promote`,
        { method: "POST", body: {}, csrf },
      ),
    onSuccess: () => {
      setNotice("Promotion preview created — confirm the exact 7-day card to activate it.");
      invalidate();
    },
  });

  const confirmMutation = useMutation({
    mutationFn: (variables: { id: string; expectedHash: string; confirmationText: string }) =>
      apiFetch<ConfirmProposalResponse>(`/api/proposals/${encodeURIComponent(variables.id)}/confirm`, {
        method: "POST",
        body: { expectedHash: variables.expectedHash, confirmationText: variables.confirmationText },
        csrf,
      }),
    onSuccess: (data) => {
      setConfirmTarget(null);
      setConfirmationText("");
      const superseded = data.supersededSetup.length;
      setNotice(
        superseded > 0
          ? `Rule confirmed. ${superseded} sibling setup option(s) were superseded.`
          : "Rule confirmed and active.",
      );
      invalidate();
    },
    onError: (error) => {
      if (error instanceof ApiError && error.status === 409) invalidate();
    },
  });

  const editMutation = useMutation({
    mutationFn: (variables: { id: string; text: string }) =>
      apiFetch<ProposalResponse>(`/api/proposals/${encodeURIComponent(variables.id)}/edit`, {
        method: "POST",
        body: { text: variables.text },
        csrf,
      }),
    onSuccess: () => {
      setEditTarget(null);
      setEditText("");
      setNotice("Edited preview created. The previous preview was superseded; nothing is active yet.");
      invalidate();
    },
    onError: (error) => {
      if (error instanceof ApiError && error.status === 409) invalidate();
    },
  });

  const rejectMutation = useMutation({
    mutationFn: (id: string) =>
      apiFetch<ProposalResponse>(`/api/proposals/${encodeURIComponent(id)}/reject`, {
        method: "POST",
        body: {},
        csrf,
      }),
    onSuccess: () => {
      setRejectTarget(null);
      setNotice("Preview rejected. No rule was created.");
      invalidate();
    },
    onError: (error) => {
      if (error instanceof ApiError && error.status === 409) invalidate();
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) =>
      apiFetch<{ deleted: boolean }>(`/api/rules/${encodeURIComponent(id)}`, { method: "DELETE", csrf }),
    onSuccess: (data) => {
      setDeleteTarget(null);
      setNotice(data.deleted ? "Rule deleted." : "Rule was already removed.");
      invalidate();
    },
    onError: (error) => {
      if (error instanceof ApiError && error.status === 409) invalidate();
    },
  });

  const data = rulesQuery.data;
  const rules = data?.rules ?? [];
  const activeRules = rules.filter((rule) => !rule.expired);
  const expiredRules = rules.filter((rule) => rule.expired);
  const proposals = data?.proposals ?? [];
  const suggestions = data?.suggestions ?? [];
  const pending = proposals.filter((proposal) => proposal.status === "pending");
  const history = proposals.filter((proposal) => proposal.status !== "pending");
  const summary = data?.setupSummary;
  const busy = confirmMutation.isPending || editMutation.isPending || rejectMutation.isPending || deleteMutation.isPending;

  return (
    <section className="rounded-[12px] border border-border bg-panel">
      <div className="border-b border-border px-4 py-3 sm:px-5">
        <h2 className="flex items-center gap-2 text-[14px] font-medium text-ink">
          <GitBranch className="h-4 w-4 text-muted" /> Permissions &amp; rules
        </h2>
        <p className="mt-0.5 text-[12px] leading-5 text-muted">
          Rules are deterministic, scoped to outbound <code className="font-mono">chat.send</code>, and hash-pinned.
          They record consent and reviewer context but never auto-send: every free-text draft still waits for your
          approval. Natural language only produces a pending preview; nothing is active until you type a confirmation.
        </p>
      </div>
      <div className="space-y-5 px-4 py-4 sm:px-5">
        {notice ? (
          <Notice tone="success" role="status">
            {notice}
          </Notice>
        ) : null}
        {!active ? (
          <Notice tone="warning" title="Rule authoring is paused">
            This connection is {peer.state}. Authoring, setup options, promotion previews, and confirmations are
            disabled until it is active again. Reject, delete, and history remain available.
          </Notice>
        ) : null}
        {rulesQuery.error ? (
          <Notice tone="danger" title="Could not load rules">
            <div className="space-y-2">
              <p>{errorMessage(rulesQuery.error)}</p>
              <Button variant="secondary" size="sm" onClick={() => void rulesQuery.refetch()}>
                Retry
              </Button>
            </div>
          </Notice>
        ) : null}

        <div className="rounded-[10px] border border-border bg-surface px-3.5 py-3.5">
          <Label htmlFor="rule-author-text" className="text-[13px] font-medium text-ink">
            Describe what this connection may share
          </Label>
          <p className="mt-1 text-[11px] leading-4 text-muted">
            Deterministic parser (EN/ID). Example: “Allow messages for 1 day”. Out-of-grammar requests are rejected with
            a stable reason, never guessed.
          </p>
          <Textarea
            id="rule-author-text"
            value={authorText}
            maxLength={500}
            rows={2}
            disabled={!active || authorMutation.isPending}
            placeholder="Allow messages for 1 day"
            className="mt-2"
            onChange={(event) => {
              setAuthorText(event.target.value);
              authorMutation.reset();
            }}
          />
          <div className="mt-2 flex flex-wrap items-center justify-between gap-2">
            <span className="font-mono text-[10px] text-muted">{authorText.length}/500</span>
            <Button
              size="sm"
              disabled={!active || authorText.trim().length === 0 || authorMutation.isPending}
              onClick={() => authorMutation.mutate(authorText.trim())}
            >
              <Plus className="h-3.5 w-3.5" />
              {authorMutation.isPending ? "Parsing…" : "Preview rule"}
            </Button>
          </div>
          {authorMutation.error ? (
            <Notice tone="danger" className="mt-2">
              {errorMessage(authorMutation.error)}
            </Notice>
          ) : null}
        </div>

        <div className="rounded-[10px] border border-border bg-surface px-3.5 py-3.5">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0">
              <h3 className="text-[13px] font-medium text-ink">Per-connection setup</h3>
              <p className="mt-1 text-[11px] leading-4 text-muted">
                Tailored 2–3 narrow pending options. At most one option can ever be confirmed; confirming one (or an
                edit rooted in one) closes the siblings. Every option still needs an explicit confirmation.
              </p>
              {summary ? (
                <div className="mt-2 flex flex-wrap gap-1.5 font-mono text-[10px]">
                  <Badge tone="outline">existing rules {summary.existingRuleCount}</Badge>
                  <Badge tone={summary.pendingApprovalCount > 0 ? "warning" : "outline"}>
                    pending approvals {summary.pendingApprovalCount}
                  </Badge>
                  <Badge tone={summary.expiredPendingCount > 0 ? "warning" : "outline"}>
                    expired pending {summary.expiredPendingCount}
                  </Badge>
                </div>
              ) : null}
            </div>
            <Button
              variant="secondary"
              size="sm"
              disabled={!active || setupMutation.isPending || busy}
              onClick={() => setupMutation.mutate()}
            >
              {setupMutation.isPending ? "Creating options…" : "Show setup options"}
            </Button>
          </div>
          {setupMutation.error ? (
            <Notice tone="danger" className="mt-2">
              {errorMessage(setupMutation.error)}
            </Notice>
          ) : null}
        </div>

        {suggestions.length > 0 ? (
          <div>
            <h3 className="mb-2 flex items-center gap-2 text-[13px] font-medium text-ink">
              <Sparkles className="h-3.5 w-3.5 text-muted" /> Standing-rule suggestions
            </h3>
            <div className="space-y-2">
              {suggestions.map((suggestion) => (
                <div
                  key={suggestion.id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-border bg-surface px-3.5 py-3"
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge tone="info">read-only suggestion</Badge>
                      <Badge tone="outline" className="font-mono">
                        {effectLabel(suggestion.effect)}
                      </Badge>
                      {suggestion.dataClasses.map((dataClass) => (
                        <Badge key={dataClass} tone="neutral" className="font-mono">
                          {displaySafeLine(dataClass, 32)}
                        </Badge>
                      ))}
                    </div>
                    <p className="mt-1 text-[12px] leading-5 text-muted">
                      Repeated human approvals ({suggestion.approvedCount}×) for this scope. Previewing creates a
                      pending, bounded 7-day rule; it is never created automatically.
                    </p>
                  </div>
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={!active || promoteMutation.isPending || busy}
                    onClick={() => promoteMutation.mutate(suggestion.id)}
                  >
                    {promoteMutation.isPending ? "Creating preview…" : "Preview 7-day rule"}
                  </Button>
                </div>
              ))}
            </div>
            {promoteMutation.error ? (
              <Notice tone="danger" className="mt-2">
                {errorMessage(promoteMutation.error)}
              </Notice>
            ) : null}
          </div>
        ) : null}

        <div>
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-[13px] font-medium text-ink">Pending previews ({pending.length})</h3>
            <span className="font-mono text-[10px] text-muted">
              {history.length} historical proposal(s)
            </span>
          </div>
          {rulesQuery.isLoading ? (
            <div className="space-y-2">
              <div className="h-28 animate-pulse rounded-[10px] bg-surface" />
              <div className="h-28 animate-pulse rounded-[10px] bg-surface" />
            </div>
          ) : pending.length === 0 ? (
            <p className="rounded-[10px] border border-dashed border-border px-3.5 py-3 text-[12px] text-muted">
              No pending rule previews. Use the author box or setup options above to create a preview card.
            </p>
          ) : (
            <div className="space-y-3">
              {pending.map((proposal) => (
                <RuleProposalCard
                  key={proposal.proposalId}
                  proposal={proposal}
                  alreadyCovered={proposal.origin.kind === "setup" && proposal.existingRuleCovers}
                  busy={busy}
                  onConfirm={() => {
                    confirmMutation.reset();
                    setConfirmationText("");
                    setConfirmTarget(proposal);
                  }}
                  onEdit={() => {
                    editMutation.reset();
                    setEditText(proposal.originalRequest);
                    setEditTarget(proposal);
                  }}
                  onReject={() => {
                    rejectMutation.reset();
                    setRejectTarget(proposal);
                  }}
                />
              ))}
            </div>
          )}
        </div>

        <div>
          <h3 className="mb-2 text-[13px] font-medium text-ink">
            Active rules ({activeRules.length})
            {expiredRules.length > 0 ? (
              <span className="ml-2 font-mono text-[10px] font-normal text-muted">
                {expiredRules.length} expired
              </span>
            ) : null}
          </h3>
          {activeRules.length === 0 ? (
            <p className="rounded-[10px] border border-dashed border-border px-3.5 py-3 text-[12px] text-muted">
              No active rules for this connection. Every free-text draft is still held for human approval; rules never
              auto-send.
            </p>
          ) : (
            <div className="space-y-2">
              {activeRules.map((rule) => (
                <RuleCard
                  key={rule.id}
                  rule={rule}
                  onDelete={() => {
                    deleteMutation.reset();
                    setDeleteTarget(rule);
                  }}
                />
              ))}
            </div>
          )}
          {expiredRules.length > 0 ? (
            <div className="mt-3">
              <h4 className="mb-2 text-[12px] font-medium text-muted">Expired rules ({expiredRules.length})</h4>
              <div className="space-y-2">
                {expiredRules.map((rule) => (
                  <RuleCard
                    key={rule.id}
                    rule={rule}
                    onDelete={() => {
                      deleteMutation.reset();
                      setDeleteTarget(rule);
                    }}
                  />
                ))}
              </div>
            </div>
          ) : null}
          {deleteMutation.error ? (
            <Notice tone="danger" className="mt-2">
              {errorMessage(deleteMutation.error)}
            </Notice>
          ) : null}
        </div>

        {history.length > 0 ? (
          <div>
            <h3 className="mb-2 text-[13px] font-medium text-ink">Rule history</h3>
            <div className="space-y-2">
              {history.map((proposal) => (
                <details key={proposal.proposalId} className="rounded-[10px] border border-border bg-surface">
                  <summary className="flex cursor-pointer flex-wrap items-center gap-2 px-3.5 py-2.5 text-[12px] text-text">
                    <ProposalStatusBadge status={proposal.status} />
                    <span className="font-mono text-[10px] text-muted">{originLabel(proposal.origin)}</span>
                    <span className="break-words">{effectLabel(proposal.effect)} · {displaySafeLine(proposal.ruleText, 70)}</span>
                  </summary>
                  <div className="border-t border-border p-2.5">
                    <RuleProposalCard
                      proposal={proposal}
                      alreadyCovered={proposal.origin.kind === "setup" && proposal.existingRuleCovers}
                    />
                  </div>
                </details>
              ))}
            </div>
          </div>
        ) : null}
      </div>

      <Dialog
        open={confirmTarget !== null}
        onOpenChange={(open) => {
          if (!open) {
            setConfirmTarget(null);
            setConfirmationText("");
            confirmMutation.reset();
          }
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Confirm this rule preview?</DialogTitle>
            <DialogDescription>
              Confirming creates the exact rule below. The daemon independently verifies the proposal hash, your typed
              confirmation message (affirmative wording, no negation, fresh within 5 minutes), scope limits, and that
              the connection is active.
            </DialogDescription>
          </DialogHeader>
          {confirmTarget ? (
            <div className="space-y-3 text-[12px]">
              <div>
                <div className="mb-1 font-mono text-[10px] tracking-[0.1em] text-muted uppercase">Exact rule text</div>
                <div className="rounded-[8px] border border-border bg-surface px-2.5 py-2 text-[13px] leading-5 break-words text-ink">
                  {displaySafeText(confirmTarget.ruleText)}
                </div>
                <p className="mt-1 text-[11px] text-muted">{effectMeaning(confirmTarget.effect)}</p>
              </div>
              <div className="grid gap-1.5 sm:grid-cols-[120px_1fr]">
                <span className="text-muted">Effect</span>
                <span className="text-ink">{effectLabel(confirmTarget.effect)}</span>
                <span className="text-muted">Expiry</span>
                <span className="font-mono break-words text-ink">
                  {expiryLabel(confirmTarget.expiresAtMs, confirmTarget.expiryBasis)}
                </span>
                <span className="text-muted">Proposal hash</span>
                <span className="font-mono text-[11px] break-all text-ink">{confirmTarget.proposalHash}</span>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="rule-confirm-text">Type your confirmation (e.g. “Confirm this rule”)</Label>
                <Textarea
                  id="rule-confirm-text"
                  value={confirmationText}
                  maxLength={2000}
                  rows={2}
                  placeholder="Yes, confirm this rule"
                  onChange={(event) => {
                    setConfirmationText(event.target.value);
                    confirmMutation.reset();
                  }}
                />
              </div>
              {confirmMutation.error ? (
                <Notice
                  tone="danger"
                  title={
                    confirmMutation.error instanceof ApiError && confirmMutation.error.status === 409
                      ? "Preview changed or is no longer pending"
                      : "Confirmation was not accepted"
                  }
                >
                  {errorMessage(confirmMutation.error)}
                </Notice>
              ) : null}
            </div>
          ) : null}
          <DialogFooter>
            <Button
              variant="secondary"
              disabled={confirmMutation.isPending}
              onClick={() => {
                setConfirmTarget(null);
                setConfirmationText("");
                confirmMutation.reset();
              }}
            >
              Cancel
            </Button>
            <Button
              disabled={!confirmTarget || confirmationText.trim().length === 0 || confirmMutation.isPending}
              onClick={() => {
                if (!confirmTarget) return;
                confirmMutation.mutate({
                  id: confirmTarget.proposalId,
                  expectedHash: confirmTarget.proposalHash,
                  confirmationText: confirmationText.trim(),
                });
              }}
            >
              {confirmMutation.isPending ? "Confirming…" : "Confirm rule"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog
        open={editTarget !== null}
        onOpenChange={(open) => {
          if (!open) {
            setEditTarget(null);
            setEditText("");
            editMutation.reset();
          }
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Edit this preview</DialogTitle>
            <DialogDescription>
              Editing creates a new pending revision and supersedes the previous preview. The old hash can no longer be
              confirmed; nothing is active until you confirm the new exact card.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-1.5">
            <Label htmlFor="rule-edit-text">Edited rule request</Label>
            <Textarea
              id="rule-edit-text"
              value={editText}
              maxLength={500}
              rows={3}
              onChange={(event) => {
                setEditText(event.target.value);
                editMutation.reset();
              }}
            />
            <p className="text-[11px] leading-4 text-muted">
              Use the same deterministic EN/ID grammar (effect + data class + optional duration). Malformed requests are
              rejected without changing the preview.
            </p>
          </div>
          {editMutation.error ? (
            <Notice
              tone="danger"
              title={
                editMutation.error instanceof ApiError && editMutation.error.status === 409
                  ? "Preview changed or is no longer pending"
                  : "Edit was not accepted"
              }
            >
              {errorMessage(editMutation.error)}
            </Notice>
          ) : null}
          <DialogFooter>
            <Button
              variant="secondary"
              disabled={editMutation.isPending}
              onClick={() => {
                setEditTarget(null);
                setEditText("");
                editMutation.reset();
              }}
            >
              Cancel
            </Button>
            <Button
              disabled={!editTarget || editText.trim().length === 0 || editMutation.isPending}
              onClick={() => {
                if (!editTarget) return;
                editMutation.mutate({ id: editTarget.proposalId, text: editText.trim() });
              }}
            >
              {editMutation.isPending ? "Creating revision…" : "Create edited preview"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <AlertDialog
        open={rejectTarget !== null}
        onOpenChange={(open) => {
          if (!open) {
            setRejectTarget(null);
            rejectMutation.reset();
          }
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Reject this rule preview?</AlertDialogTitle>
            <AlertDialogDescription>
              The preview is marked rejected and no rule is created. This cannot be undone; start a new preview if you
              change your mind.
            </AlertDialogDescription>
          </AlertDialogHeader>
          {rejectTarget ? (
            <div className="rounded-[8px] border border-border bg-surface px-3 py-2 text-[12px] text-text">
              {effectLabel(rejectTarget.effect)} · {displaySafeText(rejectTarget.originalRequest)}
            </div>
          ) : null}
          {rejectMutation.error ? <Notice tone="danger">{errorMessage(rejectMutation.error)}</Notice> : null}
          <AlertDialogFooter>
            <AlertDialogCancel disabled={rejectMutation.isPending}>Keep pending</AlertDialogCancel>
            <AlertDialogAction
              disabled={rejectMutation.isPending || !rejectTarget}
              onClick={(event) => {
                event.preventDefault();
                if (rejectTarget) rejectMutation.mutate(rejectTarget.proposalId);
              }}
            >
              {rejectMutation.isPending ? "Rejecting…" : "Reject preview"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog
        open={deleteTarget !== null}
        onOpenChange={(open) => {
          if (!open) {
            setDeleteTarget(null);
            deleteMutation.reset();
          }
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete this rule?</AlertDialogTitle>
            <AlertDialogDescription>
              The rule is removed from future reviewer context. Audit history and the transcript are preserved. Editing
              an active rule is delete + new preview + explicit confirmation, never a silent overwrite.
            </AlertDialogDescription>
          </AlertDialogHeader>
          {deleteTarget ? (
            <div className="rounded-[8px] border border-border bg-surface px-3 py-2 text-[12px] text-ink">
              {displaySafeText(deleteTarget.text)}
            </div>
          ) : null}
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleteMutation.isPending}>Keep rule</AlertDialogCancel>
            <AlertDialogAction
              className="bg-danger text-white hover:opacity-90 dark:text-[#1a0505]"
              disabled={deleteMutation.isPending || !deleteTarget}
              onClick={(event) => {
                event.preventDefault();
                if (deleteTarget) deleteMutation.mutate(deleteTarget.id);
              }}
            >
              {deleteMutation.isPending ? "Deleting…" : "Delete rule"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </section>
  );
}
