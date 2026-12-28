import { useMutation, useQueryClient } from "@tanstack/react-query";
import { ShieldAlert, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { ModeBadge, PresetBadge } from "@/components/ConnectionBadges";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input, Label } from "@/components/ui/input";
import { Notice } from "@/components/ui/notice";
import { apiFetch, errorMessage } from "@/lib/api";
import { displaySafeLine } from "@/lib/display";
import type { PeerResponse, PeerView, RelationshipMode, TrustPreset } from "@/lib/types";
import { useAuthenticatedSession } from "@/providers/SessionProvider";

export const PRESET_CAPABILITIES: Record<TrustPreset, string[]> = {
  restricted: ["chat.send", "chat.read_history"],
  collaborator: ["chat.send", "chat.read_history", "file.share", "calendar.freebusy.read"],
  trusted: [
    "chat.send",
    "chat.read_history",
    "file.share",
    "calendar.freebusy.read",
    "memory.read",
    "task.propose",
    "space.view",
    "space.use",
    "space.edit",
    "space.grant",
  ],
};

const PRESET_ORDER: TrustPreset[] = ["restricted", "collaborator", "trusted"];

export function ModeTrustSection({ peer }: { peer: PeerView }) {
  const { csrf } = useAuthenticatedSession();
  const queryClient = useQueryClient();
  const [presetDialogOpen, setPresetDialogOpen] = useState(false);
  const [presetChoice, setPresetChoice] = useState<TrustPreset>(peer.preset);
  const [modeDialog, setModeDialog] = useState<RelationshipMode | null>(null);
  const [modeConfirmText, setModeConfirmText] = useState("");

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: ["peer", peer.agentId] });
    void queryClient.invalidateQueries({ queryKey: ["peers"] });
    void queryClient.invalidateQueries({ queryKey: ["status"] });
    void queryClient.invalidateQueries({ queryKey: ["audit"] });
    void queryClient.invalidateQueries({ queryKey: ["doctor"] });
  };

  const presetMutation = useMutation({
    mutationFn: (preset: TrustPreset) =>
      apiFetch<PeerResponse>(`/api/peers/${encodeURIComponent(peer.agentId)}/preset`, {
        method: "POST",
        body: { preset, confirm: true },
        csrf,
      }),
    onSuccess: () => {
      setPresetDialogOpen(false);
      invalidate();
    },
  });

  const modeMutation = useMutation({
    mutationFn: (variables: { mode: RelationshipMode; confirm: string }) =>
      apiFetch<PeerResponse>(`/api/peers/${encodeURIComponent(peer.agentId)}/mode`, {
        method: "POST",
        body: variables,
        csrf,
      }),
    onSuccess: () => {
      setModeDialog(null);
      setModeConfirmText("");
      invalidate();
    },
  });

  const inactive = peer.state === "revoked" || peer.state === "expired";
  const requiredLiteral = modeDialog === "direct" ? "DIRECT" : "MEDIATED";
  const modeLocked = modeDialog !== null && modeConfirmText !== requiredLiteral;

  return (
    <section className="rounded-[12px] border border-border bg-panel">
      <div className="border-b border-border px-4 py-3 sm:px-5">
        <h2 className="text-[14px] font-medium text-ink">Mode &amp; trust</h2>
        <p className="mt-0.5 text-[12px] leading-5 text-muted">
          Presets grant capabilities to this peer; mode controls whether outbound drafts need a reviewer and human
          approval. Both are human-only actions and are audited.
        </p>
      </div>
      <div className="grid gap-4 px-4 py-4 sm:px-5 lg:grid-cols-2">
        <div className="rounded-[10px] border border-border bg-surface px-3.5 py-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="font-mono text-[10px] tracking-[0.1em] text-muted uppercase">Trust preset</div>
            <PresetBadge preset={peer.preset} />
          </div>
          <div className="mt-2 flex flex-wrap gap-1.5">
            {PRESET_CAPABILITIES[peer.preset].map((capability) => (
              <Badge key={capability} tone="outline" className="font-mono">
                {capability}
              </Badge>
            ))}
          </div>
          <p className="mt-2 text-[11px] leading-4 text-muted">
            Presets are additive capability ladders: restricted &lt; collaborator &lt; trusted.
          </p>
          <Button
            variant="secondary"
            size="sm"
            className="mt-3"
            disabled={inactive}
            onClick={() => {
              presetMutation.reset();
              setPresetChoice(peer.preset);
              setPresetDialogOpen(true);
            }}
          >
            Change trust preset…
          </Button>
        </div>
        <div className="rounded-[10px] border border-border bg-surface px-3.5 py-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="font-mono text-[10px] tracking-[0.1em] text-muted uppercase">Outbound mode</div>
            <ModeBadge mode={peer.mode} />
          </div>
          <p className="mt-2 text-[12px] leading-5 text-text">
            {peer.mode === "direct"
              ? "Lower security tier: benign outbound drafts bypass reviewer and human hold/approval. Precheck, signing, audit, revocation, and pinned keys still apply."
              : "Mediated: outbound drafts pass precheck, reviewer (if configured), and human hold/approval unless a narrow rule allows them."}
          </p>
          {peer.lowerSecurityTier ? (
            <Notice tone="warning" className="mt-2">
              Direct mode disables automatic broker drafts and Reply-watch jobs for this connection.
            </Notice>
          ) : null}
          {peer.mode === "mediated" ? (
            <Button
              variant="outline"
              size="sm"
              className="mt-3 text-warning"
              disabled={inactive}
              onClick={() => {
                modeMutation.reset();
                setModeConfirmText("");
                setModeDialog("direct");
              }}
            >
              <ShieldAlert className="h-3.5 w-3.5" /> Switch to Direct…
            </Button>
          ) : (
            <Button
              variant="secondary"
              size="sm"
              className="mt-3"
              disabled={inactive}
              onClick={() => {
                modeMutation.reset();
                setModeConfirmText("");
                setModeDialog("mediated");
              }}
            >
              <ShieldCheck className="h-3.5 w-3.5" /> Switch to Mediated…
            </Button>
          )}
        </div>
      </div>

      <Dialog open={presetDialogOpen} onOpenChange={setPresetDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Change trust preset for {displaySafeLine(peer.displayName, 80)}?</DialogTitle>
            <DialogDescription>
              Changing the preset grants or removes peer capabilities. It does not change rules, mode, or held drafts.
              The change is audited.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="space-y-2">
              {PRESET_ORDER.map((preset) => (
                <label
                  key={preset}
                  className="flex cursor-pointer items-start gap-2.5 rounded-[8px] border border-border px-3 py-2 hover:bg-surface"
                >
                  <input
                    type="radio"
                    name="trust-preset"
                    value={preset}
                    checked={presetChoice === preset}
                    onChange={() => setPresetChoice(preset)}
                    className="mt-1 accent-[var(--primary)]"
                  />
                  <span className="min-w-0">
                    <span className="block text-[13px] font-medium text-ink capitalize">{preset}</span>
                    <span className="mt-1 flex flex-wrap gap-1.5">
                      {PRESET_CAPABILITIES[preset].map((capability) => (
                        <Badge key={capability} tone="outline" className="font-mono">
                          {capability}
                        </Badge>
                      ))}
                    </span>
                  </span>
                </label>
              ))}
            </div>
            {presetMutation.error ? <Notice tone="danger">{errorMessage(presetMutation.error)}</Notice> : null}
          </div>
          <DialogFooter>
            <Button
              variant="secondary"
              disabled={presetMutation.isPending}
              onClick={() => setPresetDialogOpen(false)}
            >
              Cancel
            </Button>
            <Button
              disabled={presetMutation.isPending || presetChoice === peer.preset}
              onClick={() => presetMutation.mutate(presetChoice)}
            >
              {presetMutation.isPending ? "Changing…" : "Change preset"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={modeDialog !== null} onOpenChange={(open) => !open && setModeDialog(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle
              className={modeDialog === "direct" ? "flex items-center gap-2 text-warning" : "flex items-center gap-2"}
            >
              {modeDialog === "direct" ? (
                <>
                  <ShieldAlert className="h-4 w-4" /> Enable Direct mode (lower security tier)?
                </>
              ) : (
                <>
                  <ShieldCheck className="h-4 w-4" /> Return to Mediated mode?
                </>
              )}
            </DialogTitle>
            <DialogDescription>
              {modeDialog === "direct"
                ? `Direct mode applies to ${displaySafeLine(peer.displayName, 80)}. Outbound drafts bypass the reviewer and human hold/approval for benign turns.`
                : `Mediated mode requires outbound drafts to pass the reviewer and/or human approval unless a narrow rule allows them.`}
            </DialogDescription>
          </DialogHeader>
          {modeDialog === "direct" ? (
            <div className="space-y-2 text-[12px] leading-5">
              <Notice tone="warning" title="Bypassed for benign turns">
                Reviewer model and human hold/approval. No approval cards are created for benign Direct drafts.
              </Notice>
              <Notice tone="info" title="Still enforced">
                Deterministic precheck, envelope signing, pinned keys, revocation, audit, and E2EE. Flagged inbound turns
                still hold/deny model-origin drafts; automatic broker drafts and Reply-watch jobs stay disabled.
              </Notice>
            </div>
          ) : (
            <Notice tone="info">
              Mediated mode restores reviewer and/or human hold/approval for outbound drafts on this connection.
              Precheck, signing, audit, and revocation remain enforced.
            </Notice>
          )}
          <div className="space-y-1.5">
            <Label htmlFor="mode-confirm">Type {requiredLiteral} to confirm</Label>
            <Input
              id="mode-confirm"
              autoComplete="off"
              value={modeConfirmText}
              onChange={(event) => setModeConfirmText(event.target.value)}
              placeholder={requiredLiteral}
              className="font-mono"
            />
          </div>
          {modeMutation.error ? <Notice tone="danger">{errorMessage(modeMutation.error)}</Notice> : null}
          <DialogFooter>
            <Button variant="secondary" disabled={modeMutation.isPending} onClick={() => setModeDialog(null)}>
              Cancel
            </Button>
            <Button
              variant={modeDialog === "direct" ? "danger" : "default"}
              disabled={modeLocked || modeMutation.isPending}
              onClick={() => {
                if (!modeDialog) return;
                modeMutation.mutate({ mode: modeDialog, confirm: requiredLiteral });
              }}
            >
              {modeMutation.isPending
                ? "Changing…"
                : modeDialog === "direct"
                  ? "Enable Direct mode"
                  : "Enable Mediated mode"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </section>
  );
}
