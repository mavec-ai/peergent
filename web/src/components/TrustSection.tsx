import { useMutation, useQueryClient } from "@tanstack/react-query";
import { ShieldCheck } from "lucide-react";
import { useState } from "react";
import { PresetBadge } from "@/components/ConnectionBadges";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Notice } from "@/components/ui/notice";
import { apiFetch, errorMessage } from "@/lib/api";
import { displaySafeLine } from "@/lib/display";
import type { PeerResponse, PeerView, TrustPreset } from "@/lib/types";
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

export function TrustSection({ peer }: { peer: PeerView }) {
  const { csrf } = useAuthenticatedSession();
  const queryClient = useQueryClient();
  const [presetDialogOpen, setPresetDialogOpen] = useState(false);
  const [presetChoice, setPresetChoice] = useState<TrustPreset>(peer.preset);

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

  const inactive = peer.state === "revoked" || peer.state === "expired";

  return (
    <section className="rounded-[12px] border border-border bg-panel">
      <div className="border-b border-border px-4 py-3 sm:px-5">
        <h2 className="text-[14px] font-medium text-ink">Trust &amp; outbound policy</h2>
        <p className="mt-0.5 text-[12px] leading-5 text-muted">
          Presets grant capabilities to this peer. Outbound policy is quick replies only: every free-text draft waits
          for your explicit approval, and no model or rule can auto-send free text. Human-authored exact quick replies
          may auto-send only as a reply to an unflagged inbound turn within their use/expiry limits; flagged inbound
          turns hold them for approval and ACP agents cannot use them. Preset changes are human-only and audited.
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
            <div className="font-mono text-[10px] tracking-[0.1em] text-muted uppercase">Outbound policy</div>
            <Badge tone="info">
              <ShieldCheck className="h-3 w-3" />
              Quick replies only
            </Badge>
          </div>
          <p className="mt-2 text-[12px] leading-5 text-text">
            Every free-text draft is held for your explicit approval before delivery. The exact draft and its hash are
            shown on each approval card. Reviewer triage, when configured, can only tighten by denying or holding
            free-text drafts; rules never auto-send. Quick replies are human-authored exact text (manage them on Quick
            replies); flagged inbound turns always hold them for approval.
          </p>
          <p className="mt-2 text-[11px] leading-4 text-muted">
            Precheck, envelope signing, pinned keys, revocation, and audit remain enforced on every send.
          </p>
        </div>
      </div>

      <Dialog open={presetDialogOpen} onOpenChange={setPresetDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Change trust preset for {displaySafeLine(peer.displayName, 80)}?</DialogTitle>
            <DialogDescription>
              Changing the preset grants or removes peer capabilities. It does not change rules or held drafts. The
              change is audited.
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
    </section>
  );
}
