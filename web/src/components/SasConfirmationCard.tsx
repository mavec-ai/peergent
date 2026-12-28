import { Check, X } from "lucide-react";
import { CopyButton } from "@/components/CopyButton";
import { Button } from "@/components/ui/button";
import { Notice } from "@/components/ui/notice";
import { displaySafeLine } from "@/lib/display";
import type { PairingPromptView } from "@/lib/types";

export function SasConfirmationCard({
  prompt,
  role,
  busy = false,
  onConfirm,
  onReject,
}: {
  prompt: PairingPromptView;
  role: "host" | "join";
  busy?: boolean;
  onConfirm: () => void;
  onReject: () => void;
}) {
  const peerName = displaySafeLine(prompt.peer.displayName, 80);
  const agentId = displaySafeLine(prompt.peer.agentId, 128);
  const fingerprint = displaySafeLine(prompt.peer.mlDsaFingerprint, 128);
  const replacement = prompt.replacement;
  return (
    <section className="rounded-[12px] border border-border bg-panel">
      <div className="border-b border-border px-4 py-3 sm:px-5">
        <div className="font-mono text-[10px] tracking-[0.12em] text-muted uppercase">Both-sides confirmation</div>
        <h2 className="mt-1 font-serif text-[22px] leading-7 text-ink">
          {role === "host" ? "Confirm the peer who joined" : "Confirm the inviter"}
        </h2>
        <p className="mt-1 text-[13px] leading-5 text-muted">
          Compare the short authentication string (SAS) out-of-band with the other person. It must match on both
          devices before either side confirms.
        </p>
      </div>
      <div className="space-y-4 px-4 py-4 sm:px-5">
        <div className="rounded-[10px] border border-border bg-surface px-4 py-3">
          <div className="font-mono text-[10px] tracking-[0.12em] text-muted uppercase">Short authentication string</div>
          <div className="mt-1.5 font-mono text-[22px] leading-8 font-medium tracking-[0.02em] text-ink break-words sm:text-[26px]">
            {displaySafeLine(prompt.sas.display, 120)}
          </div>
          <div className="mt-1 text-[11px] text-muted">Digits + words derived from the pairing handshake.</div>
        </div>
        <dl className="grid gap-3 rounded-[10px] border border-border px-4 py-3 text-[13px] sm:grid-cols-[130px_1fr] sm:gap-x-4 sm:gap-y-2">
          <dt className="text-muted">Peer</dt>
          <dd className="min-w-0 font-medium text-ink break-words">{peerName}</dd>
          <dt className="text-muted">Agent ID</dt>
          <dd className="flex min-w-0 items-center gap-1.5 font-mono text-[12px] text-ink">
            <span className="break-all">{agentId}</span>
            <CopyButton value={prompt.peer.agentId} label="Copy peer agent ID" />
          </dd>
          <dt className="text-muted">Key generation</dt>
          <dd className="font-mono text-[12px] text-ink">{prompt.peer.keyGeneration}</dd>
          <dt className="text-muted">ML-DSA fingerprint</dt>
          <dd className="font-mono text-[12px] break-all text-ink">{fingerprint}</dd>
        </dl>
        {replacement ? (
          <Notice tone="warning" title="This pairing replaces an existing live connection">
            <div className="space-y-1.5 text-[12px] leading-5">
              <p>
                The old relationship <span className="font-mono">{displaySafeLine(replacement.oldRelId, 64)}</span> will
                be revoked. Its active jobs are cancelled and approvals for it become superseded.
              </p>
              <p>
                Key generation <span className="font-mono">{replacement.oldKeyGeneration}</span> →{" "}
                <span className="font-mono">{replacement.newKeyGeneration}</span>
                {replacement.keysRotated ? " · keys rotated" : ""}
                {replacement.pqKeysChanged ? " · PQ keys changed" : ""}
              </p>
              <p className="font-mono text-[11px] break-all">
                old {displaySafeLine(replacement.oldMlDsaFingerprint, 128)}
                <br />
                new {displaySafeLine(replacement.newMlDsaFingerprint, 128)}
              </p>
            </div>
          </Notice>
        ) : null}
        <div className="text-[12px] leading-5 text-muted">
          {role === "join"
            ? "Confirming here lets the host review the same SAS next. No relationship is active until both sides confirm."
            : "Confirm only if the SAS matches the code shown by the other person."}
        </div>
        <div className="flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
          <Button variant="secondary" onClick={onReject} disabled={busy}>
            <X className="h-4 w-4" />
            Reject
          </Button>
          <Button onClick={onConfirm} disabled={busy}>
            <Check className="h-4 w-4" />
            Confirm &amp; connect
          </Button>
        </div>
      </div>
    </section>
  );
}
