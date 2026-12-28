import { TriangleAlert } from "lucide-react";
import { CopyButton } from "@/components/CopyButton";
import { MultiFrameQr } from "@/components/MultiFrameQr";
import { Notice } from "@/components/ui/notice";
import { formatRelative, formatUtc } from "@/lib/utils";

export function InvitePanel({
  inviteLink,
  expiresAtMs,
}: {
  inviteLink: string;
  expiresAtMs: number | null;
}) {
  return (
    <section className="rounded-[12px] border border-border bg-panel">
      <div className="border-b border-border px-4 py-3 sm:px-5">
        <div className="font-mono text-[10px] tracking-[0.12em] text-muted uppercase">Single-use invite</div>
        <h2 className="mt-1 font-serif text-[22px] leading-7 text-ink">Share this invite link</h2>
        <p className="mt-1 text-[13px] leading-5 text-muted">
          Send it to the other person through a channel you trust. They paste it into “Join an invite”; both sides
          confirm the same SAS. The invite is single-use and expires automatically.
        </p>
      </div>
      <div className="grid gap-5 px-4 py-4 sm:px-5 lg:grid-cols-[1fr_300px]">
        <div className="min-w-0 space-y-3">
          <div>
            <div className="mb-1 flex items-center justify-between gap-2">
              <label htmlFor="invite-link" className="text-xs font-medium text-text">
                Invite link
              </label>
              <CopyButton value={inviteLink} label="Copy invite link" toast="Invite link copied" />
            </div>
            <textarea
              id="invite-link"
              aria-label="Invite link"
              readOnly
              value={inviteLink}
              rows={4}
              onFocus={(event) => event.currentTarget.select()}
              className="w-full resize-none rounded-[8px] border border-border-strong bg-surface px-3 py-2 font-mono text-[11px] leading-4 break-all text-text focus-visible:border-focus"
            />
          </div>
          <Notice tone="warning" title="Bearer secret">
            <span className="text-[12px] leading-5">
              Anyone who gets this link before it is used can attempt to pair with your daemon. Share it only with the
              intended person and never post it publicly.
              {expiresAtMs !== null ? (
                <>
                  {" "}
                  Expires {formatUtc(expiresAtMs)} ({formatRelative(expiresAtMs)}).
                </>
              ) : null}
            </span>
          </Notice>
          <div className="flex items-start gap-2 text-[12px] leading-5 text-muted">
            <TriangleAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-warning" />
            <span>
              The QR encodes the full link across multiple frames. Copying the link is always authoritative; a
              compatible external scanner must capture every frame.
            </span>
          </div>
        </div>
        <div className="min-w-0">
          <MultiFrameQr value={inviteLink} />
        </div>
      </div>
    </section>
  );
}
