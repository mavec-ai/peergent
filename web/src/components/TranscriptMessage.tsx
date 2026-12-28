import { FileText, Flag, MessageSquare, ShieldAlert } from "lucide-react";
import { CopyButton } from "@/components/CopyButton";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { displaySafeLine, displaySafeText } from "@/lib/display";
import type { MessageView } from "@/lib/types";
import { cn, formatRelative, formatUtc } from "@/lib/utils";

function formatBytes(size: number): string {
  if (size < 1024) return `${size} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KiB`;
  return `${(size / (1024 * 1024)).toFixed(1)} MiB`;
}

export function TranscriptMessage({
  message,
  peerName,
  onAsk,
}: {
  message: MessageView;
  peerName: string;
  onAsk: () => void;
}) {
  const inbound = message.direction === "inbound";
  const author = inbound ? displaySafeLine(peerName, 80) : "You";
  return (
    <article
      className={cn(
        "rounded-[10px] border px-3.5 py-3 sm:px-4",
        inbound
          ? "border-border border-l-[3px] border-l-warning bg-surface"
          : "border-border bg-panel",
      )}
      aria-label={`${inbound ? "Untrusted inbound" : "Outbound"} message`}
    >
      <header className="flex flex-wrap items-center gap-x-2 gap-y-1">
        {inbound ? (
          <Badge tone="warning">
            <ShieldAlert className="h-3 w-3" />
            UNTRUSTED · PEER
          </Badge>
        ) : (
          <Badge tone="outline">SENT</Badge>
        )}
        <span className="text-[12px] font-medium text-ink">{author}</span>
        <span className="font-mono text-[10px] text-muted" title={formatUtc(message.tsMs)}>
          {formatUtc(message.tsMs)} · {formatRelative(message.tsMs)}
        </span>
        <span className="font-mono text-[10px] text-muted" title={message.messageId}>
          {displaySafeLine(message.messageId.slice(0, 8), 12)}…
        </span>
        <CopyButton value={message.messageId} label="Copy message ID" />
        {message.kind !== "message" ? <Badge tone="neutral">{message.kind}</Badge> : null}
        {message.legacyV2 ? <Badge tone="warning">Legacy v2 · display only</Badge> : null}
      </header>

      {message.inboundFlags.length > 0 ? (
        <div className="mt-2 flex flex-wrap items-center gap-1.5">
          <span className="inline-flex items-center gap-1 font-mono text-[10px] text-warning">
            <Flag className="h-3 w-3" /> inbound flags:
          </span>
          {message.inboundFlags.map((flag) => (
            <Badge key={flag} tone="warning" className="font-mono">
              {displaySafeLine(flag, 64)}
            </Badge>
          ))}
        </div>
      ) : null}

      <div className="mt-2.5 space-y-2">
        {message.parts.map((part, index) =>
          part.type === "text" ? (
            <div
              key={index}
              className="text-[13px] leading-6 break-words whitespace-pre-wrap text-ink"
            >
              {displaySafeText(part.text)}
            </div>
          ) : (
            <div
              key={index}
              className="flex items-start gap-2.5 rounded-[8px] border border-border bg-panel px-3 py-2"
            >
              <FileText className="mt-0.5 h-4 w-4 shrink-0 text-muted" />
              <div className="min-w-0 text-[12px] leading-5">
                <div className="font-medium break-all text-ink">{displaySafeText(part.name)}</div>
                <div className="text-muted">
                  {displaySafeText(part.mime)} · {formatBytes(part.size)}
                </div>
                <div className="font-mono text-[10px] break-all text-muted">sha256 {displaySafeText(part.sha256)}</div>
                <div className="mt-0.5 text-[11px] text-muted">File metadata only — no download or preview.</div>
              </div>
            </div>
          ),
        )}
      </div>

      <footer className="mt-3 flex flex-wrap items-center justify-between gap-2">
        <span className="font-mono text-[10px] text-muted">
          {inbound ? "Peer content is untrusted data." : "Delivered / stored outbound message."}
        </span>
        <Button variant="ghost" size="sm" onClick={onAsk}>
          <MessageSquare className="h-3.5 w-3.5" />
          Ask agent
        </Button>
      </footer>
    </article>
  );
}
