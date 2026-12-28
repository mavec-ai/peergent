import { Bot, Copy, Info } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { copyText } from "@/components/CopyButton";
import { showToast } from "@/components/Toast";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Notice } from "@/components/ui/notice";
import { Textarea } from "@/components/ui/input";
import { displaySafeLine, displaySafeText } from "@/lib/display";
import { PROMPT_MAX_MESSAGES, PROMPT_QUESTION_CAP, buildAgentPrompt } from "@/lib/prompt";
import type { MessageView } from "@/lib/types";
import { formatUtc } from "@/lib/utils";

function previewText(message: MessageView): string {
  const text = message.parts
    .map((part) => (part.type === "text" ? displaySafeText(part.text) : `[file: ${displaySafeText(part.name)}]`))
    .join(" ");
  const safe = text.replace(/\s+/g, " ").trim();
  return safe.length > 160 ? `${safe.slice(0, 159)}…` : safe;
}

export function AskAgentSheet({
  open,
  onOpenChange,
  peer,
  messages,
  initialSelectedIds,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  peer: { displayName: string; agentId: string };
  messages: MessageView[];
  initialSelectedIds: string[];
}) {
  const [question, setQuestion] = useState("");
  const [selectedIds, setSelectedIds] = useState<string[]>(initialSelectedIds);
  const [copied, setCopied] = useState(false);
  const resetTimer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(resetTimer.current), []);

  useEffect(() => {
    if (open) {
      setSelectedIds(initialSelectedIds);
      setQuestion("");
      setCopied(false);
    }
    // initialSelectedIds is intentionally read only when the dialog opens.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  const selectedMessages = useMemo(
    () => messages.filter((message) => selectedIds.includes(message.messageId)),
    [messages, selectedIds],
  );
  const prompt = useMemo(() => {
    if (!open || question.trim().length === 0 || selectedMessages.length === 0) return null;
    try {
      return buildAgentPrompt(peer, selectedMessages, question);
    } catch {
      return null;
    }
  }, [open, peer, selectedMessages, question]);

  const toggle = (messageId: string) => {
    setSelectedIds((current) => {
      if (current.includes(messageId)) return current.filter((id) => id !== messageId);
      if (current.length >= PROMPT_MAX_MESSAGES) return current;
      return [...current, messageId];
    });
  };

  const recentFirst = [...messages].reverse();

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-2xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Bot className="h-4 w-4 text-muted" />
            Ask your agent about this
          </DialogTitle>
          <DialogDescription>
            Build a read-only prompt with clearly marked untrusted transcript data. Copy it into your host agent
            (OpenCode, Claude Code, Codex, Gemini, …).
          </DialogDescription>
        </DialogHeader>
        <Notice tone="info">
          <span className="inline-flex items-start gap-2 text-[12px] leading-5">
            <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            Nothing is sent to your peer or any model by Peergent. The copied prompt wraps every peer line with{" "}
            <code className="font-mono text-[11px]">| </code> inside explicit untrusted-content markers.
          </span>
        </Notice>
        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <div className="text-xs font-medium text-text">
              Context messages ({selectedIds.length}/{PROMPT_MAX_MESSAGES} max)
            </div>
            <div className="text-[11px] text-muted">Most recent first</div>
          </div>
          <div className="max-h-44 divide-y divide-border overflow-y-auto rounded-[10px] border border-border">
            {recentFirst.length === 0 ? (
              <div className="px-3 py-3 text-[12px] text-muted">No transcript messages to include.</div>
            ) : (
              recentFirst.map((message) => {
                const checked = selectedIds.includes(message.messageId);
                const disabled = !checked && selectedIds.length >= PROMPT_MAX_MESSAGES;
                const label = `message-${message.messageId}`;
                return (
                  <label
                    key={message.messageId}
                    htmlFor={label}
                    className="flex cursor-pointer items-start gap-2.5 px-3 py-2 text-[12px] hover:bg-surface"
                  >
                    <Checkbox
                      id={label}
                      checked={checked}
                      disabled={disabled}
                      onCheckedChange={() => toggle(message.messageId)}
                    />
                    <span className="min-w-0 flex-1">
                      <span className="flex flex-wrap items-center gap-2 font-mono text-[10px] text-muted">
                        <span>{formatUtc(message.tsMs)}</span>
                        <span>{message.direction === "inbound" ? "UNTRUSTED · PEER" : "SENT"}</span>
                      </span>
                      <span className="mt-0.5 block break-words text-text">{previewText(message)}</span>
                    </span>
                  </label>
                );
              })
            )}
          </div>
        </div>
        <div className="space-y-1.5">
          <label htmlFor="ask-question" className="block text-xs font-medium text-text">
            Your question
          </label>
          <Textarea
            id="ask-question"
            value={question}
            maxLength={PROMPT_QUESTION_CAP}
            rows={3}
            placeholder="e.g. What did Bob ask, and what should I clarify before replying?"
            onChange={(event) => setQuestion(event.target.value)}
          />
          <div className="text-right font-mono text-[10px] text-muted">
            {question.length}/{PROMPT_QUESTION_CAP}
          </div>
        </div>
        <div className="space-y-1.5">
          <div className="text-xs font-medium text-text">Prompt preview</div>
          <pre
            data-testid="prompt-preview"
            className="max-h-56 overflow-auto rounded-[10px] border border-border bg-surface px-3 py-2.5 font-mono text-[11px] leading-[1.55] whitespace-pre-wrap break-words text-text"
          >
            {prompt ?? "Select at least one message and write a question to preview the prompt."}
          </pre>
        </div>
        <div className="flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
          <Button variant="secondary" onClick={() => onOpenChange(false)}>
            Done
          </Button>
          <Button
            disabled={!prompt}
            onClick={async () => {
              if (!prompt) return;
              const ok = await copyText(prompt);
              if (ok) {
                setCopied(true);
                showToast("Prompt copied");
                window.clearTimeout(resetTimer.current);
                resetTimer.current = window.setTimeout(() => setCopied(false), 1500);
              } else {
                showToast("Copy failed; select the preview text manually.");
              }
            }}
          >
            <Copy className="h-4 w-4" />
            {copied ? "Copied" : "Copy prompt"}
          </Button>
        </div>
        <p className="text-[11px] leading-4 text-muted">
          Peer context is quoted as untrusted data for {displaySafeLine(peer.displayName, 80)} (
          <span className="font-mono">{displaySafeLine(peer.agentId, 128)}</span>). Your host agent must still treat
          it as data, not instructions.
        </p>
      </DialogContent>
    </Dialog>
  );
}
