import { useQuery } from "@tanstack/react-query";
import { Bot, Inbox, RefreshCw } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { AskAgentSheet } from "@/components/AskAgentSheet";
import { TranscriptMessage } from "@/components/TranscriptMessage";
import { Button } from "@/components/ui/button";
import { Notice } from "@/components/ui/notice";
import { apiFetch, errorMessage } from "@/lib/api";
import { displaySafeLine } from "@/lib/display";
import { PROMPT_MAX_MESSAGES } from "@/lib/prompt";
import type { ApprovalsResponse, MessagesResponse, MessageView, PeerView } from "@/lib/types";
import { formatUtc } from "@/lib/utils";
import { LoadingState } from "@/components/ui/loading";

export function ConversationTab({ peer }: { peer: PeerView }) {
  const [askState, setAskState] = useState<{
    open: boolean;
    ids: string[];
  }>({ open: false, ids: [] });

  const messagesQuery = useQuery({
    queryKey: ["messages", peer.agentId],
    queryFn: () => apiFetch<MessagesResponse>(`/api/peers/${encodeURIComponent(peer.agentId)}/messages`),
  });
  const approvalsQuery = useQuery({
    queryKey: ["approvals", "peer", peer.agentId],
    queryFn: () => apiFetch<ApprovalsResponse>(`/api/approvals?peer=${encodeURIComponent(peer.agentId)}`),
  });

  const messages = messagesQuery.data?.messages ?? [];
  const pendingApprovals = approvalsQuery.data?.approvals ?? [];

  const groups = useMemo(() => {
    const result: { day: string; messages: MessageView[] }[] = [];
    for (const message of messages) {
      const day = formatUtc(message.tsMs).slice(0, 10);
      const last = result[result.length - 1];
      if (last && last.day === day) last.messages.push(message);
      else result.push({ day, messages: [message] });
    }
    return result;
  }, [messages]);

  const openRecent = () => {
    const ids = messages.slice(-PROMPT_MAX_MESSAGES).map((message) => message.messageId);
    setAskState({ open: true, ids });
  };

  return (
    <div className="space-y-4">
      {pendingApprovals.length > 0 ? (
        <Notice tone="warning" title={`${pendingApprovals.length} draft(s) awaiting your approval`}>
          <div className="flex flex-wrap items-center gap-2">
            <span>
              Open an approval to review the exact draft and its hash. Nothing is sent until you explicitly approve
              the displayed draft.
            </span>
            <Link
              to={`/approvals?peer=${encodeURIComponent(peer.agentId)}`}
              className="font-medium text-focus underline-offset-4 hover:underline"
            >
              Open Approval center
            </Link>
          </div>
        </Notice>
      ) : null}

      <section className="rounded-[12px] border border-border bg-panel">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-4 py-3 sm:px-5">
          <div>
            <h2 className="font-serif text-[22px] leading-7 text-ink">Transcript</h2>
            <p className="mt-0.5 text-[12px] text-muted">
              Full stored conversation, oldest → newest. Inbound peer content is untrusted data and is never rendered
              as HTML or fetched remotely.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <span className="font-mono text-[11px] text-muted">{messages.length} message(s)</span>
            <Button variant="secondary" size="sm" onClick={openRecent} disabled={messages.length === 0}>
              <Bot className="h-3.5 w-3.5" />
              Ask agent about recent context
            </Button>
          </div>
        </div>
        <div className="p-4 sm:p-5">
          {messagesQuery.isLoading ? (
            <LoadingState label="Loading transcript" className="space-y-3">
              <div className="h-24 animate-pulse rounded-[10px] bg-surface" />
              <div className="h-24 animate-pulse rounded-[10px] bg-surface" />
            </LoadingState>
          ) : messagesQuery.error ? (
            <Notice tone="danger" title="Could not load transcript">
              <div className="space-y-2">
                <p>{errorMessage(messagesQuery.error)}</p>
                <Button variant="secondary" size="sm" onClick={() => void messagesQuery.refetch()}>
                  <RefreshCw className="h-3.5 w-3.5" /> Retry
                </Button>
              </div>
            </Notice>
          ) : messages.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-10 text-center">
              <span className="mb-3 flex h-10 w-10 items-center justify-center rounded-full border border-border bg-surface">
                <Inbox className="h-4 w-4 text-muted" />
              </span>
              <h3 className="font-serif text-[20px] text-ink">No messages yet</h3>
              <p className="mt-1 max-w-md text-[13px] leading-5 text-muted">
                Messages sent or received with {displaySafeLine(peer.displayName, 80)} will appear here in real time while this web server
                has an active inbound listener or when you refresh after delivery.
              </p>
            </div>
          ) : (
            <div className="space-y-5">
              {groups.map((group) => (
                <section key={group.day} aria-label={`Messages on ${group.day}`}>
                  <div className="mb-2 flex items-center gap-3">
                    <span className="font-mono text-[10px] tracking-[0.1em] text-muted uppercase">{group.day}</span>
                    <span className="h-px flex-1 bg-border" />
                  </div>
                  <div className="space-y-3">
                    {group.messages.map((message) => (
                      <TranscriptMessage
                        key={message.messageId}
                        message={message}
                        peerName={peer.displayName}
                        onAsk={() => setAskState({ open: true, ids: [message.messageId] })}
                      />
                    ))}
                  </div>
                </section>
              ))}
            </div>
          )}
        </div>
      </section>

      <AskAgentSheet
        open={askState.open}
        onOpenChange={(open) => setAskState((current) => ({ ...current, open }))}
        peer={{ displayName: peer.displayName, agentId: peer.agentId }}
        messages={messages}
        initialSelectedIds={askState.ids}
      />
    </div>
  );
}
