import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { ApprovalView, UserMessageView } from "@/lib/types";
import {
  EMPTY_STATUS,
  TEST_SESSION,
  errorResponse,
  installClipboard,
  installFakeEventSource,
  jsonResponse,
  renderAppAt,
} from "./helpers";

const LONG_DRAFT = `${"A".repeat(600)}\nSENSITIVE_DRAFT_TAIL_98765`;

function makeApproval(overrides: Partial<ApprovalView> = {}): ApprovalView {
  return {
    approvalId: "appr_1",
    relationshipId: "rel_1",
    peerAgentId: "prg_bob",
    peerDisplayName: "Bob",
    draftHash: "sha256:11112222333344445555666677778888",
    capability: "chat.send",
    dataClasses: ["message"],
    parts: [{ type: "text", text: LONG_DRAFT }],
    trigger: "no_reviewer",
    reason: "strict hold-all",
    status: "pending",
    createdAtMs: Date.UTC(2026, 11, 28, 9, 0, 0),
    resolvedAtMs: null,
    integrityOk: true,
    blockedReason: null,
    ...overrides,
  };
}

function makeUserMessage(overrides: Partial<UserMessageView> & { text: string }): UserMessageView {
  return {
    id: `umsg_${Math.random().toString(36).slice(2)}`,
    relationshipId: "rel_1",
    peerAgentId: "prg_bob",
    kind: "chat_message",
    createdAtMs: Date.UTC(2026, 11, 28, 9, 0, 0),
    replyToApprovalId: null,
    replyToProposalId: null,
    quoteHash: "sha256:quote",
    ...overrides,
  };
}

interface BackendOptions {
  approvals?: ApprovalView[];
  messages?: UserMessageView[];
  onApprove?: (body: Record<string, unknown>, approval: ApprovalView) => Response;
  onTerminal?: (decision: string, body: Record<string, unknown>, approval: ApprovalView) => Response;
  onApprovalsGet?: (callIndex: number) => Promise<Response> | Response | undefined;
}

function installBackend(options: BackendOptions = {}) {
  let approvals = [...(options.approvals ?? [makeApproval()])];
  const messages = options.messages ?? [];
  let approvalsGetCount = 0;
  const fetchMock = vi.fn().mockImplementation(async (path: string, init?: RequestInit) => {
    const method = init?.method ?? "GET";
    const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
    if (path === "/api/session") return jsonResponse(200, TEST_SESSION);
    if (path === "/api/status") return jsonResponse(200, { ...EMPTY_STATUS, pendingApprovals: approvals.length });
    if (path === "/api/peers") return jsonResponse(200, { peers: [] });
    if (path === "/api/pairing/sessions") return jsonResponse(200, { sessions: [] });
    if (path.startsWith("/api/approvals") && !path.includes("/approve") && !path.includes("/deny") && !path.includes("/drop")) {
      approvalsGetCount += 1;
      const custom = options.onApprovalsGet?.(approvalsGetCount);
      if (custom) return custom;
      let list = approvals;
      const url = new URL(path, "http://localhost");
      const peer = url.searchParams.get("peer");
      if (peer) list = list.filter((approval) => approval.peerAgentId === peer);
      return jsonResponse(200, { approvals: list });
    }
    const userMessages = path.match(/^\/api\/peers\/([^/]+)\/user-messages$/);
    if (userMessages && method === "GET") {
      return jsonResponse(200, { messages });
    }
    const action = path.match(/^\/api\/approvals\/([^/]+)\/(approve|deny|drop)$/);
    if (action && method === "POST") {
      const id = decodeURIComponent(action[1]);
      const decision = action[2];
      const approval = approvals.find((entry) => entry.approvalId === id);
      if (!approval) return errorResponse(404, "approval_not_found", "Approval not found.");
      if (decision === "approve") {
        const response = options.onApprove
          ? options.onApprove(body, approval)
          : jsonResponse(200, {
              outcome: { status: "sent", messageId: "msg_sent_1" },
              recordedMessage: null,
            });
        if (response.ok) approvals = approvals.filter((entry) => entry.approvalId !== id);
        return response;
      }
      const response = options.onTerminal
        ? options.onTerminal(decision, body, approval)
        : jsonResponse(200, { outcome: { status: decision === "deny" ? "denied" : "dropped" } });
      if (response.ok) approvals = approvals.filter((entry) => entry.approvalId !== id);
      return response;
    }
    return errorResponse(404, "not_found", `No fake route for ${method} ${path}`);
  });
  vi.stubGlobal("fetch", fetchMock);
  return { fetchMock, setApprovals: (next: ApprovalView[]) => (approvals = next) };
}

beforeEach(() => {
  installFakeEventSource();
});

describe("Approvals center", () => {
  it("renders the pending queue and full untruncated draft with hash and metadata", async () => {
    const { fetchMock } = installBackend({
      approvals: [
        makeApproval(),
        makeApproval({
          approvalId: "appr_2",
          peerAgentId: "prg_carol",
          peerDisplayName: "Carol",
          draftHash: "sha256:carol",
          parts: [{ type: "text", text: "Second draft" }],
          createdAtMs: Date.UTC(2026, 11, 28, 10, 0, 0),
          blockedReason: "relationship_paused",
          reason: null,
          trigger: "broker_auto",
        }),
      ],
      messages: [],
    });
    const user = userEvent.setup();
    const writeText = installClipboard();
    renderAppAt("/approvals");
    expect(await screen.findByRole("heading", { name: "Approvals" })).toBeInTheDocument();
    const fullDraft = await screen.findByText(/SENSITIVE_DRAFT_TAIL_98765/);
    expect(fullDraft.textContent).toBe(LONG_DRAFT);
    expect(fullDraft.textContent).toContain("A".repeat(600));
    expect(screen.getByText("sha256:11112222333344445555666677778888")).toBeInTheDocument();
    expect(screen.getByText("capability: chat.send")).toBeInTheDocument();
    expect(screen.getByText("message")).toBeInTheDocument();
    expect(screen.getByText("no_reviewer")).toBeInTheDocument();
    expect(screen.getByText("strict hold-all")).toBeInTheDocument();
    expect(screen.getByText("PENDING")).toBeInTheDocument();
    expect(screen.getByText("Pending queue")).toBeInTheDocument();
    expect(screen.getByText(/oldest first · 2/)).toBeInTheDocument();
    // Second (paused) approval is selectable and shows its blocked banner.
    await user.click(screen.getByRole("button", { name: /Carol/ }));
    expect(await screen.findByText("sha256:carol")).toBeInTheDocument();
    expect(screen.getAllByText("Second draft").length).toBeGreaterThan(0);
    expect(screen.getByText("Relationship is paused (detached)")).toBeInTheDocument();
    expect(screen.getByText("Paused · deny/drop only")).toBeInTheDocument();
    // Copy draft hash uses the raw hash.
    await user.click(screen.getByRole("button", { name: "Copy draft hash" }));
    expect(writeText).toHaveBeenCalledWith("sha256:carol");
    expect(fetchMock.mock.calls.some(([path]) => String(path).startsWith("/api/approvals"))).toBe(true);
  });

  it("supports peer-filtered empty state and shows empty inbox", async () => {
    const { fetchMock } = installBackend({ approvals: [] });
    renderAppAt("/approvals?peer=prg_bob");
    expect(await screen.findByRole("heading", { name: "Approvals" })).toBeInTheDocument();
    expect(screen.getByText("Filtered to prg_bob")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Clear filter" })).toHaveAttribute("href", "/approvals");
    expect(await screen.findByText("No drafts awaiting approval")).toBeInTheDocument();
    expect(fetchMock.mock.calls.some(([path]) => path === "/api/approvals?peer=prg_bob")).toBe(true);
  });

  it("approves with a typed reply citation through a confirmation dialog", async () => {
    const recorded: Record<string, unknown>[] = [];
    const { fetchMock } = installBackend({
      onApprove: (body) => {
        recorded.push(body);
        return jsonResponse(200, {
          outcome: { status: "sent", messageId: "msg_sent_1" },
          recordedMessage: {
            ...makeUserMessage({ text: "Yes, approve and send it." }),
            kind: "approval_reply",
            replyToApprovalId: "appr_1",
          },
        });
      },
    });
    const user = userEvent.setup();
    renderAppAt("/approvals");
    await screen.findByText(/SENSITIVE_DRAFT_TAIL_98765/);
    const approveButton = screen.getByRole("button", { name: /Approve & send/ });
    expect(approveButton).toBeDisabled();
    const reply = screen.getByLabelText(/Approval reply/);
    await user.type(reply, "  Yes, approve and send it.  ");
    expect(approveButton).toBeEnabled();
    await user.click(approveButton);
    const dialog = await screen.findByRole("alertdialog");
    expect(within(dialog).getByText("Approve and deliver this exact draft?")).toBeInTheDocument();
    expect(within(dialog).getByText("sha256:11112222333344445555666677778888")).toBeInTheDocument();
    expect(within(dialog).getByText("Yes, approve and send it.")).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Approve & send" }));
    await waitFor(() => expect(recorded).toHaveLength(1));
    expect(recorded[0]).toEqual({
      expectedDraftHash: "sha256:11112222333344445555666677778888",
      replyText: "Yes, approve and send it.",
    });
    expect(fetchMock.mock.calls.filter(([path]) => String(path).endsWith("/approve"))).toHaveLength(1);
  });

  it("supports citation mode, filters eligible kinds/bindings, caps at 3, and sends citationIds", async () => {
    const recorded: Record<string, unknown>[] = [];
    const messages: UserMessageView[] = [
      makeUserMessage({ id: "umsg_1", text: "Yes, I approve sending that." }),
      makeUserMessage({
        id: "umsg_2",
        text: "Yes, approve it.",
        kind: "approval_reply",
        replyToApprovalId: "appr_1",
      }),
      makeUserMessage({
        id: "umsg_3",
        text: "Reply bound to another approval",
        kind: "approval_reply",
        replyToApprovalId: "appr_other",
      }),
      makeUserMessage({ id: "umsg_4", text: "Allow messages for 1 day", kind: "rule_request" }),
      makeUserMessage({
        id: "umsg_bound_chat",
        text: "Bound chat message must not be eligible",
        kind: "chat_message",
        replyToApprovalId: "appr_1",
      }),
      makeUserMessage({ id: "umsg_5", text: "Yes, go ahead and send." }),
      makeUserMessage({ id: "umsg_6", text: "Sure, send it." }),
    ];
    installBackend({
      messages,
      onApprove: (body) => {
        recorded.push(body);
        return jsonResponse(200, { outcome: { status: "sent", messageId: "m" }, recordedMessage: null });
      },
    });
    const user = userEvent.setup();
    renderAppAt("/approvals");
    await screen.findByText(/SENSITIVE_DRAFT_TAIL_98765/);
    await user.click(screen.getByRole("tab", { name: "Cite a message" }));
    expect(await screen.findByText("Yes, I approve sending that.")).toBeInTheDocument();
    expect(screen.getByText("Yes, approve it.")).toBeInTheDocument();
    expect(screen.queryByText("Reply bound to another approval")).not.toBeInTheDocument();
    expect(screen.queryByText("Allow messages for 1 day")).not.toBeInTheDocument();
    expect(screen.queryByText("Bound chat message must not be eligible")).not.toBeInTheDocument();
    // Rows show the message ID with copy.
    expect(screen.getByText(/id umsg_1/)).toBeInTheDocument();
    const checkboxes = screen.getAllByRole("checkbox");
    expect(checkboxes).toHaveLength(4); // 1 unbound chat + 1 bound approval_reply + 2 unbound chat_message
    const writeText = installClipboard();
    await user.click(screen.getAllByRole("button", { name: "Copy message ID" })[0]);
    expect(writeText).toHaveBeenCalledWith("umsg_1");
    const approveButton = screen.getByRole("button", { name: /Approve & send/ });
    expect(approveButton).toBeDisabled();
    await user.click(checkboxes[0]);
    await user.click(checkboxes[1]);
    await user.click(checkboxes[2]);
    expect(screen.getByText("3/3 selected")).toBeInTheDocument();
    expect(checkboxes[3]).toBeDisabled();
    await user.click(checkboxes[2]); // deselect umsg_5
    expect(checkboxes[3]).toBeEnabled();
    await user.click(checkboxes[3]); // select umsg_6
    expect(screen.getByText("3/3 selected")).toBeInTheDocument();
    await user.click(approveButton);
    const dialog = await screen.findByRole("alertdialog");
    expect(within(dialog).getByText("Yes, I approve sending that.")).toBeInTheDocument();
    expect(within(dialog).getByText("Yes, approve it.")).toBeInTheDocument();
    expect(within(dialog).getByText("Sure, send it.")).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Approve & send" }));
    await waitFor(() => expect(recorded).toHaveLength(1));
    expect(recorded[0]).toEqual({
      expectedDraftHash: "sha256:11112222333344445555666677778888",
      citationIds: ["umsg_1", "umsg_2", "umsg_6"],
    });
  });

  it("denies with an optional reason and shows a terminal toast", async () => {
    const terminal: { decision: string; body: Record<string, unknown> }[] = [];
    installBackend({
      onTerminal: (decision, body) => {
        terminal.push({ decision, body });
        return jsonResponse(200, { outcome: { status: decision === "deny" ? "denied" : "dropped" } });
      },
    });
    const user = userEvent.setup();
    const { unmount } = renderAppAt("/approvals");
    await screen.findByText(/SENSITIVE_DRAFT_TAIL_98765/);
    await user.click(screen.getByRole("button", { name: "Deny…" }));
    const denyDialog = await screen.findByRole("dialog");
    expect(within(denyDialog).getByText("Deny this draft?")).toBeInTheDocument();
    await user.type(within(denyDialog).getByLabelText(/Reason/), "not appropriate");
    await user.click(within(denyDialog).getByRole("button", { name: "Deny draft" }));
    await waitFor(() => expect(terminal).toHaveLength(1));
    expect(terminal[0]).toEqual({ decision: "deny", body: { reason: "not appropriate" } });
    expect(await screen.findByText("Draft denied.")).toBeInTheDocument();
    expect(await screen.findByText("No drafts awaiting approval")).toBeInTheDocument();
    unmount();
  });

  it("drops without a reason using an empty JSON body and shows a terminal toast", async () => {
    const terminal: { decision: string; body: Record<string, unknown> }[] = [];
    installBackend({
      approvals: [makeApproval({ approvalId: "appr_drop", draftHash: "sha256:drop" })],
      onTerminal: (decision, body) => {
        terminal.push({ decision, body });
        return jsonResponse(200, { outcome: { status: decision === "deny" ? "denied" : "dropped" } });
      },
    });
    const user = userEvent.setup();
    renderAppAt("/approvals");
    await screen.findByText(/SENSITIVE_DRAFT_TAIL_98765/);
    await user.click(screen.getByRole("button", { name: "Drop…" }));
    const dropDialog = await screen.findByRole("dialog");
    expect(within(dropDialog).getByText("Drop this draft?")).toBeInTheDocument();
    expect(within(dropDialog).getByText(/discards the held draft without delivering it/)).toBeInTheDocument();
    await user.click(within(dropDialog).getByRole("button", { name: "Drop draft" }));
    await waitFor(() => expect(terminal).toHaveLength(1));
    expect(terminal[0]).toEqual({ decision: "drop", body: {} });
    expect(await screen.findByText("Draft dropped.")).toBeInTheDocument();
  });

  it("handles stale approval 409, preserves reply input, and shows the citation rejection code", async () => {
    let attempts = 0;
    const { fetchMock } = installBackend({
      onApprove: () => {
        attempts += 1;
        if (attempts === 1) {
          return errorResponse(409, "approval_stale", "Approval changed; refresh the card before approving.");
        }
        return errorResponse(422, "missing_affirmative_cue", "citation lacks an affirmative approval cue");
      },
    });
    const user = userEvent.setup();
    renderAppAt("/approvals");
    await screen.findByText(/SENSITIVE_DRAFT_TAIL_98765/);
    const reply = screen.getByLabelText(/Approval reply/);
    await user.type(reply, "Yes, approve and send it.");
    await user.click(screen.getByRole("button", { name: /Approve & send/ }));
    let dialog = await screen.findByRole("alertdialog");
    await user.click(within(dialog).getByRole("button", { name: "Approve & send" }));
    expect(await within(dialog).findByText("This approval changed; refreshed.")).toBeInTheDocument();
    expect(within(dialog).getByText(/approval_stale/)).toBeInTheDocument();
    expect((reply as HTMLTextAreaElement).value).toBe("Yes, approve and send it.");
    // Conflict triggered a refetch of the approvals query.
    const approvalGetsAfter = fetchMock.mock.calls.filter(
      ([path]) => String(path).startsWith("/api/approvals") && !String(path).includes("/approve"),
    );
    await waitFor(() => expect(approvalGetsAfter.length).toBeGreaterThanOrEqual(2));
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument());

    // Second attempt: citation-style rejection on reply text (server checks cue).
    await waitFor(() => expect(screen.getByRole("button", { name: /Approve & send/ })).toBeEnabled());
    await user.click(screen.getByRole("button", { name: /Approve & send/ }));
    dialog = await screen.findByRole("alertdialog");
    await user.click(within(dialog).getByRole("button", { name: "Approve & send" }));
    expect(await within(dialog).findByText("Approval was not sent")).toBeInTheDocument();
    expect(within(dialog).getByText(/missing_affirmative_cue/)).toBeInTheDocument();
    expect((reply as HTMLTextAreaElement).value).toBe("Yes, approve and send it.");
  });

  it("blocks approval for paused relationships and failed integrity while keeping deny/drop available", async () => {
    installBackend({
      approvals: [
        makeApproval({
          approvalId: "appr_paused",
          blockedReason: "relationship_paused",
          integrityOk: false,
        }),
      ],
    });
    const user = userEvent.setup();
    renderAppAt("/approvals");
    await screen.findByText(/SENSITIVE_DRAFT_TAIL_98765/);
    expect(screen.getByText("Relationship is paused (detached)")).toBeInTheDocument();
    expect(screen.getByText("Draft integrity check failed")).toBeInTheDocument();
    await user.type(screen.getByLabelText(/Approval reply/), "Yes, approve and send it.");
    expect(screen.getByRole("button", { name: /Approve & send/ })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Deny…" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Drop…" })).toBeEnabled();
  });

  it("disables stale resolution buttons while the 409 refresh is in flight", async () => {
    let releaseRefetch: (() => void) | null = null;
    installBackend({
      onApprove: () => errorResponse(409, "approval_stale", "Approval changed; refresh the card before approving."),
      onApprovalsGet: (callIndex) => {
        if (callIndex !== 2) return undefined;
        return new Promise<Response>((resolve) => {
          releaseRefetch = () => resolve(jsonResponse(200, { approvals: [makeApproval()] }));
        });
      },
    });
    const user = userEvent.setup();
    renderAppAt("/approvals");
    await screen.findByText(/SENSITIVE_DRAFT_TAIL_98765/);
    await user.type(screen.getByLabelText(/Approval reply/), "Yes, approve and send it.");
    await user.click(screen.getByRole("button", { name: /Approve & send/ }));
    const dialog = await screen.findByRole("alertdialog");
    await user.click(within(dialog).getByRole("button", { name: "Approve & send" }));
    expect(await within(dialog).findByText("This approval changed; refreshed.")).toBeInTheDocument();
    // Refetch is held open: the confirm action is disabled while stale.
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Approve & send" })).toBeDisabled());
    // Close the modal to reach the resolution controls, which must also stay disabled while refetching.
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument());
    expect(screen.getByRole("button", { name: "Deny…" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Drop…" })).toBeDisabled();
    expect(screen.getByRole("button", { name: /Approve & send/ })).toBeDisabled();
    expect(releaseRefetch).not.toBeNull();
    releaseRefetch!();
    await waitFor(() => expect(screen.getByRole("button", { name: "Deny…" })).toBeEnabled());
    expect(screen.getByRole("button", { name: /Approve & send/ })).toBeEnabled();
    expect((screen.getByLabelText(/Approval reply/) as HTMLTextAreaElement).value).toBe("Yes, approve and send it.");
  });

  it("shows delivery failure as draft remains pending, refreshes, and keeps input for retry", async () => {
    const { fetchMock } = installBackend({
      onApprove: () =>
        errorResponse(503, "delivery_failed", "Draft delivery failed; the draft remains pending."),
    });
    const user = userEvent.setup();
    renderAppAt("/approvals");
    await screen.findByText(/SENSITIVE_DRAFT_TAIL_98765/);
    const reply = screen.getByLabelText(/Approval reply/);
    await user.type(reply, "Yes, approve and send it.");
    await user.click(screen.getByRole("button", { name: /Approve & send/ }));
    const dialog = await screen.findByRole("alertdialog");
    await user.click(within(dialog).getByRole("button", { name: "Approve & send" }));
    expect(await within(dialog).findByText("Draft remains pending")).toBeInTheDocument();
    expect(within(dialog).getByText(/The draft remains pending\. Refresh and retry/)).toBeInTheDocument();
    expect(within(dialog).getByText(/delivery_failed/)).toBeInTheDocument();
    expect((reply as HTMLTextAreaElement).value).toBe("Yes, approve and send it.");
    const approvalGets = fetchMock.mock.calls.filter(
      ([path]) => String(path).startsWith("/api/approvals") && !String(path).includes("/approve"),
    );
    await waitFor(() => expect(approvalGets.length).toBeGreaterThanOrEqual(2));
  });

  it("presents inactive and superseded approvals as read-only without resolution actions", async () => {
    installBackend({
      approvals: [
        makeApproval({
          approvalId: "appr_inactive",
          blockedReason: "relationship_inactive",
          draftHash: "sha256:inactive",
        }),
      ],
    });
    renderAppAt("/approvals");
    expect(await screen.findByText("Relationship is inactive")).toBeInTheDocument();
    expect(screen.getByText("Read-only approval record")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Deny…" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Drop…" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Approve & send/ })).not.toBeInTheDocument();
    expect(screen.getByText(/read-only: no delivery or resolution action/)).toBeInTheDocument();
  });
});
