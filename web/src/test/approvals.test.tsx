import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { ApprovalView } from "@/lib/types";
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
    trigger: "human_approval_required",
    reason: "Human approval required.",
    status: "pending",
    createdAtMs: Date.UTC(2026, 11, 28, 9, 0, 0),
    resolvedAtMs: null,
    integrityOk: true,
    blockedReason: null,
    quickReplyProvenance: null,
    ...overrides,
  };
}

interface BackendOptions {
  approvals?: ApprovalView[];
  onApprove?: (body: Record<string, unknown>, approval: ApprovalView) => Response;
  onTerminal?: (decision: string, body: Record<string, unknown>, approval: ApprovalView) => Response;
  onApprovalsGet?: (callIndex: number) => Promise<Response> | Response | undefined;
}

function installBackend(options: BackendOptions = {}) {
  let approvals = [...(options.approvals ?? [makeApproval()])];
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
    const action = path.match(/^\/api\/approvals\/([^/]+)\/(approve|deny|drop)$/);
    if (action && method === "POST") {
      const id = decodeURIComponent(action[1]);
      const decision = action[2];
      const approval = approvals.find((entry) => entry.approvalId === id);
      if (!approval) return errorResponse(404, "approval_not_found", "Approval not found.");
      if (decision === "approve") {
        const response = options.onApprove
          ? options.onApprove(body, approval)
          : jsonResponse(200, { outcome: { status: "sent", messageId: "msg_sent_1" } });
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
          trigger: "flagged_inbound",
        }),
      ],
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
    expect(screen.getByText("human_approval_required")).toBeInTheDocument();
    expect(screen.getByText("Human approval required.")).toBeInTheDocument();
    expect(screen.getByText("PENDING")).toBeInTheDocument();
    expect(screen.getByText("Pending queue")).toBeInTheDocument();
    expect(screen.getByText(/oldest first · 2/)).toBeInTheDocument();
    // No citation or reply-text controls anywhere in the human approval UI.
    expect(screen.queryByRole("tab", { name: "Cite a message" })).not.toBeInTheDocument();
    expect(screen.queryByRole("tab", { name: "Write approval reply" })).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/Approval reply/)).not.toBeInTheDocument();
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
    expect(fetchMock.mock.calls.some(([path]) => String(path).includes("/user-messages"))).toBe(false);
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

  it("approves the exact displayed draft through one confirmation dialog and sends only expectedDraftHash", async () => {
    const recorded: Record<string, unknown>[] = [];
    const { fetchMock } = installBackend({
      onApprove: (body) => {
        recorded.push(body);
        return jsonResponse(200, { outcome: { status: "sent", messageId: "msg_sent_1" } });
      },
    });
    const user = userEvent.setup();
    renderAppAt("/approvals");
    await screen.findByText(/SENSITIVE_DRAFT_TAIL_98765/);
    const approveButton = screen.getByRole("button", { name: /Approve & send/ });
    expect(approveButton).toBeEnabled();
    await user.click(approveButton);
    const dialog = await screen.findByRole("alertdialog");
    expect(within(dialog).getByText("Approve and deliver this exact draft?")).toBeInTheDocument();
    expect(within(dialog).getByText("sha256:11112222333344445555666677778888")).toBeInTheDocument();
    expect(within(dialog).getByText(/SENSITIVE_DRAFT_TAIL_98765/).textContent).toBe(LONG_DRAFT);
    expect(within(dialog).queryByText(/citation/i)).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Approve & send" }));
    await waitFor(() => expect(recorded).toHaveLength(1));
    expect(recorded[0]).toEqual({
      expectedDraftHash: "sha256:11112222333344445555666677778888",
    });
    expect(Object.keys(recorded[0]).sort()).toEqual(["expectedDraftHash"]);
    expect(recorded[0]).not.toHaveProperty("replyText");
    expect(recorded[0]).not.toHaveProperty("citationIds");
    expect(fetchMock.mock.calls.filter(([path]) => String(path).endsWith("/approve"))).toHaveLength(1);
    expect(await screen.findByText("Draft sent.")).toBeInTheDocument();
  });

  it("sends optional reason with expectedDraftHash after trimming", async () => {
    const recorded: Record<string, unknown>[] = [];
    installBackend({
      onApprove: (body) => {
        recorded.push(body);
        return jsonResponse(200, { outcome: { status: "queued", messageId: "msg_queued_1", expiresAtMs: 1 } });
      },
    });
    const user = userEvent.setup();
    renderAppAt("/approvals");
    await screen.findByText(/SENSITIVE_DRAFT_TAIL_98765/);
    await user.click(screen.getByRole("button", { name: /Approve & send/ }));
    const dialog = await screen.findByRole("alertdialog");
    await user.type(within(dialog).getByLabelText(/Approval reason/), "  Approved for launch  ");
    await user.click(within(dialog).getByRole("button", { name: "Approve & send" }));
    await waitFor(() => expect(recorded).toHaveLength(1));
    expect(recorded[0]).toEqual({
      expectedDraftHash: "sha256:11112222333344445555666677778888",
      reason: "Approved for launch",
    });
    expect(recorded[0]).not.toHaveProperty("replyText");
    expect(recorded[0]).not.toHaveProperty("citationIds");
    expect(await screen.findByText("Draft queued in Postbox.")).toBeInTheDocument();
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

  it("handles stale approval 409, refetches, preserves optional reason, and retries cleanly", async () => {
    let attempts = 0;
    const recorded: Record<string, unknown>[] = [];
    const { fetchMock } = installBackend({
      onApprove: (body) => {
        attempts += 1;
        recorded.push(body);
        if (attempts === 1) {
          return errorResponse(409, "approval_stale", "Approval changed; refresh the card before approving.");
        }
        if (attempts === 2) {
          return errorResponse(422, "invalid_request", "Request rejected.");
        }
        return jsonResponse(200, { outcome: { status: "sent", messageId: "msg_sent_1" } });
      },
    });
    const user = userEvent.setup();
    renderAppAt("/approvals");
    await screen.findByText(/SENSITIVE_DRAFT_TAIL_98765/);
    await user.click(screen.getByRole("button", { name: /Approve & send/ }));
    let dialog = await screen.findByRole("alertdialog");
    const reason = within(dialog).getByLabelText(/Approval reason/);
    await user.type(reason, "Approved after review");
    await user.click(within(dialog).getByRole("button", { name: "Approve & send" }));
    expect(await within(dialog).findByText("This approval changed; refreshed.")).toBeInTheDocument();
    expect(within(dialog).getByText(/approval_stale/)).toBeInTheDocument();
    expect((reason as HTMLTextAreaElement).value).toBe("Approved after review");
    // Conflict triggered a refetch of the approvals query.
    const approvalGetsAfter = fetchMock.mock.calls.filter(
      ([path]) => String(path).startsWith("/api/approvals") && !String(path).includes("/approve"),
    );
    await waitFor(() => expect(approvalGetsAfter.length).toBeGreaterThanOrEqual(2));
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument());

    // Reopen: non-conflict server rejection surfaces inline and keeps the optional reason.
    await user.click(screen.getByRole("button", { name: /Approve & send/ }));
    dialog = await screen.findByRole("alertdialog");
    expect((within(dialog).getByLabelText(/Approval reason/) as HTMLTextAreaElement).value).toBe(
      "Approved after review",
    );
    await user.click(within(dialog).getByRole("button", { name: "Approve & send" }));
    expect(await within(dialog).findByText("Approval was not sent")).toBeInTheDocument();
    expect(within(dialog).getByText(/invalid_request/)).toBeInTheDocument();
    expect((within(dialog).getByLabelText(/Approval reason/) as HTMLTextAreaElement).value).toBe(
      "Approved after review",
    );
    // Third attempt succeeds with only expectedDraftHash + reason.
    await user.click(within(dialog).getByRole("button", { name: "Approve & send" }));
    await waitFor(() => expect(attempts).toBe(3));
    expect(recorded).toHaveLength(3);
    for (const body of recorded) {
      expect(body).toEqual({
        expectedDraftHash: "sha256:11112222333344445555666677778888",
        reason: "Approved after review",
      });
      expect(body).not.toHaveProperty("replyText");
      expect(body).not.toHaveProperty("citationIds");
    }
    expect(await screen.findByText("Draft sent.")).toBeInTheDocument();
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
    renderAppAt("/approvals");
    await screen.findByText(/SENSITIVE_DRAFT_TAIL_98765/);
    expect(screen.getByText("Relationship is paused (detached)")).toBeInTheDocument();
    expect(screen.getByText("Draft integrity check failed")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Approve & send/ })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Deny…" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Drop…" })).toBeEnabled();
    expect(screen.queryByLabelText(/Approval reply/)).not.toBeInTheDocument();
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
    await user.click(screen.getByRole("button", { name: /Approve & send/ }));
    const dialog = await screen.findByRole("alertdialog");
    await user.type(within(dialog).getByLabelText(/Approval reason/), "Retry note");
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
    await user.click(screen.getByRole("button", { name: /Approve & send/ }));
    const reopened = await screen.findByRole("alertdialog");
    expect((within(reopened).getByLabelText(/Approval reason/) as HTMLTextAreaElement).value).toBe("Retry note");
  });

  it("shows delivery failure as draft remains pending, refreshes, and keeps the reason for retry", async () => {
    const { fetchMock } = installBackend({
      onApprove: () =>
        errorResponse(503, "delivery_failed", "Draft delivery failed; the draft remains pending."),
    });
    const user = userEvent.setup();
    renderAppAt("/approvals");
    await screen.findByText(/SENSITIVE_DRAFT_TAIL_98765/);
    await user.click(screen.getByRole("button", { name: /Approve & send/ }));
    const dialog = await screen.findByRole("alertdialog");
    const reason = within(dialog).getByLabelText(/Approval reason/);
    await user.type(reason, "Send once reachable");
    await user.click(within(dialog).getByRole("button", { name: "Approve & send" }));
    expect(await within(dialog).findByText("Draft remains pending")).toBeInTheDocument();
    expect(within(dialog).getByText(/The draft remains pending\. Refresh and retry/)).toBeInTheDocument();
    expect(within(dialog).getByText(/delivery_failed/)).toBeInTheDocument();
    expect((reason as HTMLTextAreaElement).value).toBe("Send once reachable");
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

  it("shows quick-reply provenance and a warning when the source template is revoked", async () => {
    installBackend({
      approvals: [
        makeApproval({
          approvalId: "appr_template",
          trigger: "flagged_inbound",
          draftHash: "sha256:template",
          quickReplyProvenance: {
            choiceId: "tpl_0123456789abcdef0123456789abcdef",
            templateHash: "sha256:prov",
            templateStatus: "revoked",
          },
        }),
      ],
    });
    renderAppAt("/approvals");
    expect(await screen.findByText("Quick-reply provenance")).toBeInTheDocument();
    expect(screen.getByText("tpl_0123456789abcdef0123456789abcdef")).toBeInTheDocument();
    expect(screen.getByText(/template hash sha256:prov/)).toBeInTheDocument();
    expect(screen.getByText("Source quick reply is no longer active")).toBeInTheDocument();
    expect(screen.getByText(/held draft is not dropped/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Approve & send/ })).toBeEnabled();
  });

  it("displays tainted_context and rule_of_two closed trigger codes consistently", async () => {
    for (const trigger of ["tainted_context", "rule_of_two"]) {
      installBackend({
        approvals: [
          makeApproval({
            approvalId: `appr_${trigger}`,
            trigger,
            reason:
              trigger === "rule_of_two"
                ? "A sensitive calendar read occurred in this conversation turn; human approval required before sending."
                : "Conversation is tainted until a human resets the flagged-inbound hold; human approval required.",
          }),
        ],
      });
      const view = renderAppAt("/approvals");
      expect(await screen.findAllByText(trigger)).not.toHaveLength(0);
      expect(screen.getByRole("button", { name: /Approve & send/ })).toBeEnabled();
      view.unmount();
    }
  });
});
