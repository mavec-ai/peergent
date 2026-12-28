import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";
import type { JobView, PeerView } from "@/lib/types";
import { errorResponse, installFakeEventSource, jsonResponse, renderAppAt } from "./helpers";
import { BASE_PEER, installSettingsBackend } from "./webFixtures";

const FIXED_TASK =
  "Draft a concise, helpful reply to the peer's latest message. Do not claim anything is approved. If no useful reply is possible, choose no_reply.";

function makeJob(overrides: Partial<JobView> = {}): JobView {
  return {
    id: "job_1",
    relationshipId: "rel_1",
    peerAgentId: "prg_bob",
    kind: "reply_watch",
    status: "active",
    effectiveStatus: "active",
    task: FIXED_TASK,
    trigger: "new_inbound",
    maxTriggers: 3,
    triggersUsed: 1,
    expiresAtMs: Date.UTC(2026, 11, 29, 9, 0, 0),
    createdAtMs: Date.UTC(2026, 11, 28, 9, 0, 0),
    updatedAtMs: Date.UTC(2026, 11, 28, 9, 0, 0),
    ...overrides,
  };
}

beforeEach(() => {
  installFakeEventSource();
});

describe("Connection Settings — Jobs", () => {
  it("lists jobs with status, trigger budget, expiry, fixed task, ID, and disables creation when broker is off", async () => {
    installSettingsBackend({
      status: { brokerMode: "off" },
      jobs: [
        makeJob(),
        makeJob({
          id: "job_2",
          status: "active",
          effectiveStatus: "expired",
          triggersUsed: 2,
          maxTriggers: 5,
        }),
      ],
    });
    const user = userEvent.setup();
    const writeText = installClipboardSpy();
    renderAppAt("/connections/prg_bob?tab=settings");
    expect(await screen.findByRole("heading", { name: /Ongoing jobs/ })).toBeInTheDocument();
    expect(await screen.findByText("Jobs (2)")).toBeInTheDocument();
    expect(screen.getByText("triggers 1/3")).toBeInTheDocument();
    expect(screen.getByText("triggers 2/5")).toBeInTheDocument();
    // Stored status and computed effectiveStatus are both shown when they differ.
    expect(screen.getAllByText("stored active")).toHaveLength(2);
    expect(screen.getByText("expired")).toBeInTheDocument();
    expect(screen.getAllByText(FIXED_TASK).length).toBeGreaterThan(0);
    expect(screen.getByText(/broker: off/)).toBeInTheDocument();
    expect(screen.getByText("Broker model is not configured")).toBeInTheDocument();
    expect(screen.getByLabelText("Max triggers (1–10)")).toBeDisabled();
    expect(screen.getByLabelText("Expires in hours (1–168)")).toBeDisabled();
    expect(screen.getByRole("button", { name: /Review & create job/ })).toBeDisabled();
    // Only active jobs can be cancelled.
    expect(screen.getAllByRole("button", { name: /Cancel job/ })).toHaveLength(1);
    expect(screen.getAllByText("created 2026-12-28T09:00:00.000Z")).toHaveLength(2);
    expect(screen.getAllByText(/expires 2026-12-29T09:00:00.000Z/).length).toBe(2);
    // Copy job ID copies the raw ID.
    await user.click(screen.getAllByRole("button", { name: "Copy job ID" })[0]);
    expect(writeText).toHaveBeenCalledWith("job_1");
  });

  it("validates bounds, confirms fixed task/trigger, and posts maxTriggers + ttlHours", async () => {
    const requests: { method: string; path: string; body: Record<string, unknown>; csrf: string | null }[] = [];
    const job = makeJob({ id: "job_new", maxTriggers: 4, triggersUsed: 0 });
    installSettingsBackend({
      status: { brokerMode: "on" },
      jobs: [],
      onRequest: (method, path, body, headers) => {
        if (method === "POST" && path === "/api/peers/prg_bob/jobs") {
          requests.push({ method, path, body, csrf: headers.get("X-Peergent-CSRF") });
          return jsonResponse(200, { job });
        }
        return null;
      },
    });
    const user = userEvent.setup();
    installClipboardSpy();
    renderAppAt("/connections/prg_bob?tab=settings");
    await screen.findByText("Jobs (0)");
    const maxInput = screen.getByLabelText("Max triggers (1–10)");
    const ttlInput = screen.getByLabelText("Expires in hours (1–168)");
    const review = screen.getByRole("button", { name: /Review & create job/ });
    expect(review).toBeEnabled();

    // Invalid bounds are rejected client-side without opening a dialog.
    await user.clear(maxInput);
    await user.type(maxInput, "11");
    await user.click(review);
    expect(await screen.findByText(/Max triggers must be a whole number between 1 and 10/)).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();

    await user.clear(maxInput);
    await user.type(maxInput, "4");
    await user.clear(ttlInput);
    await user.type(ttlInput, "169");
    await user.click(review);
    expect(await screen.findByText(/Expiry must be a whole number of hours between 1 and 168/)).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();

    await user.clear(ttlInput);
    await user.type(ttlInput, "12");
    await user.click(review);
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("Create Reply-watch job?")).toBeInTheDocument();
    expect(within(dialog).getByText("reply_watch")).toBeInTheDocument();
    expect(within(dialog).getByText("new_inbound")).toBeInTheDocument();
    expect(within(dialog).getByText("max 4 trigger(s)")).toBeInTheDocument();
    expect(within(dialog).getByText("12 hour(s) (≤ 7 days)")).toBeInTheDocument();
    expect(within(dialog).getByText(FIXED_TASK)).toBeInTheDocument();
    expect(within(dialog).getByText(/No rule is created/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Create job" }));
    await waitFor(() => expect(requests).toHaveLength(1));
    expect(requests[0]).toEqual({
      method: "POST",
      path: "/api/peers/prg_bob/jobs",
      body: { maxTriggers: 4, ttlHours: 12 },
      csrf: "csrf-test",
    });
    expect(await screen.findByText(/Reply-watch job created/)).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("cancels an active job after confirmation and surfaces conflict errors", async () => {
    const requests: { method: string; path: string; body: Record<string, unknown> }[] = [];
    let conflict = true;
    installSettingsBackend({
      status: { brokerMode: "on" },
      jobs: [makeJob()],
      onRequest: (method, path, body) => {
        if (method === "POST" && path === "/api/jobs/job_1/cancel") {
          requests.push({ method, path, body });
          if (conflict) return errorResponse(409, "job_not_active", "Job is no longer active.");
          return jsonResponse(200, { job: makeJob({ status: "cancelled", effectiveStatus: "cancelled" }) });
        }
        return null;
      },
    });
    const user = userEvent.setup();
    renderAppAt("/connections/prg_bob?tab=settings");
    await screen.findByText("Jobs (1)");
    await user.click(screen.getByRole("button", { name: /Cancel job/ }));
    const alert = await screen.findByRole("alertdialog");
    expect(within(alert).getByText("Cancel this Reply-watch job?")).toBeInTheDocument();
    expect(within(alert).getByText(/job_1 · triggers 1\/3/)).toBeInTheDocument();
    await user.click(within(alert).getByRole("button", { name: "Cancel job" }));
    expect(await within(alert).findByText(/Job is no longer active/)).toBeInTheDocument();
    expect(within(alert).getByText(/job_not_active/)).toBeInTheDocument();
    conflict = false;
    await user.click(within(alert).getByRole("button", { name: "Cancel job" }));
    await waitFor(() => expect(requests).toHaveLength(2));
    expect(requests[1].body).toEqual({});
    expect(await screen.findByText("Reply-watch job cancelled.")).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument());
  });

  it("explains that jobs are unavailable in Direct mode", async () => {
    const direct: PeerView = { ...BASE_PEER, mode: "direct", lowerSecurityTier: true };
    installSettingsBackend({
      peer: direct,
      status: { brokerMode: "on" },
      jobs: [],
      rules: { rules: [], proposals: [], suggestions: [], setupSummary: { existingRuleCount: 0, pendingApprovalCount: 0, expiredPendingCount: 0, directModeWarning: false } },
    });
    renderAppAt("/connections/prg_bob?tab=settings");
    await screen.findByRole("heading", { name: /Ongoing jobs/ });
    expect(await screen.findByText("Reply-watch jobs are disabled in Direct mode.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Review & create job/ })).toBeDisabled();
  });
});

function installClipboardSpy() {
  const writeText = vi.fn().mockResolvedValue(undefined);
  Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText } });
  return writeText;
}
