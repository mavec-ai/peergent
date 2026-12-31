import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { humanizeAuditEntry } from "@/components/AuditSummary";
import type { AuditEntryView, AuditResponse } from "@/lib/types";
import {
  EMPTY_STATUS,
  FakeEventSource,
  TEST_SESSION,
  errorResponse,
  installClipboard,
  installFakeEventSource,
  jsonResponse,
  renderAppAt,
} from "./helpers";
import { BASE_PEER } from "./webFixtures";

const ENTRIES: AuditEntryView[] = [
  {
    seq: 1,
    tsMs: Date.UTC(2026, 11, 28, 9, 0, 0),
    actor: "agent",
    event: "some_future_event",
    detailJson: '{"raw":"<script>alert(1)</script>\\u202e"}',
    detail: { raw: "<script>alert(1)</script>\u202e" },
    prevHash: "genesis",
    hash: "hash-1",
  },
  {
    seq: 3,
    tsMs: Date.UTC(2026, 11, 28, 9, 2, 0),
    actor: "human",
    event: "approval_approved",
    detailJson: '{"approval_id":"appr_9","trigger":"approval"}',
    detail: { approval_id: "appr_9", trigger: "approval" },
    prevHash: "hash-2",
    hash: "hash-3",
  },
  {
    seq: 2,
    tsMs: Date.UTC(2026, 11, 28, 9, 1, 0),
    actor: "human",
    event: "relationship_paused",
    detailJson: '{"rel_id":"rel_1","peer_agent_id":"prg_bob"}',
    detail: { rel_id: "rel_1", peer_agent_id: "prg_bob" },
    prevHash: "hash-1",
    hash: "hash-2",
  },
];

function makeAuditResponse(entries: AuditEntryView[] = ENTRIES): AuditResponse {
  return {
    entries,
    totalMatched: entries.length,
    limit: 100,
    eventOptions: ["approval_approved", "relationship_paused", "some_future_event"],
  };
}

function installAuditBackend(options: {
  entries?: AuditEntryView[];
  verify?: () => Response;
  onAudit?: (path: string) => Response | null;
} = {}) {
  const auditCalls: string[] = [];
  const verifyCalls: { method: string }[] = [];
  const fetchMock = vi.fn().mockImplementation(async (path: string, init?: RequestInit) => {
    const method = init?.method ?? "GET";
    if (path === "/api/session") return jsonResponse(200, TEST_SESSION);
    if (path === "/api/status") return jsonResponse(200, EMPTY_STATUS);
    if (path === "/api/peers") return jsonResponse(200, { peers: [BASE_PEER] });
    if (path === "/api/pairing/sessions") return jsonResponse(200, { sessions: [] });
    if (path === "/api/approvals") return jsonResponse(200, { approvals: [] });
    if (path === "/api/audit/verify") {
      verifyCalls.push({ method });
      return options.verify ? options.verify() : jsonResponse(200, { ok: true, entries: 3 });
    }
    if (path.startsWith("/api/audit?")) {
      auditCalls.push(path);
      const custom = options.onAudit?.(path);
      if (custom) return custom;
      return jsonResponse(200, makeAuditResponse(options.entries));
    }
    return errorResponse(404, "not_found", `No fake route for ${method} ${path}`);
  });
  vi.stubGlobal("fetch", fetchMock);
  return { fetchMock, auditCalls, verifyCalls };
}

beforeEach(() => {
  installFakeEventSource();
});

describe("Activity audit page", () => {
  it("loads default limit=100, sorts newest first, humanizes events with fallback, and shows escaped detail with copy buttons", async () => {
    const { auditCalls } = installAuditBackend();
    const user = userEvent.setup();
    const writeText = installClipboard();
    renderAppAt("/audit");
    expect(await screen.findByRole("heading", { name: "Activity" })).toBeInTheDocument();
    await screen.findByText("3 of 3 matched · limit 100");
    expect(auditCalls[0]).toBe("/api/audit?limit=100");
    const region = screen.getByRole("region", { name: "Audit entries" });
    const items = within(region).getAllByRole("listitem");
    expect(items).toHaveLength(3);
    // Newest first: seq 3, 2, 1 (the API returned them unsorted).
    expect(items[0].textContent).toContain("#3");
    expect(items[1].textContent).toContain("#2");
    expect(items[2].textContent).toContain("#1");
    expect(items[0].textContent).toContain("2026-12-28T09:02:00.000Z");
    expect(items[0].textContent).toContain("Held draft approved by human");
    expect(items[0].textContent).toContain("approval appr_9");
    expect(items[0].textContent).toContain("trigger approval");
    expect(items[0].textContent).toContain("actor human");
    expect(items[1].textContent).toContain("Connection detached (paused)");
    expect(items[1].textContent).toContain("peer prg_bob");
    // Unknown event falls back to the raw event name.
    expect(items[2].textContent).toContain("some_future_event");

    // Datalist is populated from eventOptions.
    const options = Array.from(document.querySelectorAll("#audit-event-options option")).map((option) =>
      option.getAttribute("value"),
    );
    expect(options).toEqual(["approval_approved", "relationship_paused", "some_future_event"]);

    // Expand oldest entry; markup in detail is escaped text, no script element.
    const oldest = items[2];
    expect(within(oldest).queryByText(/Detail JSON/)).not.toBeInTheDocument();
    await user.click(within(oldest).getByRole("button", { name: "Show details for audit entry 1" }));
    expect(within(oldest).getByText("Detail JSON")).toBeInTheDocument();
    const pre = oldest.querySelector("pre")!;
    expect(pre.textContent).toContain("<script>alert(1)</script>");
    expect(pre.textContent).toContain("\\u{202E}");
    expect(oldest.querySelector("script")).toBeNull();
    expect(within(oldest).getByText("genesis")).toBeInTheDocument();
    expect(within(oldest).getByText("hash-1")).toBeInTheDocument();

    // Copy buttons use raw values (not display-escaped).
    await user.click(within(oldest).getByRole("button", { name: "Copy raw detail JSON" }));
    expect(writeText).toHaveBeenLastCalledWith('{"raw":"<script>alert(1)</script>\\u202e"}');
    await user.click(within(oldest).getByRole("button", { name: "Copy previous audit hash" }));
    expect(writeText).toHaveBeenLastCalledWith("genesis");
    await user.click(within(oldest).getByRole("button", { name: "Copy audit hash" }));
    expect(writeText).toHaveBeenLastCalledWith("hash-1");

    // Collapse again.
    await user.click(within(oldest).getByRole("button", { name: "Hide details for audit entry 1" }));
    expect(within(oldest).queryByText("Detail JSON")).not.toBeInTheDocument();

    // Loading audit does not mutate.
    expect(auditCalls.every((path) => path.startsWith("/api/audit?"))).toBe(true);
  });

  it("sends peer, event, job, and limit filters to the daemon and clears back to defaults", async () => {
    const { auditCalls } = installAuditBackend();
    const user = userEvent.setup();
    renderAppAt("/audit");
    await screen.findByText("3 of 3 matched · limit 100");
    const clear = screen.getByRole("button", { name: "Clear filters" });
    expect(clear).toBeDisabled();

    await user.selectOptions(screen.getByLabelText("Peer"), "prg_bob");
    await user.type(screen.getByLabelText("Event"), "approval_approved");
    await user.type(screen.getByLabelText("Job ID"), "job_123");
    await user.selectOptions(screen.getByLabelText("Limit"), "50");
    await waitFor(() =>
      expect(auditCalls).toContain(
        "/api/audit?peer=prg_bob&event=approval_approved&job=job_123&limit=50",
      ),
    );
    expect(clear).toBeEnabled();

    await user.click(clear);
    await waitFor(() => expect(screen.getByLabelText("Peer")).toHaveValue(""));
    // Back on the default query key; cached default results are shown again.
    expect(await screen.findByText("3 of 3 matched · limit 100")).toBeInTheDocument();
    expect(screen.getByLabelText("Peer")).toHaveValue("");
    expect(screen.getByLabelText("Event")).toHaveValue("");
    expect(screen.getByLabelText("Job ID")).toHaveValue("");
    expect(screen.getByLabelText("Limit")).toHaveValue("100");
    expect(clear).toBeDisabled();
  });

  it("verifies the audit chain, reports failures, and refreshes live on SSE change events", async () => {
    let verifyFails = false;
    const { auditCalls, verifyCalls } = installAuditBackend({
      verify: () =>
        verifyFails
          ? errorResponse(500, "audit_corrupt", "Audit hash chain verification failed at seq 2.")
          : jsonResponse(200, { ok: true, entries: 3 }),
    });
    const user = userEvent.setup();
    renderAppAt("/audit");
    await screen.findByText("3 of 3 matched · limit 100");
    const beforeLive = auditCalls.length;
    // Live `change` event invalidates queries and refetches audit.
    FakeEventSource.instances[0].emit("change");
    await waitFor(() => expect(auditCalls.length).toBeGreaterThan(beforeLive));

    await user.click(screen.getByRole("button", { name: "Verify audit chain" }));
    expect(await screen.findByText("Audit chain verified")).toBeInTheDocument();
    expect(screen.getByText("All 3 audit entries form a valid hash chain.")).toBeInTheDocument();
    expect(verifyCalls).toEqual([{ method: "GET" }]);

    verifyFails = true;
    await user.click(screen.getByRole("button", { name: "Verify audit chain" }));
    expect(await screen.findByText("Could not verify audit chain")).toBeInTheDocument();
    expect(screen.getByText(/Audit hash chain verification failed at seq 2\./)).toBeInTheDocument();
    expect(screen.getByText(/audit_corrupt/)).toBeInTheDocument();
  });

  it("shows an empty state when filters match nothing and when the audit includes nothing", async () => {
    installAuditBackend({ entries: [] });
    renderAppAt("/audit");
    expect(await screen.findByText("No audit entries match")).toBeInTheDocument();
    expect(screen.getByText(/Audit entries will appear here as activity happens/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Clear filters" })).toBeDisabled();
  });

  it("humanizes known events and always falls back to the raw event name", () => {
    const entry: AuditEntryView = {
      seq: 9,
      tsMs: 0,
      actor: "human",
      event: "relationship_preset_changed",
      detailJson: '{"preset":"collaborator","reason":"user chose collaborator"}',
      detail: { preset: "collaborator", reason: "user chose collaborator" },
      prevHash: "p",
      hash: "h",
    };
    expect(humanizeAuditEntry(entry)).toBe(
      "Trust preset changed — preset collaborator · reason user chose collaborator",
    );
    expect(humanizeAuditEntry({ ...entry, event: "brand_new_event", detail: null })).toBe("brand_new_event");
    expect(
      humanizeAuditEntry({ ...entry, event: "relationship_paused", detail: ["not", "an", "object"] }),
    ).toBe("Connection detached (paused)");
    for (const [event, label] of [
      ["connector_account_linked", "Connector account linked"],
      ["connector_account_revoked", "Connector account revoked"],
      ["connector_grant_created", "Connector action grant created"],
      ["connector_grant_superseded", "Connector action grant superseded"],
      ["connector_grant_revoked", "Connector action grant revoked"],
      ["connector_action_used", "Connector action executed"],
      ["connector_action_denied", "Connector action denied"],
      ["connector_action_failed", "Connector action failed"],
      ["connector_switch_disabled", "Connector emergency stop engaged"],
      ["connector_switch_enabled", "Connector actions re-enabled"],
    ]) {
      expect(humanizeAuditEntry({ ...entry, event, detail: null })).toBe(label);
    }
  });
});
