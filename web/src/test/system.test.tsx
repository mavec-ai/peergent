import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { DoctorView } from "@/lib/types";
import {
  EMPTY_STATUS,
  TEST_SESSION,
  errorResponse,
  installClipboard,
  installFakeEventSource,
  jsonResponse,
  renderAppAt,
} from "./helpers";

function makeDoctor(overrides: Partial<DoctorView> = {}): DoctorView {
  return {
    status: {
      ...EMPTY_STATUS,
      keyGeneration: 2,
      deviceName: "Alice laptop",
      deviceId: "dev_42",
      devicesActive: 2,
      keystoreVersion: 3,
      pqKeyOrigin: "fresh",
      rootPqOrigin: "fresh",
      reviewMode: "reviewer",
      brokerMode: "on",
      connectorMode: "vault_worker",
      connectorEnabled: true,
      connectorSwitchState: "enabled",
      connectorGrantsActive: 1,
      acpMode: "off",
      postboxMode: "on",
      postboxOutbox: { pending: 1, deposited: 2, withdrawPending: 3 },
      peerCount: 2,
      activePeerCount: 1,
      pendingApprovals: 4,
      stalePendingApprovals: 1,
      pendingProposals: 2,
      activeJobs: 5,
      inboundListeners: [
        {
          listenerId: "listener_1",
          peerAgentId: "prg_bob",
          relationshipId: "rel_1",
          endpoints: [{ type: "tcp", addr: "127.0.0.1:7001" }],
        },
      ],
    },
    audit: { ok: true, entries: 12, error: null },
    keystoreExists: true,
    connectors: {
      mode: "vault_worker",
      connectorEnabled: true,
      switchState: "enabled",
      connectorConfigured: true,
      vaultPresent: true,
      vaultPermissionsOk: true,
      passphrasePresent: true,
      passphrasePermissionsOk: true,
      catalogState: "ok",
      catalogAccounts: 1,
      grantsActive: 1,
    },
    checks: [
      { id: "keystore", label: "Keystore readable", status: "ok", detail: "Keystore v3 opened." },
      {
        id: "broker",
        label: "Broker model",
        status: "warn",
        detail: "Broker configured for drafts only.\u202e <script>alert(1)</script>",
      },
      { id: "postbox", label: "Postbox", status: "ok", detail: "Postbox on." },
    ],
    warnings: ["Legacy v2 peer present.", "Legacy peer \u202E name present."],
    ...overrides,
  };
}

function installSystemBackend(options: {
  doctors?: (() => Response)[];
  verify?: () => Response;
  status?: () => Response;
} = {}) {
  const doctorCalls: string[] = [];
  const verifyCalls: { method: string }[] = [];
  let doctorIndex = 0;
  const fetchMock = vi.fn().mockImplementation(async (path: string, init?: RequestInit) => {
    const method = init?.method ?? "GET";
    if (path === "/api/session") return jsonResponse(200, TEST_SESSION);
    if (path === "/api/status") return options.status ? options.status() : jsonResponse(200, EMPTY_STATUS);
    if (path === "/api/peers") return jsonResponse(200, { peers: [] });
    if (path === "/api/pairing/sessions") return jsonResponse(200, { sessions: [] });
    if (path === "/api/approvals") return jsonResponse(200, { approvals: [] });
    if (path === "/api/doctor") {
      doctorCalls.push(path);
      const handlers = options.doctors ?? [() => jsonResponse(200, makeDoctor())];
      const handler = handlers[Math.min(doctorIndex, handlers.length - 1)];
      doctorIndex += 1;
      return handler();
    }
    if (path === "/api/audit/verify") {
      verifyCalls.push({ method });
      return options.verify ? options.verify() : jsonResponse(200, { ok: true, entries: 12 });
    }
    return errorResponse(404, "not_found", `No fake route for ${method} ${path}`);
  });
  vi.stubGlobal("fetch", fetchMock);
  return { fetchMock, doctorCalls, verifyCalls };
}

beforeEach(() => {
  installFakeEventSource();
});

describe("System page", () => {
  it("renders identity, runtime modes, counts, listeners, doctor checks, warnings, and verify/refresh actions", async () => {
    const { fetchMock, doctorCalls, verifyCalls } = installSystemBackend();
    const user = userEvent.setup();
    const writeText = installClipboard();
    renderAppAt("/system");
    expect(await screen.findByRole("heading", { name: "System" })).toBeInTheDocument();
    expect(await screen.findByRole("heading", { name: "Identity" })).toBeInTheDocument();
    expect(screen.getByText("Identity and key operations are CLI-only")).toBeInTheDocument();
    expect(screen.getAllByText("Alice").length).toBeGreaterThan(0);
    expect(screen.getAllByText("prg_alice").length).toBeGreaterThan(0);
    expect(screen.getByText("Alice laptop")).toBeInTheDocument();
    expect(screen.getByText("dev_42")).toBeInTheDocument();
    expect(screen.getByText(/· 2 active device\(s\)/)).toBeInTheDocument();
    expect(screen.getByText("Peergent 0.1.0-alpha.2 · protocol v3")).toBeInTheDocument();
    expect(screen.getByText("Current")).toBeInTheDocument();

    // Runtime modes and explanations.
    expect(screen.getByRole("heading", { name: "Runtime modes" })).toBeInTheDocument();
    expect(screen.getByText("Outbound policy")).toBeInTheDocument();
    expect(screen.getByText("quick_replies_only")).toBeInTheDocument();
    expect(screen.getByText(/Free-text drafts always wait for your explicit approval/)).toBeInTheDocument();
    expect(screen.getByText("free text:")).toBeInTheDocument();
    expect(screen.getAllByText("hold_for_human_approval").length).toBe(2);
    expect(screen.getByText("auto_send_if_unflagged")).toBeInTheDocument();
    expect(screen.getByText("forbidden")).toBeInTheDocument();
    expect(screen.getByText(/Active quick replies:/)).toBeInTheDocument();
    expect(screen.getByText("reviewer")).toBeInTheDocument();
    expect(screen.getByText(/Reviewer triage configured \(tightening only\)/)).toBeInTheDocument();
    expect(screen.queryByText("Direct peers")).not.toBeInTheDocument();
    expect(screen.queryByText(/Direct mode/)).not.toBeInTheDocument();
    expect(screen.getByText(/outbox pending 1 · deposited 2 · withdraw pending 3/)).toBeInTheDocument();

    // Counts and inbound listener.
    expect(screen.getByText("Peers")).toBeInTheDocument();
    expect(screen.getByText("1 active")).toBeInTheDocument();
    expect(screen.getByText("4", { selector: ".tabular" })).toBeInTheDocument();
    expect(screen.getByText("1 stale")).toBeInTheDocument();
    expect(screen.getByText("Inbound listeners (1)")).toBeInTheDocument();
    expect(screen.getByText("Listening")).toBeInTheDocument();
    expect(screen.getByText("tcp://127.0.0.1:7001")).toBeInTheDocument();

    // Doctor checks with status badges and escaped detail.
    expect(screen.getByRole("heading", { name: "Doctor checks" })).toBeInTheDocument();
    expect(screen.getByText("Keystore readable")).toBeInTheDocument();
    expect(screen.getAllByText("Broker model").length).toBeGreaterThan(0);
    expect(screen.getByText("Connector vault")).toBeInTheDocument();
    expect(screen.getByText("Vault worker")).toBeInTheDocument();
    expect(screen.getByText(/active grants 1/)).toBeInTheDocument();
    expect(screen.getByText(/Connector vault vault_worker/)).toBeInTheDocument();
    const brokerDetail = screen.getByText(/Broker configured for drafts only/);
    expect(brokerDetail.textContent).toContain("\\u{202E} <script>alert(1)</script>");
    expect(document.querySelector("script")).toBeNull();
    expect(screen.getAllByText("ok").length).toBeGreaterThan(0);
    expect(screen.getByText("warn")).toBeInTheDocument();
    expect(screen.getByText("Warnings (2)")).toBeInTheDocument();
    expect(screen.getByText("Legacy v2 peer present.")).toBeInTheDocument();
    expect(screen.getByText(/Legacy peer \\u\{202E\} name present\./)).toBeInTheDocument();
    expect(screen.getByText(/12 entries/)).toBeInTheDocument();

    // Copy agent ID copies raw value.
    await user.click(screen.getByRole("button", { name: "Copy local agent ID" }));
    expect(writeText).toHaveBeenCalledWith("prg_alice");

    // Verify audit chain (GET only).
    await user.click(screen.getByRole("button", { name: "Verify audit chain" }));
    expect(await screen.findByText("Audit chain verified")).toBeInTheDocument();
    expect(screen.getByText("All 12 audit entries form a valid hash chain.")).toBeInTheDocument();
    expect(verifyCalls).toEqual([{ method: "GET" }]);

    // Refresh re-fetches doctor.
    expect(doctorCalls).toHaveLength(1);
    await user.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => expect(doctorCalls).toHaveLength(2));

    // No request mutated the daemon.
    expect(
      fetchMock.mock.calls.every(([, init]) => ((init as RequestInit | undefined)?.method ?? "GET") === "GET"),
    ).toBe(true);
  });

  it("shows doctor error with retry, handles no listeners/warnings, and surfaces verify failures", async () => {
    const loadedDoctor = () =>
      jsonResponse(
        200,
        makeDoctor({
          status: { ...makeDoctor().status, inboundListeners: [], reviewMode: "strict" },
          checks: [],
          warnings: [],
          keystoreExists: false,
          connectors: {
            mode: "off",
            connectorEnabled: false,
            switchState: "uninitialized",
            connectorConfigured: false,
            vaultPresent: false,
            vaultPermissionsOk: false,
            passphrasePresent: false,
            passphrasePermissionsOk: false,
            catalogState: "missing",
            catalogAccounts: 0,
            grantsActive: 0,
          },
          audit: { ok: false, entries: null, error: "chain file missing" },
        }),
      );
    const { doctorCalls } = installSystemBackend({
      // Initial load retries once on 5xx (2 failures), explicit Retry succeeds,
      // then a later Refresh retries once and surfaces the inline refresh error.
      doctors: [
        () => errorResponse(500, "doctor_failed", "Keystore unavailable."),
        () => errorResponse(500, "doctor_failed", "Keystore unavailable."),
        loadedDoctor,
        () => errorResponse(503, "doctor_failed", "Still unavailable."),
        () => errorResponse(503, "doctor_failed", "Still unavailable."),
      ],
      verify: () => errorResponse(500, "audit_corrupt", "Audit hash chain broken."),
    });
    const user = userEvent.setup();
    renderAppAt("/system");
    expect(await screen.findByText("Could not load system status")).toBeInTheDocument();
    expect(screen.getByText(/Keystore unavailable/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Retry" }));
    expect(
      await screen.findByText(/No reviewer configured: free-text drafts are always held for human approval/),
    ).toBeInTheDocument();
    expect(screen.getByText(/No inbound listeners are active in this web process/)).toBeInTheDocument();
    expect(screen.getByText("No doctor checks were reported.")).toBeInTheDocument();
    expect(screen.getByText("No warnings reported.")).toBeInTheDocument();
    expect(screen.getByText("failed")).toBeInTheDocument();
    expect(screen.getByText(/chain file missing/)).toBeInTheDocument();

    // Verify failure surfaces as an alert notice.
    await user.click(screen.getByRole("button", { name: "Verify audit chain" }));
    expect(await screen.findByText("Could not verify audit chain")).toBeInTheDocument();
    expect(screen.getByText(/Audit hash chain broken\./)).toBeInTheDocument();
    expect(screen.getByText(/audit_corrupt/)).toBeInTheDocument();
    expect(doctorCalls).toHaveLength(3);

    // Refresh failure keeps the previously loaded view and shows an inline error notice.
    await user.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByText("Refresh failed; showing last known status")).toBeInTheDocument();
    expect(doctorCalls).toHaveLength(5);
    expect(screen.getByText(/Still unavailable/)).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Identity" })).toBeInTheDocument();
  });

  it("renders the emergency-stop badge and switch state read-only", async () => {
    installSystemBackend({
      doctors: [
        () =>
          jsonResponse(
            200,
            makeDoctor({
              status: {
                ...makeDoctor().status,
                connectorMode: "disabled",
                connectorEnabled: false,
                connectorSwitchState: "disabled",
                connectorGrantsActive: 0,
              },
            }),
          ),
      ],
    });
    renderAppAt("/system");
    expect(await screen.findByRole("heading", { name: "System" })).toBeInTheDocument();
    expect(await screen.findByText("Stopped")).toBeInTheDocument();
    expect(screen.getByText(/switch disabled · enabled no/)).toBeInTheDocument();
  });

});
