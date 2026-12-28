import { screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  EMPTY_STATUS,
  TEST_SESSION,
  errorResponse,
  installFakeEventSource,
  jsonResponse,
  renderAppAt,
} from "./helpers";

const PEERS = [
  {
    agentId: "prg_bob",
    displayName: "Bob",
    relationshipId: "rel_1",
    state: "active",
    preset: "collaborator",
    mode: "mediated",
    lowerSecurityTier: false,
    keyState: "v3",
    legacyV2: false,
    peerKeyGeneration: 1,
    mlDsaFingerprint: "sha256:bob",
    endpoints: [{ type: "tcp", addr: "127.0.0.1:7001" }],
    spaceOnly: false,
    generation: 1,
    revision: 4,
    startedAtMs: 100,
    createdAtMs: 100,
    updatedAtMs: Date.now() - 60_000,
    canDetach: true,
    canResume: false,
    canRevoke: true,
    pendingApprovals: 2,
    activeJobCount: 1,
    inboundListenerActive: true,
  },
  {
    agentId: "prg_carol",
    displayName: "Carol",
    relationshipId: "rel_2",
    state: "paused",
    preset: "restricted",
    mode: "direct",
    lowerSecurityTier: true,
    keyState: "v3",
    legacyV2: false,
    peerKeyGeneration: 0,
    mlDsaFingerprint: "sha256:carol",
    endpoints: [{ type: "tcp", addr: "127.0.0.1:7002" }],
    spaceOnly: false,
    generation: 1,
    revision: 5,
    startedAtMs: 100,
    createdAtMs: 100,
    updatedAtMs: Date.now() - 120_000,
    canDetach: false,
    canResume: true,
    canRevoke: true,
    pendingApprovals: 0,
    activeJobCount: 0,
    inboundListenerActive: false,
  },
  {
    agentId: "prg_dave",
    displayName: "Dave",
    relationshipId: "rel_3",
    state: "revoked",
    preset: "restricted",
    mode: "mediated",
    lowerSecurityTier: false,
    keyState: "v3",
    legacyV2: true,
    peerKeyGeneration: 0,
    mlDsaFingerprint: "sha256:dave",
    endpoints: [],
    spaceOnly: false,
    generation: 1,
    revision: 5,
    startedAtMs: 100,
    createdAtMs: 100,
    updatedAtMs: Date.now() - 240_000,
    canDetach: false,
    canResume: false,
    canRevoke: false,
    pendingApprovals: 0,
    activeJobCount: 0,
    inboundListenerActive: false,
  },
];

beforeEach(() => {
  installFakeEventSource();
});

describe("Connections page", () => {
  it("renders summary, live and detached sections, badges, and empty listener warning", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation((path: string) => {
        if (path === "/api/session") return Promise.resolve(jsonResponse(200, TEST_SESSION));
        if (path === "/api/status") {
          return Promise.resolve(
            jsonResponse(200, {
              ...EMPTY_STATUS,
              peerCount: 3,
              activePeerCount: 1,
              directPeers: 1,
              pendingApprovals: 2,
              inboundListeners: [
                {
                  listenerId: "l1",
                  peerAgentId: "prg_bob",
                  relationshipId: "rel_1",
                  endpoints: [{ type: "tcp", addr: "127.0.0.1:7001" }],
                },
              ],
            }),
          );
        }
        if (path === "/api/peers") return Promise.resolve(jsonResponse(200, { peers: PEERS }));
        return Promise.resolve(errorResponse(404, "not_found", "no"));
      }),
    );
    renderAppAt("/");
    await waitFor(() => expect(screen.getByRole("heading", { name: "Connections" })).toBeInTheDocument());
    await waitFor(() => expect(screen.getAllByText("Bob").length).toBeGreaterThan(0));
    const main = screen.getByRole("main");
    expect(within(main).getByRole("heading", { name: "Live connections" })).toBeInTheDocument();
    expect(within(main).getByRole("heading", { name: "Detached & revoked" })).toBeInTheDocument();
    expect(within(main).getByText("Carol")).toBeInTheDocument();
    expect(within(main).getByText("Dave")).toBeInTheDocument();
    expect(within(main).getAllByText("Direct").length).toBeGreaterThan(0);
    expect(within(main).getByText("Paused · detached")).toBeInTheDocument();
    expect(within(main).getByText("Revoked")).toBeInTheDocument();
    expect(within(main).getByText("2 pending approval(s)")).toBeInTheDocument();
    expect(within(main).getByText("1 active job(s)")).toBeInTheDocument();
    expect(within(main).getByText("No inbound listener")).toBeInTheDocument();
    expect(within(main).getByText("Legacy v2 · display only")).toBeInTheDocument();
    const summary = within(main).getByText("Pending approvals").parentElement!;
    expect(summary.textContent).toContain("2");
    const directSummary = within(main).getByText("Direct peers").parentElement!;
    expect(directSummary.textContent).toContain("1");
    const newLink = within(main).getAllByRole("link", { name: /New connection/i })[0];
    expect(newLink).toHaveAttribute("href", "/connect");
    const bobLink = within(main).getByRole("link", { name: /Bob/ });
    expect(bobLink).toHaveAttribute("href", "/connections/prg_bob");
  });

  it("shows the empty state with a connect CTA", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation((path: string) => {
        if (path === "/api/session") return Promise.resolve(jsonResponse(200, TEST_SESSION));
        if (path === "/api/status") return Promise.resolve(jsonResponse(200, EMPTY_STATUS));
        if (path === "/api/peers") return Promise.resolve(jsonResponse(200, { peers: [] }));
        return Promise.resolve(errorResponse(404, "not_found", "no"));
      }),
    );
    renderAppAt("/");
    expect(await screen.findByRole("heading", { name: "No connections yet" })).toBeInTheDocument();
    const cta = screen.getByRole("link", { name: /Connect a peer/i });
    expect(cta).toHaveAttribute("href", "/connect");
  });

  it("shows an error notice when peers fail to load", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation((path: string) => {
        if (path === "/api/session") return Promise.resolve(jsonResponse(200, TEST_SESSION));
        if (path === "/api/status") return Promise.resolve(jsonResponse(200, EMPTY_STATUS));
        if (path === "/api/peers") return Promise.resolve(errorResponse(500, "internal_error", "Internal error"));
        return Promise.resolve(errorResponse(404, "not_found", "no"));
      }),
    );
    renderAppAt("/");
    expect(await screen.findByText("Could not load connections")).toBeInTheDocument();
    expect(screen.getAllByText(/Internal error/).length).toBeGreaterThan(0);
  });
});
