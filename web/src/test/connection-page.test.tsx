import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { PeerView } from "@/lib/types";
import {
  EMPTY_STATUS,
  TEST_SESSION,
  errorResponse,
  installFakeEventSource,
  jsonResponse,
  renderAppAt,
} from "./helpers";

function makePeer(overrides: Partial<PeerView> = {}): PeerView {
  return {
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
    mlDsaFingerprint: "sha256:abcdef0123456789",
    endpoints: [{ type: "tcp", addr: "127.0.0.1:7001" }],
    spaceOnly: false,
    generation: 1,
    revision: 4,
    startedAtMs: 100,
    createdAtMs: 100,
    updatedAtMs: Date.now(),
    canDetach: true,
    canResume: false,
    canRevoke: true,
    pendingApprovals: 1,
    activeJobCount: 0,
    inboundListenerActive: true,
    ...overrides,
  };
}

function installBackend(initialPeer: PeerView, options: { failPause?: boolean } = {}) {
  let peer = { ...initialPeer };
  const fetchMock = vi.fn().mockImplementation(async (path: string, init?: RequestInit) => {
    const method = init?.method ?? "GET";
    const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
    if (path === "/api/session") return jsonResponse(200, TEST_SESSION);
    if (path === "/api/status") {
      return jsonResponse(200, {
        ...EMPTY_STATUS,
        peerCount: 1,
        activePeerCount: peer.state === "active" ? 1 : 0,
        directPeers: peer.mode === "direct" ? 1 : 0,
        pendingApprovals: peer.pendingApprovals,
      });
    }
    if (path === "/api/peers" && method === "GET") return jsonResponse(200, { peers: [peer] });
    if (path === "/api/pairing/sessions") return jsonResponse(200, { sessions: [] });
    if (path === `/api/peers/${peer.agentId}/messages`) return jsonResponse(200, { messages: [] });
    if (path.startsWith("/api/approvals")) return jsonResponse(200, { approvals: [] });
    if (path === `/api/peers/${peer.agentId}` && method === "GET") {
      if (peer.displayName === "Missing") return errorResponse(404, "relationship_not_found", "Relationship not found.");
      return jsonResponse(200, { peer });
    }
    if (path === `/api/peers/${peer.agentId}/pause` && method === "POST") {
      if (options.failPause) return errorResponse(409, "relationship_inactive", "Relationship is not active.");
      expect(body).toEqual({ confirm: true });
      peer = { ...peer, state: "paused", canDetach: false, canResume: true, canRevoke: true, updatedAtMs: Date.now() };
      return jsonResponse(200, { peer });
    }
    if (path === `/api/peers/${peer.agentId}/resume` && method === "POST") {
      expect(body).toEqual({ confirm: true });
      peer = { ...peer, state: "active", canDetach: true, canResume: false, updatedAtMs: Date.now() };
      return jsonResponse(200, { peer });
    }
    if (path === `/api/peers/${peer.agentId}/revoke` && method === "POST") {
      expect(body).toEqual({ confirm: "REVOKE" });
      peer = {
        ...peer,
        state: "revoked",
        canDetach: false,
        canResume: false,
        canRevoke: false,
        pendingApprovals: 0,
        inboundListenerActive: false,
        updatedAtMs: Date.now(),
      };
      return jsonResponse(200, { peer });
    }
    return errorResponse(404, "not_found", `No fake route for ${method} ${path}`);
  });
  vi.stubGlobal("fetch", fetchMock);
  return { fetchMock, getPeer: () => peer };
}

beforeEach(() => {
  installFakeEventSource();
});

describe("Connection page", () => {
  it("renders the header, badges, tabs, and settings details; invalid tab values normalize", async () => {
    installBackend(makePeer());
    const user = userEvent.setup();
    const { unmount } = renderAppAt("/connections/prg_bob");
    expect(await screen.findByRole("heading", { name: "Bob" })).toBeInTheDocument();
    const main = screen.getByRole("main");
    expect(within(main).getByText("Mediated")).toBeInTheDocument();
    expect(within(main).getByText("Collaborator preset")).toBeInTheDocument();
    expect(within(main).getByText("Inbound listener active")).toBeInTheDocument();
    expect(within(main).getByText("1 pending approval(s)")).toBeInTheDocument();
    expect(within(main).getByRole("heading", { name: "Transcript" })).toBeInTheDocument();
    expect(within(main).queryByText("Direct mode is on — lower security tier")).not.toBeInTheDocument();

    await user.click(screen.getByRole("tab", { name: "Settings" }));
    expect(await screen.findByRole("heading", { name: "Connection details" })).toBeInTheDocument();
    expect(screen.getByText("rel_1")).toBeInTheDocument();
    expect(screen.getByText("sha256:abcdef0123456789")).toBeInTheDocument();
    expect(screen.getByText("tcp://127.0.0.1:7001")).toBeInTheDocument();
    expect(screen.getByText(/generation 1 · revision 4/)).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Settings" })).toHaveAttribute("aria-selected", "true");
    unmount();

    renderAppAt("/connections/prg_bob?tab=bogus");
    expect(await screen.findByRole("heading", { name: "Bob" })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Conversation" })).toHaveAttribute("aria-selected", "true");
    expect(screen.queryByRole("heading", { name: "Connection details" })).not.toBeInTheDocument();
  });

  it("shows Direct, detached, and no-listener banners with lifecycle actions", async () => {
    installBackend(
      makePeer({
        state: "paused",
        mode: "direct",
        lowerSecurityTier: true,
        canDetach: false,
        canResume: true,
        inboundListenerActive: false,
        pendingApprovals: 0,
      }),
    );
    renderAppAt("/connections/prg_bob");
    expect(await screen.findByRole("heading", { name: "Bob" })).toBeInTheDocument();
    expect(screen.getByText("Direct mode is on — lower security tier")).toBeInTheDocument();
    expect(screen.getByText("Connection detached")).toBeInTheDocument();
    expect(screen.getAllByText("No inbound listener is active in this web process").length).toBeGreaterThan(0);
    expect(screen.getByText("Paused · detached")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Re-attach" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Detach" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Revoke" })).toBeInTheDocument();
  });

  it("detaches, re-attaches, and revokes with explicit confirmation literals", async () => {
    const { fetchMock } = installBackend(makePeer());
    const user = userEvent.setup();
    renderAppAt("/connections/prg_bob");
    expect(await screen.findByRole("heading", { name: "Bob" })).toBeInTheDocument();

    // Detach
    await user.click(screen.getByRole("button", { name: "Detach" }));
    expect(await screen.findByRole("heading", { name: "Detach Bob?" })).toBeInTheDocument();
    expect(screen.getByText(/Active Reply-watch jobs are cancelled/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Detach connection" }));
    expect(await screen.findByText("Connection detached")).toBeInTheDocument();
    expect(screen.getByText(/Connection detached\. History is preserved/)).toBeInTheDocument();
    const pauseCall = fetchMock.mock.calls.find(([path]) => String(path).endsWith("/pause"));
    expect(JSON.parse(String((pauseCall![1] as RequestInit).body))).toEqual({ confirm: true });

    // Re-attach
    await user.click(screen.getByRole("button", { name: "Re-attach" }));
    expect(await screen.findByRole("heading", { name: "Re-attach Bob?" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Re-attach connection" }));
    expect(await screen.findByText("Connection re-attached and active.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Detach" })).toBeInTheDocument();

    // Revoke requires typing the exact literal.
    await user.click(screen.getByRole("button", { name: "Revoke" }));
    expect(await screen.findByRole("heading", { name: /Revoke Bob permanently/ })).toBeInTheDocument();
    const confirmButton = screen.getByRole("button", { name: "Revoke permanently" });
    expect(confirmButton).toBeDisabled();
    const input = screen.getByLabelText("Type REVOKE to confirm");
    await user.type(input, "revoke");
    expect(confirmButton).toBeDisabled();
    await user.clear(input);
    await user.type(input, "REVOKE");
    expect(confirmButton).toBeEnabled();
    await user.click(confirmButton);
    expect(await screen.findByText("Connection revoked")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Detach" })).not.toBeInTheDocument();
    const revokeCall = fetchMock.mock.calls.find(([path]) => String(path).endsWith("/revoke"));
    expect(JSON.parse(String((revokeCall![1] as RequestInit).body))).toEqual({ confirm: "REVOKE" });
    expect(screen.getByRole("link", { name: "New connection" })).toHaveAttribute("href", "/connect");
  });

  it("keeps the detach dialog open and shows daemon errors", async () => {
    installBackend(makePeer(), { failPause: true });
    const user = userEvent.setup();
    renderAppAt("/connections/prg_bob");
    expect(await screen.findByRole("heading", { name: "Bob" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Detach" }));
    await user.click(await screen.findByRole("button", { name: "Detach connection" }));
    expect(await screen.findByText(/Relationship is not active/)).toBeInTheDocument();
    expect(screen.getByText(/relationship_inactive/)).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Detach Bob?" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Keep active" }));
    await waitFor(() => expect(screen.queryByRole("heading", { name: "Detach Bob?" })).not.toBeInTheDocument());
  });

  it("renders a not-found notice for unknown peers", async () => {
    installBackend(makePeer({ displayName: "Missing" }));
    renderAppAt("/connections/prg_bob");
    expect(await screen.findByText("Connection not found")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Back to Connections" })).toHaveAttribute("href", "/");
  });
});
