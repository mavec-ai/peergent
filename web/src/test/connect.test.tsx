import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { PairingSessionView, PeerView } from "@/lib/types";
import {
  EMPTY_STATUS,
  TEST_SESSION,
  errorResponse,
  installClipboard,
  installFakeEventSource,
  jsonResponse,
  renderAppAt,
} from "./helpers";

const LONG_INVITE = `peergent://pair#${"A".repeat(900)}`;

const PROMPT_BOB = {
  sas: { display: "042 917 · maple · harbor", digits: "042917", words: ["maple", "harbor"] },
  peer: {
    displayName: "Bob",
    agentId: "prg_bob",
    keyGeneration: 1,
    mlDsaFingerprint: "sha256:bobfingerprint",
  },
  replacement: {
    oldRelId: "rel_old",
    newRelId: "rel_new",
    oldKeyGeneration: 0,
    newKeyGeneration: 1,
    keysRotated: true,
    pqKeysChanged: true,
    oldMlDsaFingerprint: "sha256:oldfingerprint",
    newMlDsaFingerprint: "sha256:newfingerprint",
  },
};

const PROMPT_ALICE = {
  sas: { display: "042 917 · maple · harbor", digits: "042917", words: ["maple", "harbor"] },
  peer: {
    displayName: "Alice",
    agentId: "prg_alice",
    keyGeneration: 0,
    mlDsaFingerprint: "sha256:alicefingerprint",
  },
  replacement: null,
};

const PEER_BOB: PeerView = {
  agentId: "prg_bob",
  displayName: "Bob",
  relationshipId: "rel_new",
  state: "active",
  preset: "restricted",
  mode: "mediated",
  lowerSecurityTier: false,
  keyState: "v3",
  legacyV2: false,
  peerKeyGeneration: 1,
  mlDsaFingerprint: "sha256:bobfingerprint",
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
  pendingApprovals: 0,
  activeJobCount: 0,
  inboundListenerActive: true,
};

function makeSession(overrides: Partial<PairingSessionView>): PairingSessionView {
  return {
    sessionId: "sess_1",
    role: "host",
    state: "waiting",
    inviteLink: null,
    expiresAtMs: Date.now() + 3_600_000,
    prompt: null,
    peer: null,
    inboundEndpoints: null,
    error: null,
    createdAtMs: Date.now(),
    updatedAtMs: Date.now(),
    ...overrides,
  };
}

interface BackendOptions {
  hostOnPost?: (body: Record<string, unknown>) => PairingSessionView;
  joinOnPost?: (body: Record<string, unknown>) => PairingSessionView | Response;
  initialSessions?: PairingSessionView[];
  onDecision?: (session: PairingSessionView, accept: boolean) => PairingSessionView;
}

function installBackend(options: BackendOptions = {}) {
  const sessions: PairingSessionView[] = [...(options.initialSessions ?? [])];
  const fetchMock = vi.fn().mockImplementation(async (path: string, init?: RequestInit) => {
    const method = init?.method ?? "GET";
    const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
    if (path === "/api/session") return jsonResponse(200, TEST_SESSION);
    if (path === "/api/status") return jsonResponse(200, EMPTY_STATUS);
    if (path === "/api/peers" && method === "GET") return jsonResponse(200, { peers: [] });
    if (path === "/api/pairing/sessions" && method === "GET") return jsonResponse(200, { sessions });
    if (path === "/api/pairing/host" && method === "POST") {
      const created = options.hostOnPost
        ? options.hostOnPost(body)
        : makeSession({ inviteLink: LONG_INVITE });
      sessions.unshift(created);
      return jsonResponse(201, { session: created });
    }
    if (path === "/api/pairing/join" && method === "POST") {
      if (!options.joinOnPost) return errorResponse(500, "internal_error", "not configured");
      const result = options.joinOnPost(body);
      if (result instanceof Response) return result;
      sessions.unshift(result);
      return jsonResponse(201, { session: result });
    }
    const decision = path.match(/^\/api\/pairing\/sessions\/([^/]+)\/decision$/);
    if (decision && method === "POST") {
      const index = sessions.findIndex((session) => session.sessionId === decodeURIComponent(decision[1]));
      if (index < 0) return errorResponse(404, "pairing_session_not_found", "Pairing session not found.");
      const current = sessions[index];
      const accept = Boolean(body.accept);
      const next = options.onDecision
        ? options.onDecision(current, accept)
        : makeSession({
            ...current,
            state: accept ? "paired" : "rejected",
            prompt: null,
            inviteLink: null,
            peer: accept ? PEER_BOB : null,
            inboundEndpoints: accept ? [{ type: "tcp", addr: "127.0.0.1:7001" }] : null,
            error: accept ? null : { code: "pairing_rejected", message: "Pairing was rejected." },
          });
      sessions[index] = next;
      return jsonResponse(200, { session: next });
    }
    const cancel = path.match(/^\/api\/pairing\/sessions\/([^/]+)\/cancel$/);
    if (cancel && method === "POST") {
      const index = sessions.findIndex((session) => session.sessionId === decodeURIComponent(cancel[1]));
      if (index < 0) return errorResponse(404, "pairing_session_not_found", "Pairing session not found.");
      const next = makeSession({
        ...sessions[index],
        state: "cancelled",
        inviteLink: null,
        prompt: null,
      });
      sessions[index] = next;
      return jsonResponse(200, { session: next });
    }
    return errorResponse(404, "not_found", `No fake route for ${method} ${path}`);
  });
  vi.stubGlobal("fetch", fetchMock);
  return { sessions, fetchMock };
}

beforeEach(() => {
  installFakeEventSource();
});

describe("Connect page", () => {
  it("creates a host invite, renders copy + multi-frame QR + warning, and cancels it", async () => {
    const { fetchMock } = installBackend();
    const user = userEvent.setup();
    const writeText = installClipboard();
    renderAppAt("/connect");
    await waitFor(() => expect(screen.getByRole("heading", { name: "New connection" })).toBeInTheDocument());
    await user.type(screen.getByLabelText("Display name (optional)"), "Alice invite");
    const ttl = screen.getByLabelText("Invite lifetime (hours)");
    await user.clear(ttl);
    await user.type(ttl, "12");
    await user.click(screen.getByRole("button", { name: "Create invite" }));

    expect(await screen.findByRole("heading", { name: "Share this invite link" })).toBeInTheDocument();
    const hostCall = fetchMock.mock.calls.find(([path]) => path === "/api/pairing/host");
    expect(hostCall).toBeTruthy();
    expect(JSON.parse(String((hostCall![1] as RequestInit).body))).toEqual({
      displayName: "Alice invite",
      ttlHours: 12,
      listen: "127.0.0.1:0",
    });
    const linkInput = screen.getByLabelText("Invite link") as HTMLTextAreaElement;
    expect(linkInput.value).toBe(LONG_INVITE);
    expect(screen.getByRole("img", { name: /frame 1 of 3/i })).toBeInTheDocument();
    expect(screen.getByText("Bearer secret")).toBeInTheDocument();
    expect(screen.getByText("Active pairing sessions")).toBeInTheDocument();
    expect(screen.getByText(/Expires /)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Copy invite link" }));
    expect(writeText).toHaveBeenCalledWith(LONG_INVITE);
    expect(await screen.findByText("Invite link copied")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Cancel pairing" }));
    expect(await screen.findByText("Pairing cancelled")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "New connection" }));
    expect(await screen.findByRole("button", { name: "Create invite" })).toBeInTheDocument();
  });

  it("validates invite lifetime client-side", async () => {
    installBackend();
    const user = userEvent.setup();
    renderAppAt("/connect");
    await waitFor(() => expect(screen.getByRole("button", { name: "Create invite" })).toBeInTheDocument());
    const ttl = screen.getByLabelText("Invite lifetime (hours)");
    await user.clear(ttl);
    await user.type(ttl, "0");
    await user.click(screen.getByRole("button", { name: "Create invite" }));
    expect(await screen.findByText(/whole number of hours between 1 and 168/)).toBeInTheDocument();
  });

  it("shows the SAS card with replacement warnings and completes the host confirmation", async () => {
    const { fetchMock } = installBackend({
      hostOnPost: () =>
        makeSession({
          role: "host",
          state: "awaiting_confirmation",
          inviteLink: null,
          prompt: PROMPT_BOB,
        }),
    });
    const user = userEvent.setup();
    renderAppAt("/connect");
    await waitFor(() => expect(screen.getByRole("button", { name: "Create invite" })).toBeInTheDocument());
    await user.click(screen.getByRole("button", { name: "Create invite" }));
    expect(await screen.findByRole("heading", { name: "Confirm the peer who joined" })).toBeInTheDocument();
    expect(screen.getByText("042 917 · maple · harbor")).toBeInTheDocument();
    expect(screen.getAllByText("Bob").length).toBeGreaterThan(0);
    expect(screen.getByText("prg_bob")).toBeInTheDocument();
    expect(screen.getByText("sha256:bobfingerprint")).toBeInTheDocument();
    expect(screen.getByText("This pairing replaces an existing live connection")).toBeInTheDocument();
    expect(screen.getByText(/keys rotated/)).toBeInTheDocument();
    expect(screen.getByText(/PQ keys changed/)).toBeInTheDocument();
    expect(screen.getByText(/old sha256:oldfingerprint/)).toBeInTheDocument();
    expect(screen.getByText(/new sha256:newfingerprint/)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Confirm & connect" }));
    expect(await screen.findByText("Paired with Bob")).toBeInTheDocument();
    const decisionCall = fetchMock.mock.calls.find(([path]) => String(path).endsWith("/decision"));
    expect(decisionCall).toBeTruthy();
    expect(JSON.parse(String((decisionCall![1] as RequestInit).body))).toEqual({ accept: true });
    const open = screen.getByRole("link", { name: "Open connection" });
    expect(open).toHaveAttribute("href", "/connections/prg_bob");
    await user.click(screen.getByRole("button", { name: "Done — new connection" }));
    expect(await screen.findByRole("button", { name: "Create invite" })).toBeInTheDocument();
  });

  it("joins an invite, validates input, rejects, and surfaces failed invite codes", async () => {
    const { sessions } = installBackend({
      joinOnPost: (body) => {
        if (body.invite === "bad-invite") {
          return errorResponse(422, "invalid_invite", "Invite link or code is invalid.");
        }
        return makeSession({
          sessionId: "join_1",
          role: "join",
          state: "awaiting_confirmation",
          prompt: PROMPT_ALICE,
        });
      },
      onDecision: (session, accept) =>
        makeSession({
          ...session,
          state: accept ? "paired" : "rejected",
          prompt: null,
          error: accept ? null : { code: "pairing_rejected", message: "Pairing was rejected." },
        }),
    });
    const user = userEvent.setup();
    renderAppAt("/connect");
    await waitFor(() => expect(screen.getByRole("heading", { name: "New connection" })).toBeInTheDocument());
    await user.click(screen.getByRole("tab", { name: "Join an invite" }));
    await user.click(screen.getByRole("button", { name: "Join invite" }));
    expect(await screen.findByText("Paste the invite link or code first.")).toBeInTheDocument();

    const inviteInput = screen.getByLabelText("Invite link or code");
    await user.type(inviteInput, "bad-invite");
    await user.click(screen.getByRole("button", { name: "Join invite" }));
    expect(await screen.findByText(/Invite link or code is invalid/)).toBeInTheDocument();
    expect(screen.getByText(/invalid_invite/)).toBeInTheDocument();

    await user.clear(inviteInput);
    await user.type(inviteInput, "peergent://pair#good");
    await user.click(screen.getByRole("button", { name: "Join invite" }));
    expect(await screen.findByRole("heading", { name: "Confirm the inviter" })).toBeInTheDocument();
    expect(screen.getAllByText("Alice").length).toBeGreaterThan(0);
    expect(screen.getByText("042 917 · maple · harbor")).toBeInTheDocument();
    expect(sessions[0].role).toBe("join");

    await user.click(screen.getByRole("button", { name: "Reject" }));
    expect(await screen.findByText("Pairing rejected")).toBeInTheDocument();
    expect(screen.getByText("Pairing was rejected.")).toBeInTheDocument();
    expect(screen.getByText("(pairing_rejected)")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "New connection" }));
    expect(await screen.findByLabelText("Invite link or code")).toBeInTheDocument();
  });

  it("resumes and displays an active pairing session after reload", async () => {
    installBackend({
      initialSessions: [
        makeSession({
          sessionId: "existing_host",
          role: "host",
          state: "waiting",
          inviteLink: LONG_INVITE,
        }),
      ],
    });
    renderAppAt("/connect");
    expect(await screen.findByRole("heading", { name: "Share this invite link" })).toBeInTheDocument();
    expect((screen.getByLabelText("Invite link") as HTMLTextAreaElement).value).toBe(LONG_INVITE);
    expect(screen.getByText("Active pairing sessions")).toBeInTheDocument();
    expect(screen.getAllByText("Waiting for peer").length).toBeGreaterThan(0);
  });
});
