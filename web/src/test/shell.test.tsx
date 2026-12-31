import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "@/App";
import { ToastViewport } from "@/components/Toast";
import { TooltipProvider } from "@/components/ui/tooltip";
import { QueryProvider } from "@/providers/QueryProvider";
import { SessionProvider } from "@/providers/SessionProvider";
import { ThemeProvider } from "@/providers/ThemeProvider";

const SESSION = {
  csrfToken: "csrf-abc",
  agentId: "prg_alice",
  displayName: "Alice",
  version: "0.1.0-alpha.2",
  protocolVersion: 3,
  expiresAtMs: Date.now() + 60_000,
};

const STATUS = {
  agentId: "prg_alice",
  displayName: "Alice",
  keyGeneration: 0,
  deviceId: "dev_1",
  deviceName: "Primary device",
  devicesActive: 1,
  keystoreVersion: 3,
  legacyKeystore: false,
  pqKeyOrigin: "fresh",
  legacyPqKeys: false,
  rootPqOrigin: "fresh",
  legacyRootKeys: false,
  protocolVersion: 3,
  version: "0.1.0-alpha.2",
  outboundPolicy: "quick_replies_only",
  outboundPolicyDetail: {
    freeText: "hold_for_human_approval",
    quickReplies: "auto_send_if_unflagged",
    flaggedInbound: "hold_for_human_approval",
    acpQuickReplies: "forbidden",
  },
  quickRepliesActive: 0,
  reviewMode: "strict",
  brokerMode: "off",
  connectorMode: "off",
  connectorEnabled: false,
  connectorSwitchState: "uninitialized",
  connectorGrantsActive: 0,
  acpMode: "off",
  postboxMode: "off",
  postboxOutbox: { pending: 0, deposited: 0, withdrawPending: 0 },
  peerCount: 2,
  activePeerCount: 1,
  pendingApprovals: 2,
  stalePendingApprovals: 0,
  pendingProposals: 0,
  activeJobs: 0,
  inboundListeners: [],
  serverTimeMs: 1_700_000_000_000,
};

function peer(overrides: Record<string, unknown>) {
  return {
    relationshipId: "rel_x",
    preset: "restricted",
    keyState: "v3",
    legacyV2: false,
    peerKeyGeneration: 0,
    mlDsaFingerprint: "sha256:x",
    endpoints: [],
    spaceOnly: false,
    generation: 1,
    revision: 4,
    startedAtMs: 100,
    createdAtMs: 100,
    updatedAtMs: 1_700_000_000_000,
    canDetach: true,
    canResume: false,
    canRevoke: true,
    pendingApprovals: 0,
    activeJobCount: 0,
    inboundListenerActive: true,
    ...overrides,
  };
}

const PEERS = {
  peers: [
    peer({
      agentId: "prg_bob",
      displayName: "Bob",
      state: "active",
      pendingApprovals: 1,
    }),
    peer({
      agentId: "prg_carol",
      displayName: "Carol",
      state: "paused",
      canDetach: false,
      canResume: true,
      inboundListenerActive: false,
    }),
  ],
};

class FakeEventSource {
  static instances: FakeEventSource[] = [];
  url: string;
  withCredentials: boolean;
  readyState = 0;
  onopen: (() => void) | null = null;
  onerror: (() => void) | null = null;
  listeners = new Map<string, Set<(event: Event) => void>>();
  closed = false;
  constructor(url: string, init?: EventSourceInit) {
    this.url = url;
    this.withCredentials = Boolean(init?.withCredentials);
    FakeEventSource.instances.push(this);
  }
  addEventListener(type: string, listener: (event: Event) => void) {
    if (!this.listeners.has(type)) this.listeners.set(type, new Set());
    this.listeners.get(type)!.add(listener);
  }
  removeEventListener(type: string, listener: (event: Event) => void) {
    this.listeners.get(type)?.delete(listener);
  }
  close() {
    this.closed = true;
    this.readyState = 2;
  }
  emit(type: string) {
    for (const listener of this.listeners.get(type) ?? []) listener(new Event(type));
  }
  open() {
    this.readyState = 1;
    this.onopen?.();
  }
  fail() {
    this.readyState = 2;
    this.onerror?.();
  }
}

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function renderApp(initialPath = "/") {
  return render(
    <ThemeProvider>
      <QueryProvider>
        <SessionProvider>
          <TooltipProvider>
            <MemoryRouter initialEntries={[initialPath]}>
              <App />
            </MemoryRouter>
            <ToastViewport />
          </TooltipProvider>
        </SessionProvider>
      </QueryProvider>
    </ThemeProvider>,
  );
}

beforeEach(() => {
  FakeEventSource.instances = [];
  vi.stubGlobal("EventSource", FakeEventSource);
  vi.stubGlobal(
    "fetch",
    vi.fn().mockImplementation((path: string) => {
      if (path === "/api/session") return Promise.resolve(jsonResponse(200, SESSION));
      if (path === "/api/status") return Promise.resolve(jsonResponse(200, STATUS));
      if (path === "/api/peers") return Promise.resolve(jsonResponse(200, PEERS));
      return Promise.resolve(jsonResponse(404, { error: { code: "not_found", message: "no" } }));
    }),
  );
});

describe("App shell", () => {
  it("renders navigation, pending badge, connections, and live status", async () => {
    renderApp();
    await waitFor(() => expect(screen.getByRole("heading", { name: "Connections" })).toBeInTheDocument());
    await waitFor(() => expect(screen.getAllByText("Bob").length).toBeGreaterThan(0));
    expect(screen.getAllByText("Carol").length).toBeGreaterThan(0);
    await waitFor(() => expect(screen.getAllByText("2").length).toBeGreaterThan(0));
    const source = FakeEventSource.instances[0];
    expect(source.url).toBe("/api/events");
    expect(source.withCredentials).toBe(true);
    act(() => source.open());
    expect(screen.getAllByText("Live").length).toBeGreaterThan(0);
    act(() => {
      source.readyState = 0;
      source.onerror?.();
    });
    expect(screen.getAllByText("Reconnecting").length).toBeGreaterThan(0);
  });

  it("navigates with g-prefix shortcuts, ignores typing, and opens the help dialog", async () => {
    renderApp();
    await waitFor(() => expect(screen.getByRole("heading", { name: "Connections" })).toBeInTheDocument());
    fireEvent.keyDown(window, { key: "g" });
    fireEvent.keyDown(window, { key: "a" });
    await waitFor(() => expect(screen.getByRole("heading", { name: "Approvals" })).toBeInTheDocument());
    expect(window.location.pathname).toBe("/");
    // Typing in an input must not trigger navigation shortcuts.
    const input = document.createElement("input");
    document.body.appendChild(input);
    input.focus();
    fireEvent.keyDown(input, { key: "g" });
    fireEvent.keyDown(input, { key: "s" });
    expect(screen.getByRole("heading", { name: "Approvals" })).toBeInTheDocument();
    input.remove();
    fireEvent.keyDown(window, { key: "?" });
    expect(await screen.findByRole("dialog")).toBeInTheDocument();
    expect(screen.getByText("Keyboard shortcuts")).toBeInTheDocument();
  });

  it("cycles and persists the theme", async () => {
    const user = userEvent.setup();
    renderApp();
    await waitFor(() => expect(screen.getByRole("heading", { name: "Connections" })).toBeInTheDocument());
    const button = screen.getAllByRole("button", { name: /Theme:/ })[0];
    expect(window.localStorage.getItem("peergent.theme")).toBeNull();
    await user.click(button);
    expect(window.localStorage.getItem("peergent.theme")).toBe("light");
    await user.click(screen.getAllByRole("button", { name: /Theme:/ })[0]);
    expect(window.localStorage.getItem("peergent.theme")).toBe("dark");
    expect(document.documentElement.classList.contains("dark")).toBe(true);
    await user.click(screen.getAllByRole("button", { name: /Theme:/ })[0]);
    expect(window.localStorage.getItem("peergent.theme")).toBe("system");
    expect(document.documentElement.classList.contains("dark")).toBe(false);
  });

  it("shows the expired screen when the API reports 401", async () => {
    renderApp();
    await waitFor(() => expect(screen.getByRole("heading", { name: "Connections" })).toBeInTheDocument());
    act(() => {
      window.dispatchEvent(new CustomEvent("peergent:unauthorized"));
    });
    expect(await screen.findByRole("heading", { name: "Session ended" })).toBeInTheDocument();
    expect(screen.getByText(/type/i)).toBeInTheDocument();
  });

  it("renders unknown routes as not found inside the shell", async () => {
    renderApp("/does-not-exist");
    expect(await screen.findByRole("heading", { name: "Not found" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Back to Connections" })).toBeInTheDocument();
  });
});
