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
  pendingApprovals: 2,
  pendingProposals: 0,
  activeJobs: 0,
  inboundListeners: [],
};

const PEERS = {
  peers: [
    {
      agentId: "prg_bob",
      displayName: "Bob",
      state: "active",
      mode: "mediated",
      pendingApprovals: 1,
    },
    {
      agentId: "prg_carol",
      displayName: "Carol",
      state: "paused",
      mode: "direct",
      pendingApprovals: 0,
    },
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
    await waitFor(() => expect(screen.getByText("2")).toBeInTheDocument());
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
