import { render } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { vi } from "vitest";
import { App } from "@/App";
import { ToastViewport } from "@/components/Toast";
import { TooltipProvider } from "@/components/ui/tooltip";
import { QueryProvider } from "@/providers/QueryProvider";
import { SessionProvider } from "@/providers/SessionProvider";
import { ThemeProvider } from "@/providers/ThemeProvider";

export const TEST_SESSION = {
  csrfToken: "csrf-test",
  agentId: "prg_alice",
  displayName: "Alice",
  version: "0.1.0-alpha.2",
  protocolVersion: 3,
  expiresAtMs: Date.now() + 3_600_000,
};

export const EMPTY_STATUS = {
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
  peerCount: 0,
  activePeerCount: 0,
  pendingApprovals: 0,
  stalePendingApprovals: 0,
  pendingProposals: 0,
  activeJobs: 0,
  inboundListeners: [],
  serverTimeMs: 1_700_000_000_000,
};

export function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

export function errorResponse(status: number, code: string, message: string): Response {
  return jsonResponse(status, { error: { code, message } });
}

export class FakeEventSource {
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
}

export function installFakeEventSource() {
  FakeEventSource.instances = [];
  vi.stubGlobal("EventSource", FakeEventSource);
}

export function renderAppAt(path: string) {
  return render(
    <ThemeProvider>
      <QueryProvider>
        <SessionProvider>
          <TooltipProvider>
            <MemoryRouter initialEntries={[path]}>
              <App />
            </MemoryRouter>
            <ToastViewport />
          </TooltipProvider>
        </SessionProvider>
      </QueryProvider>
    </ThemeProvider>,
  );
}

export function installClipboard() {
  const writeText = vi.fn().mockResolvedValue(undefined);
  Object.defineProperty(navigator, "clipboard", {
    configurable: true,
    value: { writeText },
  });
  return writeText;
}
