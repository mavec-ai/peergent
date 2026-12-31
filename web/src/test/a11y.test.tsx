import axe from "axe-core";
import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { LoadingState } from "@/components/ui/loading";
import { EMPTY_STATUS, errorResponse, installFakeEventSource, jsonResponse, renderAppAt } from "./helpers";
import { installSettingsBackend } from "./webFixtures";

async function expectNoSeriousViolations(context: Element | Document = document.body) {
  const results = await axe.run(context, {
    rules: {
      // jsdom does not load Tailwind CSS or perform layout; real contrast is verified in Playwright.
      "color-contrast": { enabled: false },
    },
  });
  const serious = results.violations.filter(
    (violation) => violation.impact === "serious" || violation.impact === "critical",
  );
  const summary = serious.map((violation) => ({
    id: violation.id,
    impact: violation.impact,
    help: violation.help,
    nodes: violation.nodes.map((node) => node.target.join(" ")),
  }));
  expect(summary).toEqual([]);
}

const DOCTOR = {
  status: {
    ...EMPTY_STATUS,
    peerCount: 1,
    activePeerCount: 1,
    pendingApprovals: 0,
    inboundListeners: [],
  },
  audit: { ok: true, entries: 2, error: null },
  keystoreExists: true,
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
  checks: [{ id: "keystore", label: "Keystore readable", status: "ok", detail: "Keystore v3 opened." }],
  warnings: [],
};

const AUDIT = {
  entries: [
    {
      seq: 2,
      tsMs: Date.UTC(2026, 11, 28, 9, 1, 0),
      actor: "human",
      event: "relationship_paused",
      detailJson: '{"rel_id":"rel_1"}',
      detail: { rel_id: "rel_1" },
      prevHash: "hash-1",
      hash: "hash-2",
    },
  ],
  totalMatched: 1,
  limit: 100,
  eventOptions: ["relationship_paused"],
};

beforeEach(() => {
  installFakeEventSource();
});

describe("Accessibility smoke (axe, serious/critical)", () => {
  it("Welcome / sign-in screen has no serious or critical violations", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(() =>
        Promise.resolve(errorResponse(401, "unauthenticated", "Sign in required.")),
      ),
    );
    // Render directly to avoid the authenticated helpers assuming a session.
    window.history.replaceState(null, "", "/");
    const { App } = await import("@/App");
    const { QueryProvider } = await import("@/providers/QueryProvider");
    const { SessionProvider } = await import("@/providers/SessionProvider");
    const { ThemeProvider } = await import("@/providers/ThemeProvider");
    const { MemoryRouter } = await import("react-router-dom");
    const { render } = await import("@testing-library/react");
    render(
      <ThemeProvider>
        <QueryProvider>
          <SessionProvider>
            <MemoryRouter initialEntries={["/"]}>
              <App />
            </MemoryRouter>
          </SessionProvider>
        </QueryProvider>
      </ThemeProvider>,
    );
    expect(await screen.findByText(/Open the one-time sign-in link printed by/)).toBeInTheDocument();
    await expectNoSeriousViolations();
  });

  it("Connections, Connection Settings (dark), Approvals, and Rules have no serious or critical violations", async () => {
    installSettingsBackend({
      onRequest: (_method, path) => {
        if (path === "/api/doctor") return jsonResponse(200, DOCTOR);
        if (path === "/api/audit/verify") return jsonResponse(200, { ok: true, entries: 2 });
        if (path.startsWith("/api/audit?")) return jsonResponse(200, AUDIT);
        if (path === "/api/peers/prg_bob/templates") return jsonResponse(200, { templates: [], flaggedInbound: null });
        return null;
      },
    });

    // Connections
    const connections = renderAppAt("/");
    expect(await screen.findByRole("heading", { name: "Connections" })).toBeInTheDocument();
    await waitFor(() => expect(screen.getAllByText("Bob").length).toBeGreaterThan(0));
    await expectNoSeriousViolations();
    connections.unmount();

    // Connection Settings in dark theme
    window.localStorage.setItem("peergent.theme", "dark");
    const settings = renderAppAt("/connections/prg_bob?tab=settings");
    expect(await screen.findByRole("heading", { name: /Permissions & rules/ })).toBeInTheDocument();
    await waitFor(() => expect(document.documentElement.classList.contains("dark")).toBe(true));
    await expectNoSeriousViolations();
    settings.unmount();
    window.localStorage.clear();

    // Approvals
    const approvals = renderAppAt("/approvals");
    expect(await screen.findByRole("heading", { name: "Approvals" })).toBeInTheDocument();
    expect(await screen.findByText("No drafts awaiting approval")).toBeInTheDocument();
    await expectNoSeriousViolations();
    approvals.unmount();

    // Rules overview
    const rules = renderAppAt("/rules");
    expect(await screen.findByRole("heading", { name: "Rules" })).toBeInTheDocument();
    await waitFor(() => expect(screen.getAllByText("Allow messages for 1 day").length).toBeGreaterThan(0));
    await expectNoSeriousViolations();
    rules.unmount();

    // Quick replies
    const templates = renderAppAt("/templates");
    expect(await screen.findByRole("heading", { name: "Quick replies" })).toBeInTheDocument();
    expect(await screen.findByText(/How quick replies work/)).toBeInTheDocument();
    await expectNoSeriousViolations();
    templates.unmount();
  });

  it("Loading placeholders announce status and have no serious or critical violations", async () => {
    const { container } = render(
      <LoadingState label="Loading page" className="space-y-3">
        <div className="h-9 w-48 animate-pulse rounded-[8px] bg-surface" />
      </LoadingState>,
    );
    expect(screen.getByRole("status")).toHaveTextContent("Loading page");
    await expectNoSeriousViolations(container);
  });

  it("Audit, System, and Connect pages have no serious or critical violations", async () => {
    installSettingsBackend({
      onRequest: (_method, path) => {
        if (path === "/api/doctor") return jsonResponse(200, DOCTOR);
        if (path === "/api/audit/verify") return jsonResponse(200, { ok: true, entries: 2 });
        if (path.startsWith("/api/audit?")) return jsonResponse(200, AUDIT);
        return null;
      },
    });

    const audit = renderAppAt("/audit");
    expect(await screen.findByRole("heading", { name: "Activity" })).toBeInTheDocument();
    await screen.findByText("1 of 1 matched · limit 100");
    await expectNoSeriousViolations();
    audit.unmount();

    const system = renderAppAt("/system");
    expect(await screen.findByRole("heading", { name: "System" })).toBeInTheDocument();
    expect(await screen.findByRole("heading", { name: "Identity" })).toBeInTheDocument();
    await expectNoSeriousViolations();
    system.unmount();

    const connect = renderAppAt("/connect");
    expect(await screen.findByRole("heading", { name: "New connection" })).toBeInTheDocument();
    await expectNoSeriousViolations();
    connect.unmount();
  });
});
