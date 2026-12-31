import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { PeerView, QuickReplyTemplateView } from "@/lib/types";
import {
  EMPTY_STATUS,
  TEST_SESSION,
  errorResponse,
  installFakeEventSource,
  jsonResponse,
  renderAppAt,
} from "./helpers";

const PEER: PeerView = {
  agentId: "prg_bob",
  displayName: "Bob",
  relationshipId: "rel_1",
  state: "active",
  preset: "restricted",
  keyState: "v3",
  legacyV2: false,
  peerKeyGeneration: 0,
  mlDsaFingerprint: "sha256:bob",
  endpoints: [{ type: "tcp", addr: "127.0.0.1:7001" }],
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
};

const NOW = 1_700_000_000_000;

function makeTemplate(overrides: Partial<QuickReplyTemplateView> = {}): QuickReplyTemplateView {
  return {
    choiceId: "tpl_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    relationshipId: "rel_1",
    peerAgentId: "prg_bob",
    peerDisplayName: "Bob",
    label: "Meeting ack",
    text: "Exact ack: confirmed",
    templateHash: "sha256:templatehash",
    draftHash: "sha256:drafthash",
    capability: "chat.send",
    dataClasses: ["message"],
    maxUses: 2,
    usesCount: 0,
    remainingUses: 2,
    createdAtMs: NOW - 3_600_000,
    expiresAtMs: NOW + 86_400_000,
    revokedAtMs: null,
    revokeReason: null,
    integrityOk: true,
    status: "active",
    usable: true,
    ...overrides,
  };
}

interface RecordedRequest {
  method: string;
  path: string;
  body: Record<string, unknown>;
  csrf: string | null;
}

function installTemplatesBackend(options: {
  templates?: QuickReplyTemplateView[];
  latch?: { relationshipId: string; flaggedMessageId: string; setAtMs: number } | null;
  previewError?: () => Response;
  createError?: (body: Record<string, unknown>) => Response;
  clearError?: () => Response;
} = {}) {
  let templates = [...(options.templates ?? [])];
  let latch = options.latch ?? null;
  const requests: RecordedRequest[] = [];
  const fetchMock = vi.fn().mockImplementation(async (path: string, init?: RequestInit) => {
    const method = init?.method ?? "GET";
    const headers = new Headers(init?.headers);
    const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
    requests.push({ method, path, body, csrf: headers.get("X-Peergent-CSRF") });
    if (path === "/api/session") return jsonResponse(200, TEST_SESSION);
    if (path === "/api/status") {
      return jsonResponse(200, {
        ...EMPTY_STATUS,
        peerCount: 1,
        activePeerCount: 1,
        quickRepliesActive: templates.filter((t) => t.usable).length,
      });
    }
    if (path === "/api/peers") return jsonResponse(200, { peers: [PEER] });
    if (path === "/api/pairing/sessions") return jsonResponse(200, { sessions: [] });
    if (path === "/api/peers/prg_bob/templates" && method === "GET") {
      return jsonResponse(200, { templates, flaggedInbound: latch });
    }
    if (path === "/api/peers/prg_bob/templates/preview" && method === "POST") {
      if (options.previewError) return options.previewError();
      const label = String(body.label).trim();
      const text = String(body.text);
      const hours = Number(body.expiresInHours);
      const expiresAtMs = NOW + hours * 3_600_000;
      return jsonResponse(200, {
        preview: {
          label,
          text,
          labelChars: Array.from(label).length,
          textChars: Array.from(text).length,
          dataClasses: ["message"],
          maxUses: Number(body.maxUses),
          expiresInHours: hours,
          expiresAtMs,
          templateHash: "sha256:previewhash",
          draftHash: "sha256:previewdraft",
        },
      });
    }
    if (path === "/api/peers/prg_bob/templates" && method === "POST") {
      if (options.createError) return options.createError(body);
      const template = makeTemplate({
        choiceId: "tpl_cccccccccccccccccccccccccccccccc",
        label: String(body.label).trim(),
        text: String(body.text),
        maxUses: Number(body.maxUses),
        remainingUses: Number(body.maxUses),
        expiresAtMs: Number(body.expiresAtMs),
      });
      templates = [...templates, template];
      return jsonResponse(200, { template });
    }
    if (path === "/api/peers/prg_bob/flags/clear" && method === "POST") {
      if (options.clearError) return options.clearError();
      const cleared = latch !== null;
      latch = null;
      return jsonResponse(200, { cleared, latch: null });
    }
    const revoke = path.match(/^\/api\/templates\/([^/]+)\/revoke$/);
    if (revoke && method === "POST") {
      const id = decodeURIComponent(revoke[1]);
      const existing = templates.find((t) => t.choiceId === id);
      if (!existing) return errorResponse(404, "quick_reply_not_found", "Quick reply not found.");
      const alreadyRevoked = existing.status === "revoked";
      const revoked = { ...existing, status: "revoked" as const, usable: false, revokedAtMs: NOW, revokeReason: "human_revoked" };
      templates = templates.map((t) => (t.choiceId === id ? revoked : t));
      return jsonResponse(200, { template: revoked, alreadyRevoked, cancelledOutbox: 0, pendingHolds: 1 });
    }
    return errorResponse(404, "not_found", `No fake route for ${method} ${path}`);
  });
  vi.stubGlobal("fetch", fetchMock);
  return { requests, fetchMock };
}

beforeEach(() => {
  installFakeEventSource();
});

describe("Quick replies page", () => {
  it("navigates to Quick replies and creates via preview + explicit confirmation", async () => {
    const { requests } = installTemplatesBackend();
    const user = userEvent.setup();
    renderAppAt("/templates");
    expect(await screen.findByRole("heading", { name: "Quick replies" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Quick replies" })).toHaveAttribute("href", "/templates");
    expect(await screen.findByRole("heading", { name: "Bob" })).toBeInTheDocument();
    expect(await screen.findByText(/No quick replies for this connection/)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "New quick reply" }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByLabelText("Label"), "Ack");
    await user.type(within(dialog).getByLabelText("Exact text"), "Exact ack\nsecond line");
    await user.click(within(dialog).getByRole("button", { name: "Preview exact reply" }));
    expect(await within(dialog).findByText("Preview: Ack")).toBeInTheDocument();
    expect(within(dialog).getByText("sha256:previewhash")).toBeInTheDocument();
    expect(within(dialog).getAllByText(/Only create replies you would be fine sending unexpectedly/).length).toBeGreaterThan(0);
    const createButton = within(dialog).getByRole("button", { name: "Create quick reply" });
    expect(createButton).toBeDisabled();
    await user.click(within(dialog).getByRole("checkbox"));
    expect(createButton).toBeEnabled();
    await user.click(createButton);
    await waitFor(() => expect(requests.some((r) => r.method === "POST" && r.path === "/api/peers/prg_bob/templates")).toBe(true));
    const create = requests.find((r) => r.method === "POST" && r.path === "/api/peers/prg_bob/templates")!;
    expect(create.csrf).toBe("csrf-test");
    expect(create.body).toEqual({
      label: "Ack",
      text: "Exact ack\nsecond line",
      maxUses: 1,
      expiresAtMs: NOW + 24 * 3_600_000,
      expectedTemplateHash: "sha256:previewhash",
      confirm: true,
    });
    expect(await screen.findByText("Quick reply created.")).toBeInTheDocument();
  });

  it("shows preview/create validation errors and stale-preview recovery", async () => {
    let previewCalls = 0;
    const { requests } = installTemplatesBackend({
      previewError: () => {
        previewCalls += 1;
        return previewCalls === 1
          ? errorResponse(422, "invalid_text", "invalid quick-reply text")
          : jsonResponse(200, {
              preview: {
                label: "Ack",
                text: "Exact",
                labelChars: 3,
                textChars: 5,
                dataClasses: ["message"],
                maxUses: 1,
                expiresInHours: 24,
                expiresAtMs: NOW + 86_400_000,
                templateHash: "sha256:previewhash",
                draftHash: "sha256:previewdraft",
              },
            });
      },
      createError: () => errorResponse(409, "template_stale", "Quick reply preview is stale; refresh and confirm again."),
    });
    const user = userEvent.setup();
    renderAppAt("/templates");
    await user.click(await screen.findByRole("button", { name: "New quick reply" }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByLabelText("Label"), "Ack");
    await user.type(within(dialog).getByLabelText("Exact text"), "Exact");
    await user.click(within(dialog).getByRole("button", { name: "Preview exact reply" }));
    expect(await within(dialog).findByText(/invalid quick-reply text/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Preview exact reply" }));
    expect(await within(dialog).findByText("Preview: Ack")).toBeInTheDocument();
    await user.click(within(dialog).getByRole("checkbox"));
    await user.click(within(dialog).getByRole("button", { name: "Create quick reply" }));
    expect(await within(dialog).findByText(/Quick reply preview is stale/)).toBeInTheDocument();
    expect(within(dialog).queryByText("Preview: Ack")).not.toBeInTheDocument();
    expect(requests.some((r) => r.path === "/api/peers/prg_bob/templates" && r.method === "POST")).toBe(true);
  });
});
