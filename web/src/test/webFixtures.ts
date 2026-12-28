import { vi } from "vitest";
import type {
  JobView,
  PeerView,
  ProposalView,
  RuleView,
  RulesResponse,
  SetupSummaryView,
  StatusView,
  SuggestionView,
} from "@/lib/types";
import {
  EMPTY_STATUS,
  TEST_SESSION,
  errorResponse,
  jsonResponse,
} from "./helpers";

export const BASE_PEER: PeerView = {
  agentId: "prg_bob",
  displayName: "Bob",
  relationshipId: "rel_1",
  state: "active",
  preset: "restricted",
  mode: "mediated",
  lowerSecurityTier: false,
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

export function makeRule(overrides: Partial<RuleView> = {}): RuleView {
  return {
    id: "rule_1",
    relationshipId: "rel_1",
    effect: "allow",
    capabilities: ["chat.send"],
    dataClasses: ["message"],
    constraints: { timeWindowStartMs: null, timeWindowEndMs: null },
    text: "Allow messages for 1 day",
    sourceQuoteHash: "sha256:rulequote",
    createdAtMs: Date.UTC(2026, 11, 28, 9, 0, 0),
    expiresAtMs: Date.UTC(2026, 11, 29, 9, 0, 0),
    expired: false,
    ...overrides,
  };
}

export function makeProposal(overrides: Partial<ProposalView> = {}): ProposalView {
  return {
    proposalId: "prop_1",
    proposalHash: "sha256:proposal1111",
    relationshipId: "rel_1",
    peerAgentId: "prg_bob",
    peerDisplayName: "Bob",
    status: "pending",
    origin: { kind: "authoring" },
    setupGroup: null,
    originalRequest: "Allow messages for 1 day",
    effect: "allow",
    capabilities: ["chat.send"],
    dataClasses: ["message"],
    constraints: { timeWindowStartMs: null, timeWindowEndMs: null },
    expiresAtMs: Date.UTC(2026, 11, 29, 9, 0, 0),
    expiryBasis: "explicit",
    ruleText: "Allow messages for 1 day",
    sourceMessageId: "umsg_source",
    sourceQuoteHash: "sha256:sourcequote",
    scopeLimit: {
      effect: "allow",
      capabilities: ["chat.send"],
      dataClasses: ["message"],
      expiresAtMs: null,
      allowPermanent: false,
    },
    replaces: null,
    createdAtMs: Date.UTC(2026, 11, 28, 9, 0, 0),
    resolvedAtMs: null,
    confirmedRuleId: null,
    expired: false,
    existingRuleCovers: false,
    directMode: false,
    actionable: true,
    sourceMessage: {
      id: "umsg_source",
      relationshipId: "rel_1",
      peerAgentId: "prg_bob",
      kind: "rule_request",
      text: "Allow messages for 1 day",
      createdAtMs: Date.UTC(2026, 11, 28, 9, 0, 0),
      replyToApprovalId: null,
      replyToProposalId: null,
      quoteHash: "sha256:sourcequote",
    },
    ...overrides,
  };
}

export function makeRulesResponse(overrides: Partial<RulesResponse> = {}): RulesResponse {
  const defaultSummary: SetupSummaryView = {
    existingRuleCount: 1,
    pendingApprovalCount: 0,
    expiredPendingCount: 0,
    directModeWarning: false,
  };
  return {
    rules: [makeRule()],
    proposals: [
      makeProposal(),
      makeProposal({
        proposalId: "prop_setup_1",
        proposalHash: "sha256:setup1",
        origin: { kind: "setup", option: 1 },
        setupGroup: "setup_group_1",
        ruleText: "Allow chat messages for 24 hours",
        expiryBasis: "default_24h",
        directMode: true,
        existingRuleCovers: true,
        effect: "ask",
      }),
      makeProposal({
        proposalId: "prop_setup_2",
        proposalHash: "sha256:setup2",
        origin: { kind: "setup", option: 2 },
        setupGroup: "setup_group_1",
        ruleText: "Allow chat messages for 1 hour",
      }),
      makeProposal({
        proposalId: "prop_hist",
        proposalHash: "sha256:hist",
        status: "confirmed",
        ruleText: "Historical confirmed rule",
        confirmedRuleId: "rule_hist",
        resolvedAtMs: Date.UTC(2026, 11, 28, 8, 0, 0),
        actionable: false,
      }),
    ],
    suggestions: [
      {
        id: "sugg_1",
        relationshipId: "rel_1",
        peerAgentId: "prg_bob",
        peerDisplayName: "Bob",
        effect: "allow",
        capabilities: ["chat.send"],
        dataClasses: ["message"],
        approvedCount: 3,
        approvalIds: ["a1", "a2", "a3"],
        maxExpiryMs: Date.UTC(2026, 11, 30, 0, 0, 0),
      } satisfies SuggestionView,
    ],
    setupSummary: defaultSummary,
    ...overrides,
  };
}

interface BackendOptions {
  peer?: PeerView;
  rules?: RulesResponse;
  peers?: PeerView[];
  rulesByAgent?: Record<string, RulesResponse>;
  status?: Partial<StatusView>;
  jobs?: JobView[];
  onRequest?: (method: string, path: string, body: Record<string, unknown>, headers: Headers) => Response | null;
}

export function installSettingsBackend(options: BackendOptions = {}) {
  const peer = options.peer ?? BASE_PEER;
  const rules = options.rules ?? makeRulesResponse();
  const requests: { method: string; path: string; body: Record<string, unknown>; csrf: string | null }[] = [];
  const fetchMock = vi.fn().mockImplementation(async (path: string, init?: RequestInit) => {
    const method = init?.method ?? "GET";
    const headers = new Headers(init?.headers);
    const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
    requests.push({ method, path, body, csrf: headers.get("X-Peergent-CSRF") });
    const custom = options.onRequest?.(method, path, body, headers);
    if (custom) return custom;
    if (path === "/api/session") return jsonResponse(200, TEST_SESSION);
    if (path === "/api/status") return jsonResponse(200, { ...EMPTY_STATUS, ...(options.status ?? {}) });
    if (path === "/api/peers") return jsonResponse(200, { peers: options.peers ?? [peer] });
    if (path === "/api/pairing/sessions") return jsonResponse(200, { sessions: [] });
    if (path === "/api/peers/prg_bob") return jsonResponse(200, { peer });
    if (path === "/api/peers/prg_bob/messages") return jsonResponse(200, { messages: [] });
    if (path.startsWith("/api/approvals")) return jsonResponse(200, { approvals: [] });
    if (path === "/api/peers/prg_bob/user-messages") return jsonResponse(200, { messages: [] });
    if (path === "/api/peers/prg_bob/rules" && method === "GET") return jsonResponse(200, rules);
    if (path === "/api/peers/prg_bob/jobs" && method === "GET") return jsonResponse(200, { jobs: options.jobs ?? [] });
    if (path === "/api/peers/prg_bob/rules/propose" && method === "POST") {
      return jsonResponse(200, { proposal: makeProposal({ proposalId: "prop_new", originalRequest: String(body.text) }) });
    }
    if (path === "/api/peers/prg_bob/setup" && method === "POST") {
      return jsonResponse(200, {
        view: {
          relationshipId: "rel_1",
          peerAgentId: "prg_bob",
          peerDisplayName: "Bob",
          preset: "restricted",
          mode: "mediated",
          existingRuleCount: 1,
          pendingApprovalCount: 0,
          directModeWarning: false,
          expiredPendingCount: 0,
          options: [],
        },
      });
    }
    if (path === `/api/peers/prg_bob/suggestions/sugg_1/promote` && method === "POST") {
      return jsonResponse(200, { proposal: makeProposal({ proposalId: "prop_promo" }) });
    }
    const confirm = path.match(/^\/api\/proposals\/([^/]+)\/confirm$/);
    if (confirm && method === "POST") {
      return jsonResponse(200, {
        rule: makeRule({ id: "rule_confirmed" }),
        proposal: makeProposal({ status: "confirmed", actionable: false, resolvedAtMs: Date.now() }),
        supersededSetup: [
          makeProposal({ proposalId: "prop_setup_1", status: "superseded" }),
          makeProposal({ proposalId: "prop_setup_2", status: "superseded" }),
        ],
      });
    }
    const edit = path.match(/^\/api\/proposals\/([^/]+)\/edit$/);
    if (edit && method === "POST") {
      return jsonResponse(200, { proposal: makeProposal({ proposalId: "prop_edited", originalRequest: String(body.text) }) });
    }
    const reject = path.match(/^\/api\/proposals\/([^/]+)\/reject$/);
    if (reject && method === "POST") {
      return jsonResponse(200, { proposal: makeProposal({ status: "rejected", actionable: false }) });
    }
    const deleteRule = path.match(/^\/api\/rules\/([^/]+)$/);
    if (deleteRule && method === "DELETE") return jsonResponse(200, { deleted: true });
    const perPeerRules = path.match(/^\/api\/peers\/([^/]+)\/rules$/);
    if (perPeerRules && method === "GET") {
      const agentId = decodeURIComponent(perPeerRules[1]);
      return jsonResponse(200, options.rulesByAgent?.[agentId] ?? makeRulesResponse({ rules: [], proposals: [] }));
    }
    return errorResponse(404, "not_found", `No fake route for ${method} ${path}`);
  });
  vi.stubGlobal("fetch", fetchMock);
  return { fetchMock, requests };
}

