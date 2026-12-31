import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";
import type { PairingSessionView, PeerView } from "@/lib/types";
import { installFakeEventSource, jsonResponse, renderAppAt } from "./helpers";
import { BASE_PEER, installSettingsBackend } from "./webFixtures";

const RLO = "\u202E";
const ZWSP = "\u200B";
const RAW_NAME = `Bad${RLO}name${ZWSP}`;
const SAFE_NAME = "Bad\\u{202E}name\\u{200B}";

const UNTRUSTED_PEER: PeerView = {
  ...BASE_PEER,
  displayName: RAW_NAME,
  endpoints: [
    {
      type: "iroh",
      endpointId: "ep1",
      relayUrl: `https://relay.example/${RLO}evil`,
      directAddrs: [`127.0.0.1:9${RLO}`],
    },
    { type: "tcp", addr: `127.0.0.1:7001${ZWSP}` },
  ],
};

beforeEach(() => {
  installFakeEventSource();
});

describe("Untrusted peer-controlled names and endpoints are display-escaped", () => {
  it("escapes peer display names in the sidebar, Connections list, Connection header, and dialogs", async () => {
    installSettingsBackend({ peer: UNTRUSTED_PEER });
    const connections = renderAppAt("/");
    expect(await screen.findByRole("heading", { name: "Connections" })).toBeInTheDocument();
    await waitFor(() => expect(screen.getAllByText(SAFE_NAME).length).toBeGreaterThanOrEqual(2));
    expect(document.body.textContent).not.toContain(RAW_NAME);
    const main = connections.container.querySelector("#main-content")!;
    expect(within(main as HTMLElement).getByText(SAFE_NAME)).toBeInTheDocument();
    connections.unmount();

    const user = userEvent.setup();
    renderAppAt("/connections/prg_bob?tab=settings");
    const heading = await screen.findByRole("heading", { level: 1 });
    expect(heading).toHaveTextContent(SAFE_NAME);
    const irohLine = screen.getByText(/iroh:\/\/ep1/);
    expect(irohLine.textContent).toContain("relay=https://relay.example/\\u{202E}evil");
    expect(irohLine.textContent).toContain("direct=127.0.0.1:9\\u{202E}");
    expect(screen.getByText(/tcp:\/\/127\.0\.0\.1:7001/).textContent).toContain("\\u{200B}");
    expect(document.body.textContent).not.toContain(RAW_NAME);
    expect(document.body.textContent).not.toContain(`relay.example/${RLO}`);
    // Dialog titles are escaped too.
    await user.click(screen.getAllByRole("button", { name: "Detach" })[0]);
    const dialog = await screen.findByRole("alertdialog");
    expect(within(dialog).getByText(`Detach ${SAFE_NAME}?`)).toBeInTheDocument();
    expect(dialog.textContent).not.toContain(RAW_NAME);
  });

  it("escapes peer names in Connect active-session labels and System listener endpoints", async () => {
    const session: PairingSessionView = {
      sessionId: "psess_untrusted",
      role: "join",
      state: "awaiting_confirmation",
      inviteLink: null,
      expiresAtMs: null,
      prompt: {
        sas: { display: "123 456 · maple · harbor", digits: "123456", words: ["maple", "harbor"] },
        peer: {
          displayName: RAW_NAME,
          agentId: "prg_eve",
          keyGeneration: 0,
          mlDsaFingerprint: "sha256:eve",
        },
        replacement: null,
      },
      peer: null,
      inboundEndpoints: null,
      error: null,
      createdAtMs: 1_700_000_000_000,
      updatedAtMs: 1_700_000_000_000,
    };
    installSettingsBackend({
      peers: [],
      onRequest: (method, path) => {
        if (method === "GET" && path === "/api/pairing/sessions") {
          return jsonResponse(200, { sessions: [session] });
        }
        if (method === "GET" && path === "/api/doctor") {
          return jsonResponse(200, {
            status: {
              ...doc(UNTRUSTED_PEER),
            },
            audit: { ok: true, entries: 1, error: null },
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
            checks: [],
            warnings: [],
          });
        }
        return null;
      },
    });

    const connect = renderAppAt("/connect");
    expect(await screen.findByRole("heading", { name: "New connection" })).toBeInTheDocument();
    // Active pairing session list label uses the escaped peer name.
    await waitFor(() => expect(screen.getAllByText(SAFE_NAME).length).toBeGreaterThan(0));
    expect(document.body.textContent).not.toContain(RAW_NAME);
    connect.unmount();

    const system = renderAppAt("/system");
    expect(await screen.findByRole("heading", { name: "System" })).toBeInTheDocument();
    const endpointLine = await screen.findByText(/iroh:\/\/ep1/);
    expect(endpointLine.textContent).toContain("relay=https://relay.example/\\u{202E}evil");
    expect(system.container.textContent).not.toContain(`relay.example/${RLO}`);
  });

  it("escapes peer display names in Quick replies cards and accessible names", async () => {
    installSettingsBackend({
      peer: UNTRUSTED_PEER,
      onRequest: (method, path) => {
        if (method === "GET" && path === "/api/peers/prg_bob/templates") {
          return jsonResponse(200, { templates: [], flaggedInbound: null });
        }
        return null;
      },
    });
    renderAppAt("/templates");
    expect(await screen.findByRole("heading", { name: "Quick replies" })).toBeInTheDocument();
    await waitFor(() => expect(screen.getAllByText(SAFE_NAME).length).toBeGreaterThan(0));
    expect(screen.getByRole("region", { name: `Quick replies for ${SAFE_NAME}` })).toBeInTheDocument();
    expect(document.body.textContent).not.toContain(RAW_NAME);
  });
});

function doc(peer: PeerView) {
  return {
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
    peerCount: 1,
    activePeerCount: 1,
    pendingApprovals: 0,
    stalePendingApprovals: 0,
    pendingProposals: 0,
    activeJobs: 0,
    inboundListeners: [
      {
        listenerId: "listener_1",
        peerAgentId: peer.agentId,
        relationshipId: peer.relationshipId,
        endpoints: peer.endpoints,
      },
    ],
    serverTimeMs: 1_700_000_000_000,
  };
}
