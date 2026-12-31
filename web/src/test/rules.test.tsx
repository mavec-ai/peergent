import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";
import type { PeerView } from "@/lib/types";
import { errorResponse, installClipboard, installFakeEventSource, renderAppAt } from "./helpers";
import {
  BASE_PEER,
  installSettingsBackend,
  makeProposal,
  makeRule,
  makeRulesResponse,
} from "./webFixtures";

beforeEach(() => {
  installFakeEventSource();
});

describe("Connection Settings — Permissions & rules", () => {
  it("renders pending previews with exact fields, warnings, active rules, history, and suggestions", async () => {
    const { requests } = installSettingsBackend();
    renderAppAt("/connections/prg_bob?tab=settings");
    expect(await screen.findByRole("heading", { name: /Permissions & rules/ })).toBeInTheDocument();
    expect(await screen.findByText("Pending previews (3)")).toBeInTheDocument();
    expect(screen.getByText("Active rules (1)")).toBeInTheDocument();

    // Authoring preview card: exact fields, hashes, source message, scope limit.
    expect(screen.getAllByText("sha256:proposal1111").length).toBeGreaterThan(0);
    expect(screen.getAllByText("sha256:sourcequote").length).toBeGreaterThan(0);
    expect(screen.getAllByText(/umsg_source/).length).toBeGreaterThan(0);
    expect(screen.getByText("Setup option 1")).toBeInTheDocument();

    // Setup option warnings.
    expect(screen.getByText(/Default 24-hour expiry was applied/)).toBeInTheDocument();
    expect(screen.queryByText(/Direct mode/)).not.toBeInTheDocument();
    expect(screen.getByText(/An existing rule already covers this scope/)).toBeInTheDocument();
    expect(screen.getByText(/Ask rules mark drafts for human review/)).toBeInTheDocument();
    expect(screen.getByText(/Already covered by an active rule/)).toBeInTheDocument();
    expect(screen.getByText(/At most one option can ever be confirmed/)).toBeInTheDocument();

    // Setup summary line.
    expect(screen.getByText("existing rules 1")).toBeInTheDocument();

    // Active rule + history.
    expect(screen.getAllByText("Allow messages for 1 day").length).toBeGreaterThan(0);
    expect(screen.getByText("Rule history")).toBeInTheDocument();
    expect(screen.getAllByText(/Historical confirmed rule/).length).toBeGreaterThan(0);

    // Suggestion.
    expect(screen.getByText(/Repeated human approvals \(3×\)/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Preview 7-day rule" })).toBeInTheDocument();

    // GET-only load.
    expect(requests.every((request) => request.method === "GET")).toBe(true);
  });

  it("authors a preview (POST text) and surfaces parser errors inline with code", async () => {
    let failNext = false;
    const { requests } = installSettingsBackend({
      onRequest: (method, path) => {
        if (method === "POST" && path === "/api/peers/prg_bob/rules/propose" && failNext) {
          return errorResponse(422, "unrecognized_request", "The request did not match the deterministic rule grammar.");
        }
        return null;
      },
    });
    const user = userEvent.setup();
    renderAppAt("/connections/prg_bob?tab=settings");
    const textarea = await screen.findByLabelText("Describe what this connection may share");
    const preview = screen.getByRole("button", { name: "Preview rule" });
    expect(preview).toBeDisabled();

    failNext = true;
    await user.type(textarea, "Allow everything forever");
    await user.click(preview);
    const errorNotice = await screen.findByText(/did not match the deterministic rule grammar/);
    expect(errorNotice.textContent).toContain("unrecognized_request");
    expect(textarea).toHaveValue("Allow everything forever");

    failNext = false;
    await user.clear(textarea);
    await user.type(textarea, "  Allow messages for 1 day  ");
    await user.click(preview);
    await waitFor(() => expect(requests.some((request) => request.path === "/api/peers/prg_bob/rules/propose")).toBe(true));
    const proposes = requests.filter((request) => request.path === "/api/peers/prg_bob/rules/propose");
    expect(proposes).toHaveLength(2);
    const propose = proposes[1];
    expect(propose.body).toEqual({ text: "Allow messages for 1 day" });
    expect(propose.csrf).toBe("csrf-test");
    expect(await screen.findByText(/Preview created — nothing is active until you confirm/)).toBeInTheDocument();
    expect(textarea).toHaveValue("");
  });

  it("confirms a preview with expectedHash + confirmationText, shows superseded siblings, and handles stale 409", async () => {
    let confirmAttempts = 0;
    const { requests, fetchMock } = installSettingsBackend({
      onRequest: (method, path) => {
        if (method === "POST" && path === "/api/proposals/prop_1/confirm") {
          confirmAttempts += 1;
          if (confirmAttempts === 1) {
            return errorResponse(409, "proposal_stale", "Rule proposal changed or expired; refresh the preview.");
          }
          return null;
        }
        return null;
      },
    });
    const user = userEvent.setup();
    renderAppAt("/connections/prg_bob?tab=settings");
    expect(await screen.findByText("Pending previews (3)")).toBeInTheDocument();
    await user.click(screen.getAllByRole("button", { name: /Confirm rule/ })[0]);
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("Confirm this rule preview?")).toBeInTheDocument();
    expect(within(dialog).getAllByText("Allow messages for 1 day").length).toBeGreaterThan(0);
    expect(within(dialog).getByText("sha256:proposal1111")).toBeInTheDocument();
    const confirmButton = within(dialog).getByRole("button", { name: "Confirm rule" });
    expect(confirmButton).toBeDisabled();
    const input = within(dialog).getByLabelText(/Type your confirmation/);
    await user.type(input, "Yes, confirm this rule");
    expect(confirmButton).toBeEnabled();
    await user.click(confirmButton);

    expect(await within(dialog).findByText("Preview changed or is no longer pending")).toBeInTheDocument();
    expect(within(dialog).getByText(/proposal_stale/)).toBeInTheDocument();
    expect(input).toHaveValue("Yes, confirm this rule");
    const ruleGets = fetchMock.mock.calls.filter(([path]) => path === "/api/peers/prg_bob/rules");
    await waitFor(() => expect(ruleGets.length).toBeGreaterThanOrEqual(2));

    await user.click(confirmButton);
    await waitFor(() =>
      expect(requests.filter((request) => request.path === "/api/proposals/prop_1/confirm")).toHaveLength(2),
    );
    const calls = requests.filter((request) => request.path === "/api/proposals/prop_1/confirm");
    expect(calls[1].body).toEqual({
      expectedHash: "sha256:proposal1111",
      confirmationText: "Yes, confirm this rule",
    });
    expect(calls[1].csrf).toBe("csrf-test");
    expect(await screen.findByText(/Rule confirmed\. 2 sibling setup option\(s\) were superseded\./)).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("edits, rejects, deletes, requests setup options, and promotes a suggestion", async () => {
    const { requests } = installSettingsBackend();
    const user = userEvent.setup();
    renderAppAt("/connections/prg_bob?tab=settings");
    await screen.findByText("Pending previews (3)");

    // Edit.
    await user.click(screen.getAllByRole("button", { name: "Edit" })[0]);
    let dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("Edit this preview")).toBeInTheDocument();
    const editArea = within(dialog).getByLabelText("Edited rule request");
    expect(editArea).toHaveValue("Allow messages for 1 day");
    await user.clear(editArea);
    await user.type(editArea, "Allow messages for 2 days");
    await user.click(within(dialog).getByRole("button", { name: "Create edited preview" }));
    await waitFor(() => expect(requests.some((request) => request.path === "/api/proposals/prop_1/edit")).toBe(true));
    expect(requests.find((request) => request.path === "/api/proposals/prop_1/edit")!.body).toEqual({
      text: "Allow messages for 2 days",
    });
    expect(await screen.findByText(/Edited preview created/)).toBeInTheDocument();

    // Reject.
    await user.click(screen.getAllByRole("button", { name: "Reject" })[0]);
    const alert = await screen.findByRole("alertdialog");
    expect(within(alert).getByText("Reject this rule preview?")).toBeInTheDocument();
    await user.click(within(alert).getByRole("button", { name: "Reject preview" }));
    await waitFor(() => expect(requests.some((request) => request.method === "POST" && request.path === "/api/proposals/prop_1/reject")).toBe(true));
    expect(await screen.findByText("Preview rejected. No rule was created.")).toBeInTheDocument();

    // Setup options.
    await user.click(screen.getByRole("button", { name: "Show setup options" }));
    await waitFor(() => expect(requests.some((request) => request.path === "/api/peers/prg_bob/setup")).toBe(true));
    expect(requests.find((request) => request.path === "/api/peers/prg_bob/setup")!.body).toEqual({});
    expect(await screen.findByText(/Setup options created \(0 pending previews\)/)).toBeInTheDocument();

    // Suggestion promotion.
    await user.click(screen.getByRole("button", { name: "Preview 7-day rule" }));
    await waitFor(() =>
      expect(requests.some((request) => request.path === "/api/peers/prg_bob/suggestions/sugg_1/promote")).toBe(true),
    );
    expect(requests.find((request) => request.path.endsWith("/suggestions/sugg_1/promote"))!.body).toEqual({});
    expect(await screen.findByText(/Promotion preview created/)).toBeInTheDocument();

    // Delete active rule.
    await user.click(screen.getByRole("button", { name: "Delete" }));
    const deleteAlert = await screen.findByRole("alertdialog");
    expect(within(deleteAlert).getByText("Delete this rule?")).toBeInTheDocument();
    await user.click(within(deleteAlert).getByRole("button", { name: "Delete rule" }));
    await waitFor(() => expect(requests.some((request) => request.method === "DELETE" && request.path === "/api/rules/rule_1")).toBe(true));
    expect(requests.find((request) => request.method === "DELETE")!.csrf).toBe("csrf-test");
    expect(await screen.findByText("Rule deleted.")).toBeInTheDocument();
  });

  it("blocks authoring/setup/confirm/edit while paused but keeps reject and delete available", async () => {
    const paused: PeerView = {
      ...BASE_PEER,
      state: "paused",
      canDetach: false,
      canResume: true,
      inboundListenerActive: false,
    };
    const rules = makeRulesResponse({
      proposals: [
        makeProposal({ actionable: false }),
        makeProposal({
          proposalId: "prop_rejectable",
          proposalHash: "sha256:rejectable",
          actionable: false,
          originalRequest: "Ask before sending messages",
          ruleText: "Ask before sending messages",
        }),
      ],
    });
    installSettingsBackend({ peer: paused, rules });
    const user = userEvent.setup();
    renderAppAt("/connections/prg_bob?tab=settings");
    expect(await screen.findByText("Rule authoring is paused")).toBeInTheDocument();
    expect(await screen.findByText("Pending previews (2)")).toBeInTheDocument();
    expect(screen.getByLabelText("Describe what this connection may share")).toBeDisabled();
    const previewButtons = screen.getAllByRole("button", { name: "Preview rule" });
    expect(previewButtons.every((button) => (button as HTMLButtonElement).disabled)).toBe(true);
    expect(screen.getByRole("button", { name: "Show setup options" })).toBeDisabled();
    // Confirm/edit disabled, reject enabled, delete enabled.
    const confirmButtons = screen.getAllByRole("button", { name: /Confirm rule/ });
    expect(confirmButtons.every((button) => (button as HTMLButtonElement).disabled)).toBe(true);
    const editButtons = screen.getAllByRole("button", { name: "Edit" });
    expect(editButtons.every((button) => (button as HTMLButtonElement).disabled)).toBe(true);
    const rejectButtons = screen.getAllByRole("button", { name: "Reject" });
    expect(rejectButtons.every((button) => !(button as HTMLButtonElement).disabled)).toBe(true);
    expect(screen.getByRole("button", { name: "Delete" })).toBeEnabled();
    expect(screen.getAllByText(/Not actionable right now/)).toHaveLength(2);
    await user.click(screen.getByRole("button", { name: "Delete" }));
    expect(await screen.findByRole("alertdialog")).toBeInTheDocument();
  });
  it("counts active rules separately from expired rules in Settings", async () => {
    installSettingsBackend({
      rules: makeRulesResponse({
        rules: [
          makeRule(),
          makeRule({ id: "rule_old", text: "Old expired rule", expired: true }),
        ],
        proposals: [],
      }),
    });
    renderAppAt("/connections/prg_bob?tab=settings");
    expect(await screen.findByRole("heading", { name: /Active rules \(1\)/ })).toBeInTheDocument();
    expect(screen.getByText("1 expired")).toBeInTheDocument();
    expect(screen.getByText("Expired rules (1)")).toBeInTheDocument();
    expect(screen.getByText("Old expired rule")).toBeInTheDocument();
  });
});

describe("Rules overview", () => {
  it("groups rules per connection read-only with Settings links and pending counts", async () => {
    const carol: PeerView = {
      ...BASE_PEER,
      agentId: "prg_carol",
      displayName: "Carol",
      relationshipId: "rel_2",
    };
    const { requests } = installSettingsBackend({
      peers: [BASE_PEER, carol],
      rulesByAgent: {
        prg_bob: makeRulesResponse(),
        prg_carol: makeRulesResponse({
          rules: [
            makeRule({ id: "rule_carol", text: "Deny files", effect: "deny", capabilities: ["file.share"], dataClasses: ["file"] }),
            makeRule({ id: "rule_carol_expired", text: "Old expired rule", effect: "allow", expired: true }),
          ],
          proposals: [
            makeProposal({ proposalId: "prop_carol_pending", ruleText: "Allow chat for 1 hour", peerAgentId: "prg_carol" }),
            makeProposal({ proposalId: "prop_carol_hist", status: "rejected", peerAgentId: "prg_carol" }),
          ],
          suggestions: [],
        }),
      },
    });
    const user = userEvent.setup();
    const writeText = installClipboard();
    renderAppAt("/rules");
    expect(await screen.findByRole("heading", { name: "Rules" })).toBeInTheDocument();
    expect(await screen.findByRole("heading", { name: "Bob" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Carol" })).toBeInTheDocument();
    expect(screen.getByText(/2 connection\(s\) · 2 active rule\(s\) · 4 pending preview\(s\)/)).toBeInTheDocument();
    // Active rule text and pending preview appear.
    expect(screen.getByText("Allow chat for 1 hour")).toBeInTheDocument();
    expect(screen.getByText("Deny files")).toBeInTheDocument();
    expect(screen.getByText("Pending previews (1) — nothing active yet")).toBeInTheDocument();
    expect(screen.getByText("1 expired")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Rules (1 active, 1 expired)" })).toBeInTheDocument();
    expect(screen.getByText("Old expired rule")).toBeInTheDocument();
    // Settings links for each connection.
    const links = screen.getAllByRole("link", { name: /Open Settings/ });
    expect(links.map((link) => link.getAttribute("href"))).toEqual([
      "/connections/prg_bob?tab=settings",
      "/connections/prg_carol?tab=settings",
    ]);
    // Read-only overview: no mutation buttons or delete/confirm actions.
    expect(screen.queryByRole("button", { name: /Delete/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Confirm/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Reject/ })).not.toBeInTheDocument();
    expect(requests.every((request) => request.method === "GET")).toBe(true);
    // Copy active rule source quote works from read-only card.
    await user.click(screen.getAllByRole("button", { name: "Copy source quote hash" })[0]);
    expect(writeText).toHaveBeenCalled();
  });

  it("shows an empty state when there are no connections", async () => {
    installSettingsBackend({ peers: [] });
    renderAppAt("/rules");
    expect(await screen.findByText("No connections yet")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "New connection" })).toHaveAttribute("href", "/connect");
  });

  it("explains every free-text draft is held when a connection has no standing rules", async () => {
    installSettingsBackend({
      rules: makeRulesResponse({ rules: [], proposals: [], suggestions: [] }),
    });
    renderAppAt("/rules");
    expect(await screen.findByText(/No standing rules\. Every free-text draft is still held for human approval/)).toBeInTheDocument();
    expect(screen.queryByText(/Direct mode/)).not.toBeInTheDocument();
    expect(screen.queryByText(/non-Direct/)).not.toBeInTheDocument();
  });
});
