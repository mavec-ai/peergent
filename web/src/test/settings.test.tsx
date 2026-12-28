import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";
import type { PeerView } from "@/lib/types";
import { errorResponse, installFakeEventSource, jsonResponse, renderAppAt } from "./helpers";
import { BASE_PEER, installSettingsBackend, makeRulesResponse } from "./webFixtures";

beforeEach(() => {
  installFakeEventSource();
});

describe("Connection Settings — Mode & trust", () => {
  it("changes the trust preset through a confirmation dialog and posts preset + confirm:true", async () => {
    const requests: { path: string; body: Record<string, unknown>; csrf: string | null }[] = [];
    installSettingsBackend({
      onRequest: (method, path, body, headers) => {
        if (method === "POST" && path === "/api/peers/prg_bob/preset") {
          requests.push({ path, body, csrf: headers.get("X-Peergent-CSRF") });
          return jsonResponse(200, { peer: { ...BASE_PEER, preset: "collaborator" } });
        }
        return null;
      },
    });
    const user = userEvent.setup();
    renderAppAt("/connections/prg_bob?tab=settings");
    expect(await screen.findByRole("heading", { name: "Mode & trust" })).toBeInTheDocument();
    // Restricted preset capabilities shown.
    expect(screen.getByRole("button", { name: /Change trust preset/ })).toBeEnabled();
    await user.click(screen.getByRole("button", { name: /Change trust preset/ }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(/Change trust preset for Bob\?/)).toBeInTheDocument();
    const radios = within(dialog).getAllByRole("radio");
    expect(radios).toHaveLength(3);
    const change = within(dialog).getByRole("button", { name: "Change preset" });
    expect(change).toBeDisabled(); // same preset selected initially
    await user.click(within(dialog).getByRole("radio", { name: /collaborator/ }));
    expect(change).toBeEnabled();
    expect(within(dialog).getAllByText("file.share").length).toBeGreaterThan(0);
    await user.click(change);
    await waitFor(() => expect(requests).toHaveLength(1));
    expect(requests[0]).toEqual({
      path: "/api/peers/prg_bob/preset",
      body: { preset: "collaborator", confirm: true },
      csrf: "csrf-test",
    });
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("requires typing DIRECT, explains bypassed/retained safeguards, and posts mode + confirm literal", async () => {
    let rejectOnce = true;
    const requests: { path: string; body: Record<string, unknown> }[] = [];
    installSettingsBackend({
      onRequest: (method, path, body) => {
        if (method === "POST" && path === "/api/peers/prg_bob/mode") {
          requests.push({ path, body });
          if (rejectOnce) {
            rejectOnce = false;
            return errorResponse(422, "confirmation_required", "Type DIRECT to confirm this mode change.");
          }
          return jsonResponse(200, { peer: { ...BASE_PEER, mode: "direct", lowerSecurityTier: true } });
        }
        return null;
      },
    });
    const user = userEvent.setup();
    renderAppAt("/connections/prg_bob?tab=settings");
    await user.click(await screen.findByRole("button", { name: /Switch to Direct/ }));
    let dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(/Enable Direct mode \(lower security tier\)\?/)).toBeInTheDocument();
    expect(within(dialog).getByText("Bypassed for benign turns")).toBeInTheDocument();
    expect(within(dialog).getByText(/Reviewer model and human hold\/approval/)).toBeInTheDocument();
    expect(within(dialog).getByText("Still enforced")).toBeInTheDocument();
    expect(within(dialog).getByText(/Deterministic precheck, envelope signing, pinned keys/)).toBeInTheDocument();
    const confirmButton = within(dialog).getByRole("button", { name: "Enable Direct mode" });
    const input = within(dialog).getByLabelText("Type DIRECT to confirm");
    expect(confirmButton).toBeDisabled();
    await user.type(input, "direct");
    expect(confirmButton).toBeDisabled();
    await user.clear(input);
    await user.type(input, "DIRECT");
    expect(confirmButton).toBeEnabled();
    await user.click(confirmButton);
    // Server rejection surfaces inline and keeps the typed literal + dialog open.
    expect(await within(dialog).findByText(/Type DIRECT to confirm this mode change/)).toBeInTheDocument();
    expect(within(dialog).getByText(/confirmation_required/)).toBeInTheDocument();
    expect(input).toHaveValue("DIRECT");
    expect(requests[0].body).toEqual({ mode: "direct", confirm: "DIRECT" });
    await user.click(confirmButton);
    await waitFor(() => expect(requests).toHaveLength(2));
    expect(requests[1].body).toEqual({ mode: "direct", confirm: "DIRECT" });
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("returns to Mediated only after typing MEDIATED, and shows Direct banner/notices for a direct peer", async () => {
    const direct: PeerView = { ...BASE_PEER, mode: "direct", lowerSecurityTier: true };
    const requests: { path: string; body: Record<string, unknown> }[] = [];
    installSettingsBackend({
      peer: direct,
      rules: makeRulesResponse({ rules: [], proposals: [], suggestions: [] }),
      onRequest: (method, path, body) => {
        if (method === "POST" && path === "/api/peers/prg_bob/mode") {
          requests.push({ path, body });
          return jsonResponse(200, { peer: { ...direct, mode: "mediated", lowerSecurityTier: false } });
        }
        return null;
      },
    });
    const user = userEvent.setup();
    renderAppAt("/connections/prg_bob?tab=settings");
    // Direct banner above tabs + section notice.
    expect(await screen.findByText("Direct mode is on — lower security tier")).toBeInTheDocument();
    expect(
      await screen.findByText(/Direct mode disables automatic broker drafts and Reply-watch jobs/),
    ).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Switch to Mediated/ }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("Return to Mediated mode?")).toBeInTheDocument();
    const confirmButton = within(dialog).getByRole("button", { name: "Enable Mediated mode" });
    const input = within(dialog).getByLabelText("Type MEDIATED to confirm");
    await user.type(input, "DIRECT");
    expect(confirmButton).toBeDisabled();
    await user.clear(input);
    await user.type(input, "MEDIATED");
    expect(confirmButton).toBeEnabled();
    await user.click(confirmButton);
    await waitFor(() => expect(requests).toHaveLength(1));
    expect(requests[0].body).toEqual({ mode: "mediated", confirm: "MEDIATED" });
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("keeps mode changes available while paused, but disables them for revoked connections", async () => {
    const paused: PeerView = { ...BASE_PEER, state: "paused", canDetach: false, canResume: true };
    const first = installSettingsBackend({ peer: paused });
    const { unmount } = renderAppAt("/connections/prg_bob?tab=settings");
    await screen.findByRole("heading", { name: "Mode & trust" });
    expect(screen.getByRole("button", { name: /Change trust preset/ })).toBeEnabled();
    expect(screen.getByRole("button", { name: /Switch to Direct/ })).toBeEnabled();
    unmount();
    first.fetchMock.mockClear();

    const revoked: PeerView = { ...BASE_PEER, state: "revoked", canDetach: false, canRevoke: false };
    installSettingsBackend({ peer: revoked });
    renderAppAt("/connections/prg_bob?tab=settings");
    await screen.findByRole("heading", { name: "Mode & trust" });
    expect(screen.getByRole("button", { name: /Change trust preset/ })).toBeDisabled();
    expect(screen.getByRole("button", { name: /Switch to Direct/ })).toBeDisabled();
  });
});
