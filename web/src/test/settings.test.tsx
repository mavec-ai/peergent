import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";
import type { PeerView } from "@/lib/types";
import { installFakeEventSource, jsonResponse, renderAppAt } from "./helpers";
import { BASE_PEER, installSettingsBackend } from "./webFixtures";

beforeEach(() => {
  installFakeEventSource();
});

describe("Connection Settings — Trust & outbound policy", () => {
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
    expect(await screen.findByRole("heading", { name: "Trust & outbound policy" })).toBeInTheDocument();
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

  it("shows human-approval-only outbound policy with no Direct/Mediated mode controls", async () => {
    const { requests } = installSettingsBackend();
    renderAppAt("/connections/prg_bob?tab=settings");
    expect(await screen.findByRole("heading", { name: "Trust & outbound policy" })).toBeInTheDocument();
    expect(screen.getByText("Quick replies only")).toBeInTheDocument();
    expect(screen.getByText(/Every free-text draft is held for your explicit approval/)).toBeInTheDocument();
    expect(screen.getAllByText(/rules never auto-send/).length).toBeGreaterThan(0);
    expect(screen.getByText(/Human-authored exact quick replies/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Switch to Direct/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Switch to Mediated/ })).not.toBeInTheDocument();
    expect(screen.queryByText(/Direct mode/)).not.toBeInTheDocument();
    expect(screen.queryByText("Mediated")).not.toBeInTheDocument();
    expect(requests.some((request) => request.path.endsWith("/mode"))).toBe(false);
  });

  it("keeps preset changes available while paused, but disables them for revoked connections", async () => {
    const paused: PeerView = { ...BASE_PEER, state: "paused", canDetach: false, canResume: true };
    const first = installSettingsBackend({ peer: paused });
    const { unmount } = renderAppAt("/connections/prg_bob?tab=settings");
    await screen.findByRole("heading", { name: "Trust & outbound policy" });
    expect(screen.getByRole("button", { name: /Change trust preset/ })).toBeEnabled();
    expect(screen.queryByRole("button", { name: /Switch to Direct/ })).not.toBeInTheDocument();
    unmount();
    first.fetchMock.mockClear();

    const revoked: PeerView = { ...BASE_PEER, state: "revoked", canDetach: false, canRevoke: false };
    installSettingsBackend({ peer: revoked });
    renderAppAt("/connections/prg_bob?tab=settings");
    await screen.findByRole("heading", { name: "Trust & outbound policy" });
    expect(screen.getByRole("button", { name: /Change trust preset/ })).toBeDisabled();
    expect(screen.queryByRole("button", { name: /Switch to Direct/ })).not.toBeInTheDocument();
  });
});
