import { StrictMode } from "react";
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import {
  SessionProvider,
  consumeReturnTo,
  useSession,
} from "@/providers/SessionProvider";

const SESSION = {
  csrfToken: "csrf-abc",
  agentId: "prg_alice",
  displayName: "Alice",
  version: "0.1.0-alpha.2",
  protocolVersion: 3,
  expiresAtMs: Date.now() + 60_000,
};

function Probe() {
  const { status, session, error, loginError, logout } = useSession();
  return (
    <div>
      <div data-testid="status">{status}</div>
      <div data-testid="agent">{session?.agentId ?? "none"}</div>
      <div data-testid="csrf">{session?.csrfToken ?? "none"}</div>
      <div data-testid="error">{error ?? ""}</div>
      <div data-testid="login-error">{String(loginError)}</div>
      <button onClick={() => void logout()}>logout</button>
    </div>
  );
}

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function errorResponse(status: number, code: string, message: string): Response {
  return jsonResponse(status, { error: { code, message } });
}

describe("SessionProvider", () => {
  it("exchanges a bootstrap fragment once even under StrictMode and clears the hash", async () => {
    window.history.replaceState(null, "", "/#bootstrap=one-time-token");
    const fetchMock = vi.fn().mockImplementation((path: string) => {
      if (path === "/api/auth/bootstrap") return Promise.resolve(jsonResponse(200, SESSION));
      return Promise.resolve(errorResponse(401, "unauthenticated", "no"));
    });
    vi.stubGlobal("fetch", fetchMock);
    render(
      <StrictMode>
        <SessionProvider>
          <Probe />
        </SessionProvider>
      </StrictMode>,
    );
    await waitFor(() => expect(screen.getByTestId("status").textContent).toBe("authenticated"));
    expect(screen.getByTestId("agent").textContent).toBe("prg_alice");
    expect(screen.getByTestId("csrf").textContent).toBe("csrf-abc");
    const bootstrapCalls = fetchMock.mock.calls.filter(([path]) => path === "/api/auth/bootstrap");
    expect(bootstrapCalls).toHaveLength(1);
    expect(JSON.parse((bootstrapCalls[0][1] as RequestInit).body as string)).toEqual({
      token: "one-time-token",
    });
    expect(window.location.hash).toBe("");
    vi.unstubAllGlobals();
  });

  it("shows login error for an invalid one-time link", async () => {
    window.history.replaceState(null, "", "/#bootstrap=bad-token");
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(errorResponse(401, "invalid_bootstrap", "Sign-in link is invalid or expired.")),
    );
    render(
      <SessionProvider>
        <Probe />
      </SessionProvider>,
    );
    await waitFor(() => expect(screen.getByTestId("status").textContent).toBe("unauthenticated"));
    expect(screen.getByTestId("login-error").textContent).toBe("true");
    expect(screen.getByTestId("error").textContent).toContain("type `link` and press Enter");
    expect(window.location.hash).toBe("");
    vi.unstubAllGlobals();
  });

  it("loads an existing session without a bootstrap token or unauthorized event", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse(200, SESSION));
    vi.stubGlobal("fetch", fetchMock);
    render(
      <SessionProvider>
        <Probe />
      </SessionProvider>,
    );
    await waitFor(() => expect(screen.getByTestId("status").textContent).toBe("authenticated"));
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/session",
      expect.objectContaining({ credentials: "same-origin" }),
    );
    act(() => {
      window.dispatchEvent(new CustomEvent("peergent:unauthorized"));
    });
    expect(screen.getByTestId("status").textContent).toBe("expired");
    expect(screen.getByTestId("agent").textContent).toBe("none");
    vi.unstubAllGlobals();
  });

  it("logs out with the CSRF header and clears the session", async () => {
    const fetchMock = vi.fn().mockImplementation((path: string) => {
      if (path === "/api/session") return Promise.resolve(jsonResponse(200, SESSION));
      if (path === "/api/auth/logout") return Promise.resolve(jsonResponse(200, { ok: true }));
      return Promise.resolve(errorResponse(404, "not_found", "no"));
    });
    vi.stubGlobal("fetch", fetchMock);
    const user = userEvent.setup();
    render(
      <SessionProvider>
        <Probe />
      </SessionProvider>,
    );
    await waitFor(() => expect(screen.getByTestId("status").textContent).toBe("authenticated"));
    await user.click(screen.getByRole("button", { name: "logout" }));
    expect(screen.getByTestId("status").textContent).toBe("expired");
    const logoutCall = fetchMock.mock.calls.find(([path]) => path === "/api/auth/logout");
    expect(logoutCall).toBeTruthy();
    expect((logoutCall?.[1] as RequestInit).headers).toMatchObject({ "X-Peergent-CSRF": "csrf-abc" });
    vi.unstubAllGlobals();
  });

  it("only returns safe relative returnTo paths", () => {
    window.sessionStorage.setItem("peergent.returnTo", "/connections/prg_x?tab=settings");
    expect(consumeReturnTo()).toBe("/connections/prg_x?tab=settings");
    expect(consumeReturnTo()).toBeNull();
    window.sessionStorage.setItem("peergent.returnTo", "//evil.example");
    expect(consumeReturnTo()).toBeNull();
    window.sessionStorage.setItem("peergent.returnTo", "https://evil.example");
    expect(consumeReturnTo()).toBeNull();
    window.sessionStorage.setItem("peergent.returnTo", "/");
    expect(consumeReturnTo()).toBeNull();
  });
});
