import { describe, expect, it, vi } from "vitest";
import { ApiError, apiFetch } from "@/lib/api";

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("apiFetch", () => {
  it("sends JSON body, CSRF header and same-origin credentials", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse(200, { ok: true }));
    vi.stubGlobal("fetch", fetchMock);
    const result = await apiFetch<{ ok: boolean }>("/api/example", {
      method: "POST",
      body: { a: 1 },
      csrf: "csrf-token",
    });
    expect(result).toEqual({ ok: true });
    const [path, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(path).toBe("/api/example");
    expect(init.method).toBe("POST");
    expect(init.credentials).toBe("same-origin");
    expect(init.headers).toMatchObject({
      "Content-Type": "application/json",
      "X-Peergent-CSRF": "csrf-token",
    });
    expect(init.body).toBe('{"a":1}');
    vi.unstubAllGlobals();
  });

  it("does not set content-type on GET or DELETE without a body", async () => {
    const fetchMock = vi.fn().mockImplementation(() => Promise.resolve(jsonResponse(200, { ok: true })));
    vi.stubGlobal("fetch", fetchMock);
    await apiFetch("/api/a");
    await apiFetch("/api/b", { method: "DELETE" });
    for (const call of fetchMock.mock.calls) {
      const headers = (call[1] as RequestInit).headers as Record<string, string>;
      expect(headers["Content-Type"]).toBeUndefined();
      expect((call[1] as RequestInit).body).toBeUndefined();
    }
    vi.unstubAllGlobals();
  });

  it("parses error envelope into ApiError and dispatches unauthorized", async () => {
    const fetchMock = vi
      .fn()
      .mockImplementation(() =>
        Promise.resolve(jsonResponse(401, { error: { code: "unauthenticated", message: "Sign in" } })),
      );
    vi.stubGlobal("fetch", fetchMock);
    const listener = vi.fn();
    window.addEventListener("peergent:unauthorized", listener);
    await expect(apiFetch("/api/status")).rejects.toMatchObject({
      name: "ApiError",
      status: 401,
      code: "unauthenticated",
      message: "Sign in",
    });
    expect(listener).toHaveBeenCalledTimes(1);
    await expect(apiFetch("/api/session", { silent401: true })).rejects.toBeInstanceOf(ApiError);
    expect(listener).toHaveBeenCalledTimes(1);
    await expect(
      apiFetch("/api/auth/bootstrap", { method: "POST", body: {}, silent401: true }),
    ).rejects.toMatchObject({
      status: 401,
    });
    expect(listener).toHaveBeenCalledTimes(1);
    window.removeEventListener("peergent:unauthorized", listener);
    vi.unstubAllGlobals();
  });

  it("falls back to a generic message for non-JSON errors", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("boom", { status: 500 })));
    await expect(apiFetch("/api/x")).rejects.toMatchObject({
      status: 500,
      code: "request_failed",
      message: "Request failed (500)",
    });
    vi.unstubAllGlobals();
  });
});
