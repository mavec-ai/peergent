import type { SessionInfo } from "./types";

export class ApiError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

export interface ApiOptions {
  method?: string;
  body?: unknown;
  csrf?: string;
  signal?: AbortSignal;
  silent401?: boolean;
}

export async function apiFetch<T>(path: string, options: ApiOptions = {}): Promise<T> {
  const method = options.method ?? "GET";
  const headers: Record<string, string> = { Accept: "application/json" };
  let body: string | undefined;
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(options.body);
  } else if (method !== "GET" && method !== "HEAD" && method !== "DELETE") {
    headers["Content-Type"] = "application/json";
    body = "{}";
  }
  if (options.csrf) {
    headers["X-Peergent-CSRF"] = options.csrf;
  }
  const response = await fetch(path, {
    method,
    headers,
    body,
    credentials: "same-origin",
    signal: options.signal,
  });
  if (!response.ok) {
    let code = "request_failed";
    let message = `Request failed (${response.status})`;
    try {
      const payload = (await response.json()) as { error?: { code?: string; message?: string } };
      if (payload.error?.code) code = payload.error.code;
      if (payload.error?.message) message = payload.error.message;
    } catch {
      // Keep the generic message when the body is not a JSON error envelope.
    }
    if (response.status === 401 && !options.silent401) {
      window.dispatchEvent(new CustomEvent("peergent:unauthorized"));
    }
    throw new ApiError(response.status, code, message);
  }
  if (response.status === 204) {
    return undefined as T;
  }
  return (await response.json()) as T;
}

export interface BootstrapResponse extends SessionInfo {}

export function bootstrap(token: string): Promise<BootstrapResponse> {
  return apiFetch<BootstrapResponse>("/api/auth/bootstrap", {
    method: "POST",
    body: { token },
    silent401: true,
  });
}

export function fetchSession(): Promise<SessionInfo> {
  return apiFetch<SessionInfo>("/api/session", { silent401: true });
}

export function logoutRequest(csrfToken: string): Promise<{ ok: boolean }> {
  return apiFetch<{ ok: boolean }>("/api/auth/logout", {
    method: "POST",
    body: {},
    csrf: csrfToken,
    silent401: true,
  });
}

export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    return error.code && !error.message.includes(error.code)
      ? `${error.message} (${error.code})`
      : error.message;
  }
  if (error instanceof Error) return error.message;
  return "Request failed.";
}
