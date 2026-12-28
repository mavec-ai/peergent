import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { ApiError, bootstrap, fetchSession, logoutRequest } from "@/lib/api";
import type { SessionInfo } from "@/lib/types";

export type SessionStatus = "loading" | "authenticated" | "unauthenticated" | "expired";

interface SessionContextValue {
  status: SessionStatus;
  session: SessionInfo | null;
  error: string | null;
  loginError: boolean;
  logout: () => Promise<void>;
}

const SessionContext = createContext<SessionContextValue | null>(null);
const RETURN_TO_KEY = "peergent.returnTo";

function consumeBootstrapToken(): string | null {
  const hash = window.location.hash;
  if (!hash.startsWith("#bootstrap=")) return null;
  const token = hash.slice("#bootstrap=".length);
  const returnTo = `${window.location.pathname}${window.location.search}`;
  if (returnTo && returnTo !== "/") {
    try {
      window.sessionStorage.setItem(RETURN_TO_KEY, returnTo);
    } catch {
      // Session storage may be unavailable; the default redirect still works.
    }
  }
  window.history.replaceState(null, "", `${window.location.pathname}${window.location.search}`);
  return token;
}

export function consumeReturnTo(): string | null {
  try {
    const value = window.sessionStorage.getItem(RETURN_TO_KEY);
    window.sessionStorage.removeItem(RETURN_TO_KEY);
    if (value && value.startsWith("/") && !value.startsWith("//") && value !== "/") {
      return value;
    }
  } catch {
    // Ignore storage errors.
  }
  return null;
}

export function SessionProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<SessionStatus>("loading");
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loginError, setLoginError] = useState(false);
  const startedRef = useRef(false);

  useEffect(() => {
    if (startedRef.current) return;
    startedRef.current = true;
    const initialize = async () => {
      const token = consumeBootstrapToken();
      try {
        if (token) {
          const info = await bootstrap(token);
          setSession(info);
          setStatus("authenticated");
          setError(null);
          return;
        }
        const info = await fetchSession();
        setSession(info);
        setStatus("authenticated");
        setError(null);
      } catch (caught) {
        setSession(null);
        if (caught instanceof ApiError) {
          if (token) {
            setLoginError(true);
            setError(
              "This sign-in link is invalid, expired, or already used. In the `peergent web` terminal, type `link` and press Enter for a fresh link.",
            );
          } else {
            setError(null);
          }
        } else {
          setError("Could not reach the local Peergent web server.");
        }
        setStatus("unauthenticated");
      }
    };
    void initialize();
  }, []);

  useEffect(() => {
    const onUnauthorized = () => {
      setSession(null);
      setStatus("expired");
    };
    window.addEventListener("peergent:unauthorized", onUnauthorized);
    return () => window.removeEventListener("peergent:unauthorized", onUnauthorized);
  }, []);

  const logout = useCallback(async () => {
    const csrf = session?.csrfToken;
    setSession(null);
    setStatus("expired");
    if (csrf) {
      try {
        await logoutRequest(csrf);
      } catch {
        // The local UI has already dropped the session; the server may have
        // already expired it.
      }
    }
  }, [session]);

  const value = useMemo(
    () => ({ status, session, error, loginError, logout }),
    [status, session, error, loginError, logout],
  );
  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession(): SessionContextValue {
  const ctx = useContext(SessionContext);
  if (!ctx) throw new Error("useSession must be used inside SessionProvider");
  return ctx;
}

export function useAuthenticatedSession(): { session: SessionInfo; csrf: string } {
  const ctx = useSession();
  if (!ctx.session) throw new Error("Authenticated session is required");
  return { session: ctx.session, csrf: ctx.session.csrfToken };
}
