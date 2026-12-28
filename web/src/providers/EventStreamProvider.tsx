import { useQueryClient } from "@tanstack/react-query";
import { createContext, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";

export type LiveStatus = "live" | "reconnecting";

const EventStreamContext = createContext<{ status: LiveStatus }>({ status: "reconnecting" });

export function EventStreamProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient();
  const [status, setStatus] = useState<LiveStatus>("reconnecting");
  const statusRef = useRef<LiveStatus>(status);
  statusRef.current = status;

  useEffect(() => {
    let closed = false;
    let source: EventSource | null = null;
    let retryTimer: number | undefined;

    const invalidate = () => {
      void queryClient.invalidateQueries();
    };

    const connect = () => {
      if (closed) return;
      if (typeof EventSource === "undefined") {
        setStatus("reconnecting");
        return;
      }
      source = new EventSource("/api/events", { withCredentials: true });
      source.onopen = () => setStatus("live");
      source.addEventListener("ready", () => {
        setStatus("live");
        invalidate();
      });
      source.addEventListener("change", invalidate);
      source.onerror = () => {
        setStatus("reconnecting");
        // EventSource reconnects automatically; a manual retry timer covers a
        // closed stream if the browser gives up.
        if (source && source.readyState === EventSource.CLOSED) {
          source.close();
          source = null;
          window.clearTimeout(retryTimer);
          retryTimer = window.setTimeout(connect, 3_000);
        }
      };
    };

    connect();
    const fallback = window.setInterval(() => {
      if (statusRef.current !== "live") invalidate();
    }, 10_000);

    return () => {
      closed = true;
      window.clearTimeout(retryTimer);
      window.clearInterval(fallback);
      source?.close();
    };
  }, [queryClient]);

  const value = useMemo(() => ({ status }), [status]);
  return <EventStreamContext.Provider value={value}>{children}</EventStreamContext.Provider>;
}

export function useLiveStatus(): LiveStatus {
  return useContext(EventStreamContext).status;
}
