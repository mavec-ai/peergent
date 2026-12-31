import { Suspense, lazy, useEffect } from "react";
import { Navigate, Route, Routes, useNavigate } from "react-router-dom";
import { AppShell } from "@/components/AppShell";
import { EventStreamProvider } from "@/providers/EventStreamProvider";
import { consumeReturnTo, useSession } from "@/providers/SessionProvider";
import { ConnectionsPage } from "@/pages/ConnectionsPage";
import { WelcomePage } from "@/pages/WelcomePage";
import { LoadingState } from "@/components/ui/loading";

// Route-level code splitting keeps the initial bundle small without fragile
// manualChunks heuristics (which can reorder React module initialization).
const ConnectPage = lazy(() => import("@/pages/ConnectPage").then((module) => ({ default: module.ConnectPage })));
const ConnectionPage = lazy(() =>
  import("@/pages/ConnectionPage").then((module) => ({ default: module.ConnectionPage })),
);
const ApprovalsPage = lazy(() =>
  import("@/pages/ApprovalsPage").then((module) => ({ default: module.ApprovalsPage })),
);
const RulesPage = lazy(() => import("@/pages/RulesPage").then((module) => ({ default: module.RulesPage })));
const TemplatesPage = lazy(() =>
  import("@/pages/TemplatesPage").then((module) => ({ default: module.TemplatesPage })),
);
const AuditPage = lazy(() => import("@/pages/AuditPage").then((module) => ({ default: module.AuditPage })));
const SystemPage = lazy(() => import("@/pages/SystemPage").then((module) => ({ default: module.SystemPage })));
const NotFoundPage = lazy(() =>
  import("@/pages/NotFoundPage").then((module) => ({ default: module.NotFoundPage })),
);

function LoadingSplash() {
  return (
    <div className="flex min-h-screen items-center justify-center bg-canvas">
      <div className="flex flex-col items-center gap-3">
        <span className="flex h-9 w-9 items-center justify-center rounded-[9px] bg-ink font-sans text-[16px] font-semibold text-panel">
          p
        </span>
        <div className="font-mono text-[11px] tracking-[0.12em] text-muted uppercase">Connecting…</div>
      </div>
    </div>
  );
}

function AuthenticatedApp() {
  const navigate = useNavigate();
  useEffect(() => {
    const target = consumeReturnTo();
    if (target) navigate(target, { replace: true });
  }, [navigate]);
  return (
    <EventStreamProvider>
      <AppShell>
        <Suspense
          fallback={
            <LoadingState label="Loading page" className="space-y-3">
              <div className="h-9 w-48 animate-pulse rounded-[8px] bg-surface" />
              <div className="h-48 animate-pulse rounded-[12px] border border-border bg-panel" />
            </LoadingState>
          }
        >
          <Routes>
            <Route path="/" element={<ConnectionsPage />} />
            <Route path="/connect" element={<ConnectPage />} />
            <Route path="/connections/:peer" element={<ConnectionPage />} />
            <Route path="/approvals" element={<ApprovalsPage />} />
            <Route path="/rules" element={<RulesPage />} />
            <Route path="/templates" element={<TemplatesPage />} />
            <Route path="/audit" element={<AuditPage />} />
            <Route path="/system" element={<SystemPage />} />
            <Route path="/connections" element={<Navigate to="/" replace />} />
            <Route path="*" element={<NotFoundPage />} />
          </Routes>
        </Suspense>
      </AppShell>
    </EventStreamProvider>
  );
}

export function App() {
  const { status } = useSession();
  if (status === "loading") return <LoadingSplash />;
  if (status !== "authenticated") return <WelcomePage />;
  return <AuthenticatedApp />;
}
