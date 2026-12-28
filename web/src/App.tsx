import { useEffect } from "react";
import { Navigate, Route, Routes, useNavigate } from "react-router-dom";
import { AppShell } from "@/components/AppShell";
import { PageHeader } from "@/components/PageHeader";
import { EventStreamProvider } from "@/providers/EventStreamProvider";
import { consumeReturnTo, useSession } from "@/providers/SessionProvider";
import { ConnectionsPage } from "@/pages/ConnectionsPage";
import { ConnectPage } from "@/pages/ConnectPage";
import { ConnectionPage } from "@/pages/ConnectionPage";
import { ApprovalsPage } from "@/pages/ApprovalsPage";
import { RulesPage } from "@/pages/RulesPage";
import { AuditPage } from "@/pages/AuditPage";
import { SystemPage } from "@/pages/SystemPage";
import { NotFoundPage } from "@/pages/NotFoundPage";
import { WelcomePage } from "@/pages/WelcomePage";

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
        <Routes>
          <Route path="/" element={<ConnectionsPage />} />
          <Route path="/connect" element={<ConnectPage />} />
          <Route path="/connections/:peer" element={<ConnectionPage />} />
          <Route path="/approvals" element={<ApprovalsPage />} />
          <Route path="/rules" element={<RulesPage />} />
          <Route path="/audit" element={<AuditPage />} />
          <Route path="/system" element={<SystemPage />} />
          <Route path="/connections" element={<Navigate to="/" replace />} />
          <Route path="*" element={<NotFoundPage />} />
        </Routes>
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

export function PlaceholderPage({ title }: { title: string }) {
  return (
    <div>
      <PageHeader title={title} description="This view is connected in an upcoming implementation slice." />
    </div>
  );
}
