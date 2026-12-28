import { KeyRound, Lock, Terminal } from "lucide-react";
import { Notice } from "@/components/ui/notice";
import { useSession } from "@/providers/SessionProvider";

export function WelcomePage() {
  const { status, error, loginError } = useSession();
  const expired = status === "expired";
  return (
    <main className="flex min-h-screen items-center justify-center bg-canvas px-4 py-10">
      <div className="w-full max-w-md rounded-[16px] border border-border bg-panel p-7 shadow-xs sm:p-8">
        <div className="mb-6 flex items-center gap-2 font-mono text-[13px] tracking-[0.08em] text-ink uppercase">
          <span className="flex h-7 w-7 items-center justify-center rounded-[7px] bg-ink font-sans text-[13px] font-semibold tracking-normal text-panel">
            p
          </span>
          peergent
          <span className="rounded-full border border-border px-2 py-0.5 text-[10px] tracking-[0.12em] text-muted">
            LOCAL
          </span>
        </div>
        <h1 className="font-serif text-[30px] leading-[1.15] font-normal tracking-[-0.02em] text-ink">
          {expired ? "Session ended" : "Human control plane"}
        </h1>
        <p className="mt-3 text-[14px] leading-6 text-muted">
          {expired
            ? "Your local web session expired or was signed out."
            : "Open the one-time sign-in link printed by `peergent web`. The link is local, expires in 10 minutes, and can be used once."}
        </p>
        {error ? (
          <Notice tone="danger" className="mt-5">
            {error}
          </Notice>
        ) : null}
        {expired && !error ? (
          <Notice tone="info" className="mt-5">
            In the <code className="font-mono text-xs">peergent web</code> terminal, type{" "}
            <code className="font-mono text-xs font-semibold text-ink">link</code> and press Enter for a fresh
            one-time link.
          </Notice>
        ) : null}
        {!expired && !loginError ? (
          <div className="mt-6 space-y-3 rounded-[12px] border border-border bg-surface p-4 text-[13px] text-text">
            <div className="flex items-start gap-2.5">
              <Terminal className="mt-0.5 h-4 w-4 shrink-0 text-muted" />
              <div>
                <div className="font-medium text-ink">Start the local server</div>
                <code className="mt-1 block font-mono text-xs text-muted">peergent web</code>
              </div>
            </div>
            <div className="flex items-start gap-2.5">
              <KeyRound className="mt-0.5 h-4 w-4 shrink-0 text-muted" />
              <div>
                <div className="font-medium text-ink">Open the printed sign-in link</div>
                <div className="text-muted">The token lives in the URL fragment and never reaches server logs.</div>
              </div>
            </div>
            <div className="flex items-start gap-2.5">
              <Lock className="mt-0.5 h-4 w-4 shrink-0 text-muted" />
              <div>
                <div className="font-medium text-ink">Loopback only by default</div>
                <div className="text-muted">
                  Remote access requires an explicit <code className="font-mono text-xs">--public-url https://…</code>{" "}
                  tunnel.
                </div>
              </div>
            </div>
          </div>
        ) : null}
        <p className="mt-6 font-mono text-[11px] text-muted">
          No telemetry · No cloud account · Human approval stays human
        </p>
      </div>
    </main>
  );
}
