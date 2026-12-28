import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  CircleHelp,
  Clock3,
  GitBranch,
  Menu,
  Monitor,
  Moon,
  ShieldCheck,
  Sun,
  Waypoints,
} from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { Link, NavLink, useLocation, useNavigate } from "react-router-dom";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  SheetContent,
} from "@/components/ui/dialog";
import { SimpleTooltip } from "@/components/ui/tooltip";
import { apiFetch } from "@/lib/api";
import { displaySafeLine } from "@/lib/display";
import type { PeersResponse, StatusView } from "@/lib/types";
import { cn, shortAgentId } from "@/lib/utils";
import { useLiveStatus } from "@/providers/EventStreamProvider";
import { useAuthenticatedSession, useSession } from "@/providers/SessionProvider";
import { useTheme } from "@/providers/ThemeProvider";

export const NAV_ITEMS = [
  { to: "/", label: "Connections", icon: Waypoints, key: "c", end: true },
  { to: "/approvals", label: "Approvals", icon: ShieldCheck, key: "a", end: false },
  { to: "/rules", label: "Rules", icon: GitBranch, key: "r", end: false },
  { to: "/audit", label: "Activity", icon: Activity, key: "l", end: false },
  { to: "/system", label: "System", icon: Monitor, key: "s", end: false },
] as const;

export const SHORTCUTS = [
  { keys: "g c", label: "Go to Connections" },
  { keys: "g a", label: "Go to Approvals" },
  { keys: "g r", label: "Go to Rules" },
  { keys: "g l", label: "Go to Activity" },
  { keys: "g s", label: "Go to System" },
  { keys: "?", label: "Show keyboard shortcuts" },
  { keys: "Esc", label: "Close dialogs and sheets" },
];

function isTypingTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || target.isContentEditable;
}

function ThemeButton() {
  const { theme, setTheme } = useTheme();
  const next = theme === "light" ? "dark" : theme === "dark" ? "system" : "light";
  const Icon = theme === "light" ? Sun : theme === "dark" ? Moon : Monitor;
  return (
    <SimpleTooltip label={`Theme: ${theme} (switch to ${next})`}>
      <Button
        variant="ghost"
        size="icon"
        aria-label={`Theme: ${theme}. Switch to ${next}`}
        onClick={() => setTheme(next)}
      >
        <Icon className="h-4 w-4" />
      </Button>
    </SimpleTooltip>
  );
}

function LiveIndicator() {
  const status = useLiveStatus();
  const live = status === "live";
  return (
    <span className="inline-flex items-center gap-1.5 font-mono text-[10px] tracking-[0.08em] text-muted uppercase">
      <span className={cn("h-1.5 w-1.5 rounded-full", live ? "bg-success" : "bg-warning")} aria-hidden />
      {live ? "Live" : "Reconnecting"}
    </span>
  );
}

function SidebarContent({ onNavigate }: { onNavigate?: () => void }) {
  const { session, logout } = useSession();
  const statusQuery = useQuery({
    queryKey: ["status"],
    queryFn: () => apiFetch<StatusView>("/api/status"),
    staleTime: 10_000,
  });
  const peersQuery = useQuery({
    queryKey: ["peers"],
    queryFn: () => apiFetch<PeersResponse>("/api/peers"),
    staleTime: 10_000,
  });
  const pending = statusQuery.data?.pendingApprovals ?? 0;
  const peers = peersQuery.data?.peers ?? [];
  return (
    <div className="flex h-full min-h-0 flex-col gap-5">
      <div className="flex items-center justify-between px-2">
        <Link to="/" onClick={onNavigate} className="flex items-center gap-2 text-ink no-underline">
          <span className="flex h-6 w-6 items-center justify-center rounded-[6px] bg-ink font-sans text-[12px] font-semibold text-panel">
            p
          </span>
          <span className="font-mono text-[13px] font-medium tracking-[0.08em] uppercase">peergent</span>
          <Badge tone="outline" className="px-1.5 py-0 font-mono text-[9px] tracking-[0.1em]">
            LOCAL
          </Badge>
        </Link>
      </div>
      <nav aria-label="Primary" className="flex flex-col gap-0.5">
        {NAV_ITEMS.map((item) => (
          <NavLink
            key={item.to}
            to={item.to}
            end={item.end}
            onClick={onNavigate}
            className={({ isActive }) =>
              cn(
                "flex items-center gap-2.5 rounded-[8px] px-2.5 py-2 text-[13px] font-medium transition-colors",
                isActive ? "bg-panel text-ink shadow-xs" : "text-muted hover:bg-hover hover:text-ink",
              )
            }
          >
            <item.icon className="h-4 w-4 shrink-0" strokeWidth={1.75} />
            <span className="flex-1">{item.label}</span>
            {item.to === "/approvals" && pending > 0 ? (
              <span className="rounded-full bg-warning-bg px-1.5 py-0.5 font-mono text-[10px] text-warning">
                {pending}
              </span>
            ) : null}
          </NavLink>
        ))}
      </nav>
      <div className="min-h-0 flex-1 overflow-y-auto">
        <div className="px-2.5 pb-1.5 font-mono text-[10px] tracking-[0.12em] text-muted uppercase">Connections</div>
        {peers.length === 0 ? (
          <div className="px-2.5 py-2 text-xs text-muted">No connections yet.</div>
        ) : (
          <div className="flex flex-col gap-0.5">
            {peers.map((peer) => (
              <NavLink
                key={peer.agentId}
                to={`/connections/${encodeURIComponent(peer.agentId)}`}
                onClick={onNavigate}
                className={({ isActive }) =>
                  cn(
                    "flex items-center gap-2 rounded-[8px] px-2.5 py-1.5 text-[13px] transition-colors",
                    isActive ? "bg-panel text-ink shadow-xs" : "text-muted hover:bg-hover hover:text-ink",
                  )
                }
              >
                <span
                  className={cn(
                    "h-1.5 w-1.5 shrink-0 rounded-full",
                    peer.state === "active" ? "bg-success" : peer.state === "paused" ? "bg-warning" : "bg-muted",
                  )}
                  aria-hidden
                />
                <span className="min-w-0 flex-1 truncate">{displaySafeLine(peer.displayName, 80)}</span>
                {peer.mode === "direct" ? (
                  <span className="font-mono text-[9px] tracking-[0.06em] text-warning uppercase">Direct</span>
                ) : null}
              </NavLink>
            ))}
          </div>
        )}
      </div>
      <div className="rounded-[10px] border border-border bg-panel/70 p-2.5">
        <div className="flex items-center justify-between gap-2">
          <div className="min-w-0">
            <div className="truncate text-[12px] font-medium text-ink">
              {session ? displaySafeLine(session.displayName, 80) : ""}
            </div>
            <div className="truncate font-mono text-[10px] text-muted">
              {session ? shortAgentId(session.agentId) : ""}
            </div>
          </div>
          <ThemeButton />
        </div>
        <div className="mt-2 flex items-center justify-between gap-2">
          <LiveIndicator />
          <button
            type="button"
            className="text-[11px] text-muted underline-offset-2 hover:text-ink hover:underline"
            onClick={() => void logout()}
          >
            Sign out
          </button>
        </div>
      </div>
    </div>
  );
}

export function AppShell({ children }: { children: ReactNode }) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const navigate = useNavigate();
  const location = useLocation();
  useAuthenticatedSession();

  useEffect(() => {
    let waitingForGo = false;
    let goTimer: number | undefined;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey) return;
      if (isTypingTarget(event.target)) return;
      if (event.key === "?") {
        event.preventDefault();
        setShortcutsOpen(true);
        return;
      }
      if (waitingForGo) {
        waitingForGo = false;
        window.clearTimeout(goTimer);
        const item = NAV_ITEMS.find((entry) => entry.key === event.key.toLowerCase());
        if (item) {
          event.preventDefault();
          navigate(item.to);
        }
        return;
      }
      if (event.key.toLowerCase() === "g") {
        waitingForGo = true;
        window.clearTimeout(goTimer);
        goTimer = window.setTimeout(() => {
          waitingForGo = false;
        }, 1200);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      window.clearTimeout(goTimer);
    };
  }, [navigate]);

  return (
    <div className="flex min-h-screen flex-col bg-canvas md:h-screen md:flex-row md:overflow-hidden md:p-2">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-[100] focus:rounded-[8px] focus:bg-ink focus:px-3 focus:py-2 focus:text-panel"
      >
        Skip to content
      </a>
      <aside className="hidden w-[240px] shrink-0 flex-col px-2 py-3 md:flex md:pr-3">
        <SidebarContent />
      </aside>
      <div className="flex items-center justify-between border-b border-border bg-panel px-3 py-2 md:hidden">
        <Button variant="ghost" size="icon" aria-label="Open navigation" onClick={() => setMobileOpen(true)}>
          <Menu className="h-4 w-4" />
        </Button>
        <Link to="/" className="flex items-center gap-2 text-ink no-underline">
          <span className="flex h-6 w-6 items-center justify-center rounded-[6px] bg-ink font-sans text-[12px] font-semibold text-panel">
            p
          </span>
          <span className="font-mono text-[13px] tracking-[0.08em] uppercase">peergent</span>
        </Link>
        <ThemeButton />
      </div>
      <Dialog open={mobileOpen} onOpenChange={setMobileOpen}>
        <SheetContent>
          <SidebarContent onNavigate={() => setMobileOpen(false)} />
        </SheetContent>
      </Dialog>
      <div className="flex min-h-0 min-w-0 flex-1 flex-col bg-panel md:rounded-[16px] md:border md:border-border md:shadow-xs md:overflow-hidden">
        <main
          id="main-content"
          key={location.pathname}
          className="min-h-0 flex-1 overflow-x-hidden px-4 py-5 sm:px-6 sm:py-6 md:overflow-y-auto lg:px-8"
        >
          <div className="mx-auto w-full max-w-[1200px]">{children}</div>
        </main>
      </div>
      <Dialog open={shortcutsOpen} onOpenChange={setShortcutsOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Keyboard shortcuts</DialogTitle>
            <DialogDescription>Shortcuts are ignored while typing in a field.</DialogDescription>
          </DialogHeader>
          <div className="divide-y divide-border rounded-[10px] border border-border">
            {SHORTCUTS.map((shortcut) => (
              <div key={shortcut.keys} className="flex items-center justify-between px-3 py-2">
                <span className="text-[13px] text-text">{shortcut.label}</span>
                <kbd className="rounded-[5px] border border-border-strong bg-surface px-1.5 py-0.5 font-mono text-[11px] text-ink">
                  {shortcut.keys}
                </kbd>
              </div>
            ))}
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}

export function ShortcutsHint() {
  return (
    <span className="inline-flex items-center gap-1 font-mono text-[10px] text-muted">
      <CircleHelp className="h-3 w-3" /> ? for shortcuts
    </span>
  );
}

export function InfoTimestamp({ ms }: { ms: number }) {
  return (
    <span className="inline-flex items-center gap-1 font-mono text-[11px] text-muted">
      <Clock3 className="h-3 w-3" />
      {new Date(ms).toISOString()}
    </span>
  );
}
