import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatUtc(ms: number): string {
  return new Date(ms).toISOString();
}

export function formatRelative(ms: number, now = Date.now()): string {
  const diff = ms - now;
  const abs = Math.abs(diff);
  const units: [Intl.RelativeTimeFormatUnit, number][] = [
    ["year", 31_536_000_000],
    ["month", 2_592_000_000],
    ["day", 86_400_000],
    ["hour", 3_600_000],
    ["minute", 60_000],
    ["second", 1000],
  ];
  const formatter = new Intl.RelativeTimeFormat("en", { numeric: "auto" });
  for (const [unit, unitMs] of units) {
    if (abs >= unitMs || unit === "second") {
      return formatter.format(Math.round(diff / unitMs), unit);
    }
  }
  return "";
}

export function truncateMiddle(value: string, max = 24): string {
  if (value.length <= max) return value;
  const head = Math.ceil((max - 1) / 2);
  const tail = Math.floor((max - 1) / 2);
  return `${value.slice(0, head)}…${value.slice(-tail)}`;
}

export function shortAgentId(value: string): string {
  if (value.length <= 14) return value;
  return `${value.slice(0, 10)}…${value.slice(-4)}`;
}

export function effectLabel(effect: "allow" | "deny" | "ask"): string {
  switch (effect) {
    case "allow":
      return "Allow";
    case "deny":
      return "Deny";
    case "ask":
      return "Ask before sending";
  }
}

export function effectMeaning(effect: "allow" | "deny" | "ask"): string {
  switch (effect) {
    case "allow":
      return "Records consent for matching scope. Rules never authorize or auto-send a message; every free-text draft still waits for human approval.";
    case "deny":
      return "Records that matching scope is not permitted. It never authorizes sending.";
    case "ask":
      return "Marks matching drafts for human review. Every free-text draft already waits for human approval; nothing auto-sends.";
  }
}

export function expiryLabel(expiresAtMs: number | null, basis: string, now = Date.now()): string {
  if (expiresAtMs === null) return "Permanent";
  const suffix = basis === "default_24h" ? " (default 24h)" : "";
  return `${formatUtc(expiresAtMs)} · ${formatRelative(expiresAtMs, now)}${suffix}`;
}

export function stateLabel(state: string): string {
  return state.charAt(0).toUpperCase() + state.slice(1);
}

export function originLabel(origin: ProposalOriginView): string {
  switch (origin.kind) {
    case "authoring":
      return "Natural language";
    case "setup":
      return `Setup option ${origin.option}`;
    case "promotion":
      return `Promotion of ${origin.approvalIds.length} approval(s)`;
    case "edit":
      return "Edited revision";
  }
}

type ProposalOriginView =
  | { kind: "authoring" }
  | { kind: "setup"; option: number }
  | { kind: "promotion"; approvalIds: string[] }
  | { kind: "edit"; previousProposalId: string };

export function isAbortError(error: unknown): boolean {
  return error instanceof DOMException && error.name === "AbortError";
}
