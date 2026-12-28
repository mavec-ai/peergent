import { BellRing, Radio, ShieldAlert } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import type { PeerState, RelationshipMode, TrustPreset } from "@/lib/types";
import { stateLabel } from "@/lib/utils";

export function PeerStateBadge({ state }: { state: PeerState | string }) {
  switch (state) {
    case "active":
      return <Badge tone="success">{stateLabel(state)}</Badge>;
    case "paused":
      return <Badge tone="warning">Paused · detached</Badge>;
    case "revoked":
      return <Badge tone="danger">Revoked</Badge>;
    case "expired":
      return <Badge tone="neutral">Expired</Badge>;
    case "pending":
    case "accepted":
    case "connecting":
      return <Badge tone="info">{stateLabel(state)}</Badge>;
    default:
      return <Badge>{stateLabel(state)}</Badge>;
  }
}

export function ModeBadge({ mode }: { mode: RelationshipMode }) {
  if (mode === "direct") {
    return (
      <Badge tone="warning">
        <ShieldAlert className="h-3 w-3" />
        Direct
      </Badge>
    );
  }
  return <Badge tone="outline">Mediated</Badge>;
}

export function PresetBadge({ preset }: { preset: TrustPreset }) {
  return <Badge tone="neutral">{preset.charAt(0).toUpperCase() + preset.slice(1)} preset</Badge>;
}

export function InboundListenerBadge({ active }: { active: boolean }) {
  if (active) {
    return (
      <Badge tone="success">
        <Radio className="h-3 w-3" />
        Inbound listener active
      </Badge>
    );
  }
  return (
    <Badge tone="warning">
      <BellRing className="h-3 w-3" />
      No inbound listener
    </Badge>
  );
}
