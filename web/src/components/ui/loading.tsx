import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

/**
 * Accessible loading wrapper: exposes a live status region with screen-reader
 * text instead of an `aria-label` on a role-less generic container.
 */
export function LoadingState({
  label,
  className,
  children,
}: {
  label: string;
  className?: string;
  children?: ReactNode;
}) {
  return (
    <div role="status" aria-live="polite" className={cn(className)}>
      <span className="sr-only">{label}</span>
      {children}
    </div>
  );
}
