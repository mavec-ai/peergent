import type { ComponentPropsWithoutRef, Ref } from "react";
import { cn } from "@/lib/utils";

export function Input({ className, ref, ...props }: ComponentPropsWithoutRef<"input"> & { ref?: Ref<HTMLInputElement> }) {
  return (
    <input
      ref={ref}
      className={cn(
        "h-9 w-full rounded-[8px] border border-border-strong bg-panel px-3 text-[13px] text-ink placeholder:text-muted focus-visible:border-focus disabled:cursor-not-allowed disabled:opacity-60",
        className,
      )}
      {...props}
    />
  );
}

export function Textarea({
  className,
  ref,
  ...props
}: ComponentPropsWithoutRef<"textarea"> & { ref?: Ref<HTMLTextAreaElement> }) {
  return (
    <textarea
      ref={ref}
      className={cn(
        "min-h-20 w-full rounded-[8px] border border-border-strong bg-panel px-3 py-2 text-[13px] leading-5 text-ink placeholder:text-muted focus-visible:border-focus disabled:cursor-not-allowed disabled:opacity-60",
        className,
      )}
      {...props}
    />
  );
}

export function Label({ className, ...props }: ComponentPropsWithoutRef<"label">) {
  return <label className={cn("block text-xs font-medium text-text", className)} {...props} />;
}
