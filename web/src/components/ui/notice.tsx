import { AlertTriangle, CheckCircle2, Info, XCircle } from "lucide-react";
import type { HTMLAttributes, ReactNode } from "react";
import { cn } from "@/lib/utils";

export type NoticeTone = "info" | "success" | "warning" | "danger";

const styles: Record<NoticeTone, string> = {
  info: "border-info-border bg-info-bg text-text",
  success: "border-success-border bg-success-bg text-text",
  warning: "border-warning-border bg-warning-bg text-text",
  danger: "border-danger-border bg-danger-bg text-text",
};

const icons: Record<NoticeTone, ReactNode> = {
  info: <Info className="mt-0.5 h-4 w-4 shrink-0 text-focus" />,
  success: <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-success" />,
  warning: <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warning" />,
  danger: <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-danger" />,
};

export function Notice({
  tone = "info",
  title,
  children,
  className,
  ...props
}: HTMLAttributes<HTMLDivElement> & { tone?: NoticeTone; title?: string }) {
  return (
    <div
      role={tone === "danger" || tone === "warning" ? "alert" : "status"}
      className={cn("flex items-start gap-2.5 rounded-[10px] border px-3 py-2.5 text-[13px] leading-5", styles[tone], className)}
      {...props}
    >
      {icons[tone]}
      <div className="min-w-0 flex-1 space-y-1">
        {title ? <div className="font-medium text-ink">{title}</div> : null}
        <div className="min-w-0 break-words">{children}</div>
      </div>
    </div>
  );
}
