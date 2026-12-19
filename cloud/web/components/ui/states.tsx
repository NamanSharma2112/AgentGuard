import type { ReactNode } from "react";
import { AlertTriangle, Inbox, Loader2, Lock } from "lucide-react";
import type { ApiError } from "@/lib/api";
import { cn } from "@/lib/utils";

export function Loading({ label = "Loading", className }: { label?: string; className?: string }) {
  return (
    <div role="status" className={cn("flex items-center justify-center gap-2 py-16 text-sm text-muted", className)}>
      <Loader2 className="size-4 animate-spin" aria-hidden />
      {label}…
    </div>
  );
}

export function Empty({ title, children, action, icon }: { title: string; children?: ReactNode; action?: ReactNode; icon?: ReactNode }) {
  return (
    <div className="flex flex-col items-center px-6 py-14 text-center">
      <div className="mb-3 grid size-10 place-items-center rounded-full bg-canvas text-muted">{icon ?? <Inbox className="size-5" aria-hidden />}</div>
      <h3 className="text-sm font-semibold text-ink">{title}</h3>
      {children && <div className="mt-1 max-w-md text-[13px] text-muted">{children}</div>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function ErrorState({ error, onRetry }: { error: ApiError; onRetry?: () => void }) {
  if (error.status === 402) {
    return (
      <Empty title="Not included in your plan" icon={<Lock className="size-5" aria-hidden />}>
        {error.message}
      </Empty>
    );
  }
  return (
    <div role="alert" className="flex flex-col items-center px-6 py-14 text-center">
      <div className="mb-3 grid size-10 place-items-center rounded-full bg-bad-bg text-bad">
        <AlertTriangle className="size-5" aria-hidden />
      </div>
      <h3 className="text-sm font-semibold text-ink">{error.status === 404 ? "Not found" : error.status === 403 ? "You don't have access to this" : "Something went wrong"}</h3>
      <p className="mt-1 max-w-md text-[13px] text-muted">{error.message}</p>
      {onRetry && error.status !== 404 && error.status !== 403 && (
        <button onClick={onRetry} className="mt-4 text-sm font-medium text-accent hover:underline">
          Try again
        </button>
      )}
    </div>
  );
}

export function Notice({ tone = "info", children, className }: { tone?: "info" | "warn" | "bad" | "ok"; children: ReactNode; className?: string }) {
  const tones = {
    info: "border-line bg-canvas text-ink-2",
    warn: "border-warn/25 bg-warn-bg text-warn",
    bad: "border-bad/25 bg-bad-bg text-bad",
    ok: "border-ok/25 bg-ok-bg text-ok",
  };
  return <div role={tone === "bad" ? "alert" : undefined} className={cn("rounded-md border px-3.5 py-2.5 text-[13px]", tones[tone], className)}>{children}</div>;
}

/** Labels anything that only exists in development or demo mode. */
export function DevLabel({ children }: { children: ReactNode }) {
  return <span className="inline-flex items-center rounded border border-dashed border-warn/60 bg-warn-bg px-1.5 py-0.5 text-[11px] font-semibold uppercase tracking-wide text-warn">{children}</span>;
}
