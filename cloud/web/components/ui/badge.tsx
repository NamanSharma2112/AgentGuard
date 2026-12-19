import type { HTMLAttributes } from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";
import type { FindingStatus, ScanStatus, Severity } from "@/types/api";

const badge = cva("inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11.5px] font-medium leading-4 whitespace-nowrap", {
  variants: {
    tone: {
      neutral: "bg-sev-info-bg text-ink-2",
      outline: "border border-line-strong text-ink-2",
      accent: "bg-accent-soft text-accent",
      ok: "bg-ok-bg text-ok",
      warn: "bg-warn-bg text-warn",
      bad: "bg-bad-bg text-bad",
      critical: "bg-sev-critical-bg text-sev-critical",
      high: "bg-sev-high-bg text-sev-high",
      medium: "bg-sev-medium-bg text-sev-medium",
      low: "bg-sev-low-bg text-sev-low",
      info: "bg-sev-info-bg text-sev-info",
      dev: "border border-dashed border-warn/60 bg-warn-bg text-warn",
    },
  },
  defaultVariants: { tone: "neutral" },
});

export function Badge({ className, tone, ...p }: HTMLAttributes<HTMLSpanElement> & VariantProps<typeof badge>) {
  return <span className={cn(badge({ tone }), className)} {...p} />;
}

const sevLabel: Record<Severity, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <Badge tone={severity}>
      <span className="size-1.5 rounded-full bg-current" aria-hidden />
      {sevLabel[severity]}
    </Badge>
  );
}

const findingTone: Record<FindingStatus, VariantProps<typeof badge>["tone"]> = { open: "bad", resolved: "ok", dismissed: "neutral", accepted_risk: "warn" };
const findingLabel: Record<FindingStatus, string> = { open: "Open", resolved: "Resolved", dismissed: "Dismissed", accepted_risk: "Accepted risk" };

export function FindingStatusBadge({ status }: { status: FindingStatus }) {
  return <Badge tone={findingTone[status]}>{findingLabel[status]}</Badge>;
}

export function findingStatusLabel(s: FindingStatus) {
  return findingLabel[s];
}

const scanTone: Record<ScanStatus, VariantProps<typeof badge>["tone"]> = { queued: "outline", running: "accent", completed: "ok", failed: "bad", cancelled: "neutral" };

export function ScanStatusBadge({ status, retrying }: { status: ScanStatus | null; retrying?: boolean }) {
  if (!status) return <Badge tone="outline">Never scanned</Badge>;
  const label = retrying ? "Retrying" : status[0].toUpperCase() + status.slice(1);
  return (
    <Badge tone={retrying ? "warn" : scanTone[status]}>
      {status === "running" && <span className="size-1.5 animate-pulse rounded-full bg-current" aria-hidden />}
      {label}
    </Badge>
  );
}
