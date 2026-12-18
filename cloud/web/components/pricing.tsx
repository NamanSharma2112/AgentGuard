import { Check, Minus } from "lucide-react";
import type { Plan } from "@/types/api";
import { cn, money } from "@/lib/utils";

export const featureLabels: Record<string, string> = {
  automatic_scans: "Push and scheduled scans",
  policies: "Organization and repository policies",
  custom_rules: "Custom YAML rules",
  audit_log: "Audit log",
  notifications_email: "Email notifications",
};

function limit(n: number, unit: string) {
  return `${n.toLocaleString("en")} ${unit}`;
}

export function PlanCard({ plan, current, action, highlight }: { plan: Plan; current?: boolean; action?: React.ReactNode; highlight?: boolean }) {
  return (
    <div className={cn("flex flex-col rounded-lg border bg-surface p-5", highlight ? "border-accent shadow-[0_0_0_1px_var(--color-accent)]" : "border-line")}>
      <div className="flex items-center justify-between">
        <h3 className="font-semibold text-ink">{plan.name}</h3>
        {current && <span className="rounded bg-accent-soft px-1.5 py-0.5 text-[11px] font-semibold text-accent">Current plan</span>}
      </div>
      <p className="mt-1 min-h-10 text-[13px] text-muted">{plan.description}</p>
      <div className="mt-3 flex items-baseline gap-1">
        <span className="tabular text-3xl font-semibold tracking-tight">{plan.price_cents === 0 ? "Free" : money(plan.price_cents, plan.currency)}</span>
        {plan.price_cents > 0 && <span className="text-[13px] text-muted">/ {plan.billing_interval}</span>}
      </div>
      <ul className="mt-4 space-y-1.5 text-[13px] text-ink-2">
        <li>{limit(plan.limits.max_repositories, "monitored repositories")}</li>
        <li>{limit(plan.limits.max_scans_per_month, "scans per month")}</li>
        <li>{limit(plan.limits.max_members, "members")}</li>
        <li>{plan.limits.history_days} days of history</li>
      </ul>
      <ul className="mt-3 space-y-1.5 border-t border-line pt-3 text-[13px]">
        {Object.entries(featureLabels).map(([key, label]) => {
          const on = Boolean(plan.features?.[key]);
          return (
            <li key={key} className={cn("flex items-center gap-2", on ? "text-ink-2" : "text-muted/70")}>
              {on ? <Check className="size-3.5 text-accent" aria-label="Included" /> : <Minus className="size-3.5" aria-label="Not included" />}
              {label}
            </li>
          );
        })}
      </ul>
      {action && <div className="mt-5 pt-1">{action}</div>}
    </div>
  );
}
