"use client";

import { useState } from "react";
import type { Billing } from "@/types/api";
import { api, ApiError } from "@/lib/api";
import { PlanCard } from "@/components/pricing";
import { Button } from "@/components/ui/button";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { DevLabel, Notice } from "@/components/ui/states";
import { cn, dateTime } from "@/lib/utils";

function Usage({ label, used, max }: { label: string; used: number; max: number }) {
  const pct = Math.min(100, Math.round((used / Math.max(1, max)) * 100));
  return (
    <div>
      <div className="flex justify-between text-[13px]"><span className="text-ink-2">{label}</span><span className="tabular font-medium">{used.toLocaleString("en")} / {max.toLocaleString("en")}</span></div>
      <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-canvas" role="meter" aria-label={label} aria-valuenow={used} aria-valuemin={0} aria-valuemax={max}>
        <div className={cn("h-full rounded-full", pct >= 100 ? "bg-bad" : pct >= 80 ? "bg-sev-high" : "bg-accent")} style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}

export function BillingView({ slug, data, checkoutResult }: { slug: string; data: Billing; checkoutResult?: string | null }) {
  const [busy, setBusy] = useState<string>();
  const [error, setError] = useState<string>();
  const configured = data.provider !== "none";
  const mock = data.provider === "mock";
  const sub = data.subscription;

  async function go(kind: "checkout" | "portal", planId?: string) {
    setBusy(planId ?? kind);
    setError(undefined);
    try {
      const { url } = await api<{ url: string }>(`/orgs/${slug}/billing/${kind}`, { method: "POST", body: kind === "checkout" ? { plan_id: planId } : {} });
      window.location.assign(url);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Couldn't open billing.");
      setBusy(undefined);
    }
  }

  return (
    <div className="space-y-5">
      {checkoutResult === "success" && <Notice tone="ok">Checkout complete. Your plan updates as soon as the payment provider confirms it.</Notice>}
      {!configured && (
        <Notice tone="warn">
          No payment provider is configured on this deployment, so plans can&apos;t be purchased or changed here. Your organization stays on its current plan. See docs/billing-configuration.md.
        </Notice>
      )}
      {mock && (
        <Notice tone="warn">
          <span className="mr-2"><DevLabel>Mock billing</DevLabel></span>
          This deployment uses the development billing provider. Checkout is simulated and no payment is taken. It is refused in production.
        </Notice>
      )}
      {error && <Notice tone="bad">{error}</Notice>}

      <div className="grid gap-5 lg:grid-cols-3">
        <Card>
          <CardHeader title="Current plan" />
          <CardBody className="space-y-2 text-[13px]">
            <div className="text-xl font-semibold">{data.plan.name}</div>
            <div className="text-ink-2">Status: <span className="font-medium capitalize">{sub.status.replace("_", " ")}</span>{sub.provider && sub.provider !== "none" && <span className="text-muted"> · via {sub.provider}</span>}</div>
            {sub.current_period_end && <div className="text-ink-2">{sub.cancel_at_period_end ? "Ends" : "Renews"} {dateTime(sub.current_period_end)}</div>}
            {sub.status === "past_due" && <Notice tone="bad">The last payment failed. Update your payment method to keep paid features.</Notice>}
            {configured && data.can_manage && data.plan.price_cents > 0 && (
              <Button variant="secondary" size="sm" className="mt-2" busy={busy === "portal"} onClick={() => void go("portal")}>Manage billing</Button>
            )}
          </CardBody>
        </Card>
        <Card className="lg:col-span-2">
          <CardHeader title="Usage" description="Scan usage resets at the start of each calendar month (UTC)." />
          <CardBody className="grid gap-5 sm:grid-cols-3">
            <Usage label="Monitored repositories" used={data.usage.monitored_repositories} max={data.plan.limits.max_repositories} />
            <Usage label="Scans this month" used={data.usage.scans_this_month} max={data.plan.limits.max_scans_per_month} />
            <Usage label="Members" used={data.usage.members} max={data.plan.limits.max_members} />
          </CardBody>
        </Card>
      </div>

      <div>
        <h2 className="mb-3 text-sm font-semibold">Plans</h2>
        <div className="grid gap-4 md:grid-cols-3">
          {data.plans.map((p) => {
            const current = p.id === data.plan.id;
            let action: React.ReactNode = null;
            if (!current && p.price_cents > 0) {
              action = data.can_manage ? (
                <Button className="w-full" variant={p.id === "team" ? "primary" : "secondary"} disabled={!configured} busy={busy === p.id} onClick={() => void go("checkout", p.id)}>
                  {configured ? `Switch to ${p.name}` : "Unavailable"}
                </Button>
              ) : <p className="text-center text-xs text-muted">Only owners can change the plan.</p>;
            }
            return <PlanCard key={p.id} plan={p} current={current} action={action} highlight={current} />;
          })}
        </div>
      </div>
    </div>
  );
}
