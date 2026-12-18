"use client";

import Link from "next/link";
import { ArrowRight } from "lucide-react";
import { Github } from "@/components/github-icon";
import { useOrg } from "@/components/org-context";
import { ScanTable } from "@/components/scan-table";
import { TrendChart } from "@/components/trend-chart";
import { buttonVariants } from "@/components/ui/button";
import { Card, CardBody, CardHeader, PageHeader, Stat } from "@/components/ui/card";
import { Empty, ErrorState, Loading } from "@/components/ui/states";
import { useApi } from "@/hooks/use-api";
import { orgPath } from "@/lib/api";
import { describeAudit } from "@/lib/audit";
import type { Overview } from "@/types/api";
import { relativeTime } from "@/lib/utils";

export default function OverviewPage() {
  const { slug, detail } = useOrg();
  const { data, error, loading, reload } = useApi<Overview>(`/orgs/${slug}/overview`, { pollMs: 15000 });

  if (loading) return <Loading />;
  if (error) return <ErrorState error={error} onRetry={reload} />;
  if (!data) return null;
  const s = data.stats;

  if (s.installations === 0 && s.repositories_total === 0) {
    return (
      <>
        <PageHeader title="Overview" />
        <Card>
          <Empty title="Connect GitHub to start scanning" icon={<Github className="size-5" />}
            action={<Link href={orgPath(slug, "/repositories")} className={buttonVariants()}>Connect GitHub <ArrowRight /></Link>}>
            Install the AgentGuard GitHub App on the repositories you want to monitor. It asks for read-only access to contents and metadata.
          </Empty>
        </Card>
      </>
    );
  }

  return (
    <>
      <PageHeader title="Overview" description={`${detail.organization.name} · ${detail.plan.name} plan`} />
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Stat label="Open findings" value={s.open_findings} hint={`${s.resolved} resolved · ${s.dismissed} dismissed`} />
        <Stat label="Critical and high" value={s.open_critical + s.open_high} tone={s.open_critical ? "bad" : s.open_high ? "warn" : "ok"} hint={`${s.open_critical} critical · ${s.open_high} high`} />
        <Stat label="Monitored repositories" value={`${s.repositories_monitored}`} hint={`of ${s.repositories_total} connected`} />
        <Stat label="Scans, last 30 days" value={s.scans_last_30_days} tone={s.failed_scans_last_30_days ? "warn" : undefined} hint={`${s.failed_scans_last_30_days} failed`} />
      </div>

      <div className="mt-5 grid gap-5 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader title="Findings trend" description="Findings reported by each repository's last completed scan of the day, last 30 days." />
          <CardBody><TrendChart points={data.trend} /></CardBody>
        </Card>
        <Card>
          <CardHeader title="Recent activity" actions={<Link href={orgPath(slug, "/audit")} className="text-xs font-medium text-accent hover:underline">Audit log</Link>} />
          {data.recent_activity.length === 0 ? (
            <p className="px-5 py-6 text-[13px] text-muted">No activity yet.</p>
          ) : (
            <ul className="divide-y divide-line">
              {data.recent_activity.slice(0, 7).map((a) => (
                <li key={a.id} className="px-5 py-2.5 text-[13px]">
                  <span className="font-medium">{a.actor_login || "AgentGuard"}</span> <span className="text-ink-2">{describeAudit(a)}</span>
                  <div className="text-[11px] text-muted">{relativeTime(a.created_at)}</div>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <Card className="mt-5">
        <CardHeader title="Recent scans" actions={<Link href={orgPath(slug, "/scans")} className="text-xs font-medium text-accent hover:underline">All scans</Link>} />
        {data.recent_scans.length ? <ScanTable scans={data.recent_scans} slug={slug} /> : <p className="px-5 py-6 text-[13px] text-muted">No scans yet. Turn on monitoring for a repository and run a scan.</p>}
      </Card>
    </>
  );
}
