"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useState } from "react";
import { ExternalLink, Lock, Play } from "lucide-react";
import { useOrg } from "@/components/org-context";
import { RepoPolicyForm } from "@/components/policy-form";
import { ScanTable } from "@/components/scan-table";
import { TrendChart } from "@/components/trend-chart";
import { Badge, ScanStatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardBody, CardHeader, PageHeader, Stat } from "@/components/ui/card";
import { ErrorState, Loading, Notice } from "@/components/ui/states";
import { useApi } from "@/hooks/use-api";
import { api, ApiError, orgPath, qs } from "@/lib/api";
import type { Page, PolicyResponse, Repository, RuleInfo, Scan, TrendPoint } from "@/types/api";
import { relativeTime } from "@/lib/utils";

export default function RepositoryPage() {
  const { id } = useParams<{ id: string }>();
  const { slug, can } = useOrg();
  const repo = useApi<{ repository: Repository; trend: TrendPoint[] }>(`/orgs/${slug}/repositories/${id}`, { pollMs: 10000 });
  const scans = useApi<Page<Scan>>(`/orgs/${slug}/scans${qs({ repository_id: id, limit: 10 })}`, { pollMs: 10000 });
  const policy = useApi<PolicyResponse>(`/orgs/${slug}/repositories/${id}/policy`);
  const rules = useApi<{ items: RuleInfo[] }>("/rules");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ tone: "ok" | "bad" | "warn"; text: string }>();

  if (repo.loading) return <Loading />;
  if (repo.error) return <ErrorState error={repo.error} onRetry={repo.reload} />;
  const r = repo.data!.repository;

  async function scan() {
    setBusy(true);
    setMsg(undefined);
    try {
      const res = await api<{ already_active: boolean }>(`/orgs/${slug}/repositories/${id}/scans`, { method: "POST", body: {} });
      setMsg({ tone: "ok", text: res.already_active ? "A scan is already in progress." : "Scan queued." });
      scans.reload();
      repo.reload();
    } catch (e) {
      setMsg({ tone: e instanceof ApiError && e.isPlanLimit ? "warn" : "bad", text: e instanceof ApiError ? e.message : "Couldn't start the scan." });
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <div className="mb-2 text-[13px] text-muted"><Link href={orgPath(slug, "/repositories")} className="hover:underline">Repositories</Link> /</div>
      <PageHeader
        title={<span className="inline-flex items-center gap-2">{r.full_name}{r.private && <Lock className="size-4 text-muted" aria-label="Private" />}</span>}
        description={<span className="inline-flex flex-wrap items-center gap-2">Default branch <code className="font-mono text-xs">{r.default_branch}</code> · {r.monitoring_enabled ? <Badge tone="accent">Monitored</Badge> : <Badge tone="outline">Not monitored</Badge>}{r.removed_at && <Badge tone="warn">Access removed</Badge>}</span>}
        actions={<>
          <a href={`https://github.com/${r.full_name}`} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 text-[13px] text-ink-2 hover:text-ink">GitHub <ExternalLink className="size-3.5" /></a>
          {can("scans:trigger") && <Button onClick={() => void scan()} busy={busy} disabled={!r.monitoring_enabled || !!r.removed_at}><Play /> Scan now</Button>}
        </>}
      />
      {msg && <Notice tone={msg.tone} className="mb-4">{msg.text}</Notice>}
      <div className="grid gap-3 sm:grid-cols-4">
        <Stat label="Open findings" value={r.open_findings} hint={<Link className="text-accent hover:underline" href={orgPath(slug, `/findings?repository_id=${r.id}`)}>View findings</Link>} />
        <Stat label="Critical" value={r.open_critical} tone={r.open_critical ? "bad" : undefined} />
        <Stat label="High" value={r.open_high} tone={r.open_high ? "warn" : undefined} />
        <Stat label="Last scan" value={<span className="text-base"><ScanStatusBadge status={r.last_scan_status} /></span>} hint={r.last_scan_at ? relativeTime(r.last_scan_at) : "Never"} />
      </div>
      <div className="mt-5 grid gap-5 lg:grid-cols-5">
        <Card className="lg:col-span-3">
          <CardHeader title="Findings trend" description="Last 30 days" />
          <CardBody><TrendChart points={repo.data!.trend} /></CardBody>
        </Card>
        <Card className="lg:col-span-2">
          <CardHeader title="Policy" description="Overrides for this repository" />
          <CardBody>
            {policy.loading || rules.loading ? <Loading /> : policy.error ? <ErrorState error={policy.error} /> :
              <RepoPolicyForm slug={slug} repoId={id} data={policy.data!} rules={rules.data?.items ?? []} onSaved={policy.reload} />}
          </CardBody>
        </Card>
      </div>
      <Card className="mt-5">
        <CardHeader title="Scan history" actions={<Link href={orgPath(slug, `/scans?repository_id=${id}`)} className="text-xs font-medium text-accent hover:underline">All scans</Link>} />
        {scans.loading ? <Loading /> : scans.error ? <ErrorState error={scans.error} /> : scans.data!.items.length ? <ScanTable scans={scans.data!.items} slug={slug} showRepo={false} /> : <p className="px-5 py-6 text-[13px] text-muted">No scans yet.</p>}
      </Card>
    </>
  );
}
