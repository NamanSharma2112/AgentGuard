"use client";

import { Suspense, useState } from "react";
import { useSearchParams } from "next/navigation";
import { useOrg } from "@/components/org-context";
import { ScanTable } from "@/components/scan-table";
import { Card, PageHeader } from "@/components/ui/card";
import { Select } from "@/components/ui/input";
import { Pager } from "@/components/ui/pager";
import { Empty, ErrorState, Loading } from "@/components/ui/states";
import { useApi } from "@/hooks/use-api";
import { qs } from "@/lib/api";
import type { Page, Repository, Scan } from "@/types/api";

function Scans() {
  const { slug } = useOrg();
  const params = useSearchParams();
  const [repo, setRepo] = useState(params.get("repository_id") ?? "");
  const [status, setStatus] = useState("");
  const [offset, setOffset] = useState(0);
  const { data, error, loading, reload } = useApi<Page<Scan>>(`/orgs/${slug}/scans${qs({ repository_id: repo, status, limit: 25, offset })}`, { pollMs: 5000 });
  const repos = useApi<Page<Repository>>(`/orgs/${slug}/repositories?limit=200`);

  return (
    <>
      <PageHeader title="Scans" description="Every scan downloads the repository at one commit, extracts only agent configuration files and runs the AgentGuard scanner on them. Nothing in the repository is executed." />
      <Card>
        <div className="flex flex-wrap gap-2 border-b border-line px-5 py-3">
          <Select aria-label="Repository" className="w-60" value={repo} onChange={(e) => { setRepo(e.target.value); setOffset(0); }}>
            <option value="">All repositories</option>
            {repos.data?.items.map((r) => <option key={r.id} value={r.id}>{r.full_name}</option>)}
          </Select>
          <Select aria-label="Status" className="w-40" value={status} onChange={(e) => { setStatus(e.target.value); setOffset(0); }}>
            <option value="">Any status</option>
            <option value="queued">Queued</option>
            <option value="running">Running</option>
            <option value="completed">Completed</option>
            <option value="failed">Failed</option>
            <option value="cancelled">Cancelled</option>
          </Select>
        </div>
        {loading ? <Loading /> : error ? <ErrorState error={error} onRetry={reload} /> : data!.items.length === 0 ? (
          <Empty title="No scans">{repo || status ? "No scans match these filters." : "Scans appear here once a monitored repository is scanned."}</Empty>
        ) : (
          <>
            <ScanTable scans={data!.items} slug={slug} />
            <Pager total={data!.total} limit={data!.limit} offset={data!.offset} onChange={setOffset} />
          </>
        )}
      </Card>
    </>
  );
}

export default function ScansPage() {
  return <Suspense fallback={<Loading />}><Scans /></Suspense>;
}
