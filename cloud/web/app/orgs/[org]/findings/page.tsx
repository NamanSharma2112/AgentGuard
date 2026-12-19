"use client";

import Link from "next/link";
import { Suspense, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import { useOrg } from "@/components/org-context";
import { FindingsFilters, defaultFilters, type FindingFilters } from "@/components/findings-filters";
import { FindingStatusBadge, SeverityBadge } from "@/components/ui/badge";
import { Card, PageHeader } from "@/components/ui/card";
import { Pager } from "@/components/ui/pager";
import { Empty, ErrorState, Loading } from "@/components/ui/states";
import { Table, Td, Th, Tr } from "@/components/ui/table";
import { useApi } from "@/hooks/use-api";
import { orgPath, qs } from "@/lib/api";
import type { Finding, Page, Repository } from "@/types/api";
import { relativeTime } from "@/lib/utils";

function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setV(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return v;
}

function Findings() {
  const { slug } = useOrg();
  const params = useSearchParams();
  const [filters, setFilters] = useState<FindingFilters>({ ...defaultFilters, repository_id: params.get("repository_id") ?? "", status: (params.get("status") as FindingFilters["status"]) ?? "open" });
  const [offset, setOffset] = useState(0);
  const q = useDebounced(filters.q, 300);
  const path = `/orgs/${slug}/findings${qs({ ...filters, q, severity: filters.severity, limit: 50, offset })}`;
  const { data, error, loading, reload } = useApi<Page<Finding>>(path);
  const repos = useApi<Page<Repository>>(`/orgs/${slug}/repositories?limit=200`);
  const rules = useApi<{ items: { rule_id: string; title: string; count: number }[] }>(`/orgs/${slug}/findings/rules`);

  return (
    <>
      <PageHeader title="Findings" description="Each finding is tracked across scans by a fingerprint of its rule, file and evidence, so line moves don't create duplicates." />
      <Card>
        <FindingsFilters value={filters} onChange={(f) => { setFilters(f); setOffset(0); }} repositories={repos.data?.items ?? []} rules={rules.data?.items ?? []} />
        {loading ? <Loading /> : error ? <ErrorState error={error} onRetry={reload} /> : data!.items.length === 0 ? (
          <Empty title="No findings match">{filters.status === "open" && !filters.q && !filters.severity.length ? "Nothing open. New findings appear here after each scan." : "Try widening the filters."}</Empty>
        ) : (
          <>
            <Table>
              <thead>
                <tr><Th>Severity</Th><Th>Finding</Th><Th>Location</Th><Th>Status</Th><Th className="text-right">Last seen</Th></tr>
              </thead>
              <tbody>
                {data!.items.map((f) => (
                  <Tr key={f.id}>
                    <Td className="w-28"><SeverityBadge severity={f.severity} /></Td>
                    <Td className="max-w-md">
                      <Link href={orgPath(slug, `/findings/${f.id}`)} className="font-medium text-ink hover:underline">{f.title}</Link>
                      <div className="mt-0.5 text-xs text-muted"><span className="font-mono">{f.rule_id}</span> · {f.confidence} confidence{f.times_reintroduced > 0 && <> · <span className="text-warn">reintroduced ×{f.times_reintroduced}</span></>}</div>
                    </Td>
                    <Td>
                      <div className="text-[13px]">{f.repository_full_name}</div>
                      <div className="font-mono text-xs text-muted">{f.file_path}{f.line ? `:${f.line}` : ""}</div>
                    </Td>
                    <Td><FindingStatusBadge status={f.status} /></Td>
                    <Td className="text-right text-ink-2">{relativeTime(f.last_detected_at)}</Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
            <Pager total={data!.total} limit={data!.limit} offset={data!.offset} onChange={setOffset} />
          </>
        )}
      </Card>
    </>
  );
}

export default function FindingsPage() {
  return <Suspense fallback={<Loading />}><Findings /></Suspense>;
}
