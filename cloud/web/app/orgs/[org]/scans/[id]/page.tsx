"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useState } from "react";
import { useOrg } from "@/components/org-context";
import { SeverityCounts } from "@/components/scan-table";
import { FindingStatusBadge, ScanStatusBadge, SeverityBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardBody, CardHeader, PageHeader } from "@/components/ui/card";
import { ErrorState, Loading, Notice } from "@/components/ui/states";
import { Table, Td, Th, Tr } from "@/components/ui/table";
import { useApi } from "@/hooks/use-api";
import { api, ApiError, orgPath, qs } from "@/lib/api";
import type { Finding, Page, Scan } from "@/types/api";
import { dateTime, duration, relativeTime } from "@/lib/utils";

export default function ScanPage() {
  const { id } = useParams<{ id: string }>();
  const { slug, can } = useOrg();
  const scan = useApi<Scan>(`/orgs/${slug}/scans/${id}`, { pollMs: 4000 });
  const s = scan.data;
  const findings = useApi<Page<Finding>>(s?.status === "completed" ? `/orgs/${slug}/findings${qs({ scan_id: id, status: "", limit: 100 })}` : null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string>();

  if (scan.loading) return <Loading />;
  if (scan.error) return <ErrorState error={scan.error} onRetry={scan.reload} />;
  if (!s) return null;
  const active = s.status === "queued" || s.status === "running";
  const retrying = s.status === "queued" && s.attempts > 0;

  async function cancel() {
    setBusy(true);
    setErr(undefined);
    try {
      await api(`/orgs/${slug}/scans/${id}/cancel`, { method: "POST", body: {} });
      scan.reload();
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : "Couldn't cancel the scan.");
    } finally {
      setBusy(false);
    }
  }

  const rows: [string, React.ReactNode][] = [
    ["Repository", <Link key="r" href={orgPath(slug, `/repositories/${s.repository_id}`)} className="text-accent hover:underline">{s.repository_full_name}</Link>],
    ["Trigger", <span key="t" className="capitalize">{s.trigger}</span>],
    ["Ref", <code key="ref" className="font-mono text-xs">{s.ref || "—"}</code>],
    ["Commit", <code key="c" className="font-mono text-xs">{s.commit_sha || "—"}</code>],
    ["Scanner version", s.scanner_version || "—"],
    ["Agent files found", s.files_found],
    ["Files scanned", s.files_scanned],
    ["Queued", dateTime(s.created_at)],
    ["Started", dateTime(s.started_at)],
    ["Finished", dateTime(s.completed_at)],
    ["Duration", duration(s.duration_ms)],
    ["Attempts", `${s.attempts} of ${s.max_attempts}`],
  ];

  return (
    <>
      <div className="mb-2 text-[13px] text-muted"><Link href={orgPath(slug, "/scans")} className="hover:underline">Scans</Link> /</div>
      <PageHeader
        title={<span className="inline-flex items-center gap-3">Scan of {s.repository_full_name} <ScanStatusBadge status={s.status} retrying={retrying} /></span>}
        description={`Started ${relativeTime(s.started_at ?? s.created_at)}`}
        actions={active && can("scans:cancel") && <Button variant="danger" onClick={() => void cancel()} busy={busy}>Cancel scan</Button>}
      />
      {err && <Notice tone="bad" className="mb-4">{err}</Notice>}
      {s.status === "failed" && <Notice tone="bad" className="mb-4">This scan failed after {s.attempts} attempt{s.attempts === 1 ? "" : "s"}: {s.error_message || "unknown error"}</Notice>}
      {retrying && <Notice tone="warn" className="mb-4">Attempt {s.attempts} failed{s.error_message ? `: ${s.error_message}` : ""}. Retrying {s.next_attempt_at ? relativeTime(s.next_attempt_at) : "shortly"}.</Notice>}
      <div className="grid gap-5 lg:grid-cols-3">
        <Card>
          <CardHeader title="Details" />
          <CardBody>
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-[13px]">
              {rows.map(([k, v]) => <div key={k} className="contents"><dt className="text-muted">{k}</dt><dd className="min-w-0 truncate text-right">{v}</dd></div>)}
            </dl>
          </CardBody>
        </Card>
        <Card className="lg:col-span-2">
          <CardHeader title="Findings in this scan" description={s.status === "completed" ? <span className="inline-flex gap-3"><SeverityCounts c={s.counts} /> · {s.new_findings} new · {s.resolved_findings} resolved</span> : undefined} />
          {s.status !== "completed" ? (
            <p className="px-5 py-6 text-[13px] text-muted">{active ? "Findings appear when the scan completes." : "No results: the scan didn't complete."}</p>
          ) : findings.loading ? <Loading /> : findings.error ? <ErrorState error={findings.error} /> : findings.data!.items.length === 0 ? (
            <p className="px-5 py-6 text-[13px] text-muted">No findings. {s.files_found === 0 ? "This repository has no agent configuration files." : "All agent files passed."}</p>
          ) : (
            <Table>
              <thead><tr><Th>Severity</Th><Th>Finding</Th><Th>File</Th><Th>Status</Th></tr></thead>
              <tbody>
                {findings.data!.items.map((f) => (
                  <Tr key={f.id}>
                    <Td><SeverityBadge severity={f.severity} /></Td>
                    <Td><Link href={orgPath(slug, `/findings/${f.id}`)} className="font-medium hover:underline">{f.title}</Link><div className="font-mono text-xs text-muted">{f.rule_id}</div></Td>
                    <Td className="font-mono text-xs text-ink-2">{f.file_path}{f.line ? `:${f.line}` : ""}</Td>
                    <Td><FindingStatusBadge status={f.status} /></Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          )}
        </Card>
      </div>
    </>
  );
}
