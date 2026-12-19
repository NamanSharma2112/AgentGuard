import Link from "next/link";
import type { Scan } from "@/types/api";
import { orgPath } from "@/lib/api";
import { duration, relativeTime, shortSha } from "@/lib/utils";
import { ScanStatusBadge } from "@/components/ui/badge";
import { Table, Td, Th, Tr } from "@/components/ui/table";

export function SeverityCounts({ c }: { c: Scan["counts"] }) {
  const parts = [
    { n: c.critical, cls: "text-sev-critical", l: "C" },
    { n: c.high, cls: "text-sev-high", l: "H" },
    { n: c.medium, cls: "text-sev-medium", l: "M" },
    { n: c.low + c.info, cls: "text-sev-low", l: "L" },
  ];
  return (
    <span className="tabular inline-flex gap-2 font-mono text-xs">
      {parts.map((p) => (
        <span key={p.l} className={p.n ? p.cls : "text-muted/50"} title={`${p.n} ${p.l}`}>{p.l}{p.n}</span>
      ))}
    </span>
  );
}

export function ScanTable({ scans, slug, showRepo = true }: { scans: Scan[]; slug: string; showRepo?: boolean }) {
  return (
    <Table>
      <thead>
        <tr>
          <Th>Status</Th>
          {showRepo && <Th>Repository</Th>}
          <Th>Trigger</Th>
          <Th>Commit</Th>
          <Th>Findings</Th>
          <Th>Duration</Th>
          <Th className="text-right">Started</Th>
        </tr>
      </thead>
      <tbody>
        {scans.map((s) => (
          <Tr key={s.id}>
            <Td><Link href={orgPath(slug, `/scans/${s.id}`)} className="hover:underline"><ScanStatusBadge status={s.status} retrying={s.status === "queued" && s.attempts > 0} /></Link></Td>
            {showRepo && <Td className="font-medium"><Link href={orgPath(slug, `/repositories/${s.repository_id}`)} className="hover:underline">{s.repository_full_name}</Link></Td>}
            <Td className="capitalize text-ink-2">{s.trigger}</Td>
            <Td className="font-mono text-xs text-ink-2">{shortSha(s.commit_sha)}</Td>
            <Td>{s.status === "completed" ? <SeverityCounts c={s.counts} /> : s.status === "failed" ? <span className="text-xs text-bad">{s.error_message ? "Failed" : "—"}</span> : <span className="text-muted">—</span>}</Td>
            <Td className="tabular text-ink-2">{duration(s.duration_ms)}</Td>
            <Td className="text-right text-ink-2" title={s.created_at}><Link href={orgPath(slug, `/scans/${s.id}`)} className="hover:underline">{relativeTime(s.started_at ?? s.created_at)}</Link></Td>
          </Tr>
        ))}
      </tbody>
    </Table>
  );
}
