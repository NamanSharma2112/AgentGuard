"use client";

import { useState } from "react";
import { useOrg } from "@/components/org-context";
import { Card, PageHeader } from "@/components/ui/card";
import { Select } from "@/components/ui/input";
import { Pager } from "@/components/ui/pager";
import { Empty, ErrorState, Loading } from "@/components/ui/states";
import { Table, Td, Th, Tr } from "@/components/ui/table";
import { useApi } from "@/hooks/use-api";
import { qs } from "@/lib/api";
import { auditActions, describeAudit } from "@/lib/audit";
import type { AuditEntry, Page } from "@/types/api";
import { dateTime } from "@/lib/utils";

export default function AuditPage() {
  const { slug, can } = useOrg();
  const [action, setAction] = useState("");
  const [offset, setOffset] = useState(0);
  const { data, error, loading, reload } = useApi<Page<AuditEntry>>(can("audit:view") ? `/orgs/${slug}/audit-log${qs({ action, limit: 50, offset })}` : null);

  return (
    <>
      <PageHeader title="Audit log" description="An append-only record of security-relevant actions in this organization. Entries can't be edited or deleted through AgentGuard." />
      <Card>
        <div className="flex gap-2 border-b border-line px-5 py-3">
          <Select aria-label="Action" className="w-72" value={action} onChange={(e) => { setAction(e.target.value); setOffset(0); }}>
            <option value="">All actions</option>
            {auditActions.map((a) => <option key={a} value={a}>{a}</option>)}
          </Select>
        </div>
        {!can("audit:view") ? <Empty title="Admins only">Only admins and owners can view the audit log.</Empty> :
          loading ? <Loading /> : error ? <ErrorState error={error} onRetry={reload} /> : data!.items.length === 0 ? <Empty title="No entries" /> : (
          <>
            <Table>
              <thead><tr><Th>When</Th><Th>Actor</Th><Th>Event</Th><Th>Action</Th></tr></thead>
              <tbody>
                {data!.items.map((a) => (
                  <Tr key={a.id}>
                    <Td className="whitespace-nowrap text-ink-2">{dateTime(a.created_at)}</Td>
                    <Td className="font-medium">{a.actor_login || <span className="text-muted">AgentGuard</span>}</Td>
                    <Td className="text-ink-2">{describeAudit(a)}</Td>
                    <Td className="font-mono text-xs text-muted">{a.action}</Td>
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
