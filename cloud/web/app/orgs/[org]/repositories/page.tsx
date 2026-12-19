"use client";

import Link from "next/link";
import { Suspense, useState } from "react";
import { useSearchParams } from "next/navigation";
import { Lock, Play, RefreshCw, Search, Unplug } from "lucide-react";
import { Github } from "@/components/github-icon";
import { useOrg } from "@/components/org-context";
import { useSession } from "@/components/session";
import { Switch } from "@/components/switch";
import { Badge, ScanStatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardHeader, PageHeader } from "@/components/ui/card";
import { Input, Select } from "@/components/ui/input";
import { Pager } from "@/components/ui/pager";
import { DevLabel, Empty, ErrorState, Loading, Notice } from "@/components/ui/states";
import { Table, Td, Th, Tr } from "@/components/ui/table";
import { useApi } from "@/hooks/use-api";
import { api, ApiError, orgPath, qs } from "@/lib/api";
import type { Installation, Page, Repository } from "@/types/api";
import { relativeTime } from "@/lib/utils";

const githubErrors: Record<string, string> = {
  invalid_state: "The installation link expired. Start again from this page.",
  forbidden: "Only admins can connect GitHub.",
  missing_installation: "GitHub didn't say which installation was created.",
  reauth_required: "Sign in with GitHub again, then retry: your GitHub sign-in has expired.",
  github_unavailable: "GitHub couldn't be reached. Try again shortly.",
  not_your_installation: "Your GitHub account can't access that installation, so it wasn't connected.",
  installation_in_use: "That installation is already connected to another AgentGuard organization.",
  sync_failed: "The installation was connected, but listing its repositories failed. Use Sync to retry.",
};

function Installations({ onChange }: { onChange: () => void }) {
  const { slug, can } = useOrg();
  const { meta } = useSession();
  const { data, error, loading, reload } = useApi<{ items: Installation[]; github_configured: boolean; app_slug: string }>(`/orgs/${slug}/installations`);
  const [busy, setBusy] = useState<string>();
  const [msg, setMsg] = useState<{ tone: "bad" | "ok"; text: string }>();

  async function connect() {
    setBusy("connect");
    setMsg(undefined);
    try {
      const { url } = await api<{ url: string }>(`/orgs/${slug}/github/install`, { method: "POST", body: {} });
      window.location.assign(url);
    } catch (e) {
      setMsg({ tone: "bad", text: e instanceof ApiError ? e.message : "Couldn't start the installation." });
      setBusy(undefined);
    }
  }
  async function act(id: string, kind: "sync" | "disconnect") {
    setBusy(id + kind);
    setMsg(undefined);
    try {
      if (kind === "sync") {
        const r = await api<{ repositories: number }>(`/orgs/${slug}/installations/${id}/sync`, { method: "POST", body: {} });
        setMsg({ tone: "ok", text: `Synced ${r.repositories} repositories from GitHub.` });
      } else {
        await api(`/orgs/${slug}/installations/${id}`, { method: "DELETE" });
        setMsg({ tone: "ok", text: "Disconnected. Uninstall the app on GitHub to revoke its access completely." });
      }
      reload();
      onChange();
    } catch (e) {
      setMsg({ tone: "bad", text: e instanceof ApiError ? e.message : "Request failed." });
    } finally {
      setBusy(undefined);
    }
  }

  const configured = data?.github_configured ?? false;
  return (
    <Card>
      <CardHeader
        title={<span className="inline-flex items-center gap-2">GitHub installations {meta && meta.environment !== "production" && configured && <DevLabel>{meta.environment}</DevLabel>}</span>}
        description="AgentGuard reads repository contents through the GitHub App, with read-only permissions."
        actions={can("github:manage") && <Button size="sm" variant="dark" onClick={() => void connect()} busy={busy === "connect"} disabled={!configured}><Github /> Connect GitHub</Button>}
      />
      {msg && <div className="px-5 pt-3"><Notice tone={msg.tone}>{msg.text}</Notice></div>}
      {loading ? <Loading /> : error ? <ErrorState error={error} onRetry={reload} /> : !configured ? (
        <p className="px-5 py-4 text-[13px] text-muted">The GitHub App isn&apos;t configured on this deployment, so repositories can&apos;t be connected. See docs/github-app-setup.md.</p>
      ) : data!.items.length === 0 ? (
        <p className="px-5 py-4 text-[13px] text-muted">No installations yet. {can("github:manage") ? "Use Connect GitHub to install the app on an account or organization you administer." : "Ask an admin to connect GitHub."}</p>
      ) : (
        <ul className="divide-y divide-line">
          {data!.items.map((i) => (
            <li key={i.id} className="flex items-center justify-between gap-4 px-5 py-3">
              <div className="flex items-center gap-3">
                <Github className="size-4 text-ink-2" aria-hidden />
                <div>
                  <div className="text-sm font-medium">{i.account_login} <span className="font-normal text-muted">· {i.account_type}</span></div>
                  <div className="text-xs text-muted">{i.repository_count} repositories · {i.repository_selection === "all" ? "all repositories" : "selected repositories"} · connected {relativeTime(i.created_at)}</div>
                </div>
                {i.suspended_at && <Badge tone="warn">Suspended</Badge>}
              </div>
              {can("github:manage") && (
                <div className="flex gap-2">
                  <Button size="sm" variant="secondary" onClick={() => void act(i.id, "sync")} busy={busy === i.id + "sync"}><RefreshCw /> Sync</Button>
                  <Button size="sm" variant="ghost" onClick={() => void act(i.id, "disconnect")} busy={busy === i.id + "disconnect"} aria-label={`Disconnect ${i.account_login}`}><Unplug /></Button>
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

function Repositories() {
  const { slug, can, detail } = useOrg();
  const params = useSearchParams();
  const [q, setQ] = useState("");
  const [monitored, setMonitored] = useState("");
  const [offset, setOffset] = useState(0);
  const [busy, setBusy] = useState<string>();
  const [msg, setMsg] = useState<{ tone: "bad" | "ok" | "warn"; text: string }>();
  const path = `/orgs/${slug}/repositories${qs({ q, monitored, limit: 25, offset })}`;
  const { data, error, loading, reload } = useApi<Page<Repository>>(path, { pollMs: 10000 });

  const ghError = params.get("github_error");
  const ghConnected = params.get("github_connected");
  const ghNotice = params.get("github_notice");

  async function toggle(r: Repository, on: boolean) {
    setBusy(r.id + "m");
    setMsg(undefined);
    try {
      await api(`/orgs/${slug}/repositories/${r.id}`, { method: "PATCH", body: { monitoring_enabled: on } });
      reload();
    } catch (e) {
      setMsg({ tone: e instanceof ApiError && e.isPlanLimit ? "warn" : "bad", text: e instanceof ApiError ? e.message : "Update failed." });
    } finally {
      setBusy(undefined);
    }
  }
  async function scan(r: Repository) {
    setBusy(r.id + "s");
    setMsg(undefined);
    try {
      const res = await api<{ already_active: boolean }>(`/orgs/${slug}/repositories/${r.id}/scans`, { method: "POST", body: {} });
      setMsg({ tone: "ok", text: res.already_active ? `A scan of ${r.full_name} is already in progress.` : `Scan of ${r.full_name} queued.` });
      reload();
    } catch (e) {
      setMsg({ tone: e instanceof ApiError && e.isPlanLimit ? "warn" : "bad", text: e instanceof ApiError ? e.message : "Couldn't start the scan." });
    } finally {
      setBusy(undefined);
    }
  }

  return (
    <>
      <PageHeader title="Repositories" description={`Monitored repositories are scanned on push and on your policy's schedule. Your plan allows ${detail.plan.limits.max_repositories}.`} />
      {ghConnected && <Notice tone="ok" className="mb-4">GitHub connected. Turn on monitoring for the repositories you want scanned.</Notice>}
      {ghNotice === "requested" && <Notice className="mb-4">Your installation request was sent to the GitHub organization&apos;s owners. It appears here once they approve it.</Notice>}
      {ghError && <Notice tone="bad" className="mb-4">{githubErrors[ghError] ?? "Connecting GitHub failed."}</Notice>}
      <div className="space-y-5">
        <Installations onChange={reload} />
        <Card>
          <div className="flex flex-wrap items-center gap-2 border-b border-line px-5 py-3">
            <div className="relative min-w-56 flex-1">
              <Search className="pointer-events-none absolute left-2.5 top-2.5 size-4 text-muted" aria-hidden />
              <Input aria-label="Search repositories" placeholder="Search repositories" className="pl-8" value={q} onChange={(e) => { setQ(e.target.value); setOffset(0); }} />
            </div>
            <Select aria-label="Monitoring filter" className="w-44" value={monitored} onChange={(e) => { setMonitored(e.target.value); setOffset(0); }}>
              <option value="">All repositories</option>
              <option value="true">Monitored</option>
              <option value="false">Not monitored</option>
            </Select>
          </div>
          {msg && <div className="px-5 pt-3"><Notice tone={msg.tone}>{msg.text}</Notice></div>}
          {loading ? <Loading /> : error ? <ErrorState error={error} onRetry={reload} /> : data!.items.length === 0 ? (
            <Empty title={q || monitored ? "No repositories match" : "No repositories yet"}>{q || monitored ? "Try a different search or filter." : "Connect a GitHub installation to list its repositories."}</Empty>
          ) : (
            <>
              <Table>
                <thead>
                  <tr><Th>Repository</Th><Th>Open findings</Th><Th>Last scan</Th><Th>Monitoring</Th><Th className="text-right">Actions</Th></tr>
                </thead>
                <tbody>
                  {data!.items.map((r) => (
                    <Tr key={r.id} className={r.removed_at ? "opacity-60" : undefined}>
                      <Td>
                        <Link href={orgPath(slug, `/repositories/${r.id}`)} className="font-medium hover:underline">{r.full_name}</Link>
                        <div className="mt-0.5 flex items-center gap-1.5 text-xs text-muted">
                          {r.private && <span className="inline-flex items-center gap-0.5"><Lock className="size-3" aria-hidden />Private</span>}
                          <span>{r.default_branch}</span>
                          {r.removed_at && <Badge tone="warn">Access removed</Badge>}
                        </div>
                      </Td>
                      <Td>
                        {r.last_successful_scan_at ? (
                          <span className="tabular inline-flex items-center gap-2">
                            <span className="font-medium">{r.open_findings}</span>
                            {r.open_critical > 0 && <Badge tone="critical">{r.open_critical} critical</Badge>}
                            {r.open_high > 0 && <Badge tone="high">{r.open_high} high</Badge>}
                          </span>
                        ) : <span className="text-muted">—</span>}
                      </Td>
                      <Td><div className="flex items-center gap-2"><ScanStatusBadge status={r.last_scan_status} /><span className="text-xs text-muted">{r.last_scan_at ? relativeTime(r.last_scan_at) : ""}</span></div></Td>
                      <Td><Switch checked={r.monitoring_enabled} label={`Monitor ${r.full_name}`} disabled={!can("repositories:manage") || !!r.removed_at || busy === r.id + "m"} onChange={(v) => void toggle(r, v)} /></Td>
                      <Td className="text-right">
                        {can("scans:trigger") && (
                          <Button size="sm" variant="secondary" disabled={!r.monitoring_enabled || !!r.removed_at} busy={busy === r.id + "s"} onClick={() => void scan(r)} title={r.monitoring_enabled ? undefined : "Turn on monitoring to scan"}>
                            <Play /> Scan now
                          </Button>
                        )}
                      </Td>
                    </Tr>
                  ))}
                </tbody>
              </Table>
              <Pager total={data!.total} limit={data!.limit} offset={data!.offset} onChange={setOffset} />
            </>
          )}
        </Card>
      </div>
    </>
  );
}

export default function RepositoriesPage() {
  return <Suspense fallback={<Loading />}><Repositories /></Suspense>;
}
