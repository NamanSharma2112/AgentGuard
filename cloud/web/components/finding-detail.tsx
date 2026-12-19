"use client";

import { useState } from "react";
import type { Finding, FindingEvent, FindingStatus } from "@/types/api";
import { api, ApiError } from "@/lib/api";
import { Badge, FindingStatusBadge, SeverityBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { Label, Textarea } from "@/components/ui/input";
import { Notice } from "@/components/ui/states";
import { dateTime, relativeTime, shortSha } from "@/lib/utils";

const eventText: Record<string, string> = {
  detected: "First detected",
  redetected: "Detected again",
  resolved: "Resolved: no longer found by a scan",
  reintroduced: "Reintroduced after being resolved",
  dismissed: "Dismissed",
  accepted_risk: "Risk accepted",
  reopened: "Reopened",
};

export function TriagePanel({ slug, finding, canTriage, onChanged }: { slug: string; finding: Finding; canTriage: boolean; onChanged: (f: Finding) => void }) {
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState<FindingStatus>();
  const [error, setError] = useState<string>();

  if (!canTriage) {
    return <p className="text-[13px] text-muted">Your role can&apos;t change this finding&apos;s status under the organization&apos;s policy.</p>;
  }

  async function set(status: FindingStatus) {
    setError(undefined);
    if (status !== "open" && !reason.trim()) {
      setError("Add a reason, so the decision can be reviewed later.");
      return;
    }
    setBusy(status);
    try {
      const f = await api<Finding>(`/orgs/${slug}/findings/${finding.id}/status`, { method: "POST", body: { status, reason } });
      setReason("");
      onChanged(f);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Update failed.");
    } finally {
      setBusy(undefined);
    }
  }

  if (finding.status === "resolved") {
    return <p className="text-[13px] text-muted">Resolved findings reopen automatically if a later scan finds them again.</p>;
  }
  if (finding.status === "dismissed" || finding.status === "accepted_risk") {
    return (
      <div className="space-y-3">
        {finding.status_reason && <blockquote className="border-l-2 border-line-strong pl-3 text-[13px] text-ink-2">{finding.status_reason}</blockquote>}
        {error && <Notice tone="bad">{error}</Notice>}
        <Button variant="secondary" size="sm" busy={busy === "open"} onClick={() => void set("open")}>Reopen</Button>
      </div>
    );
  }
  return (
    <div className="space-y-3">
      <div>
        <Label htmlFor="triage-reason">Reason</Label>
        <Textarea id="triage-reason" rows={3} maxLength={1000} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Why is this not a problem, or why is the risk acceptable?" />
      </div>
      {error && <Notice tone="bad">{error}</Notice>}
      <div className="flex gap-2">
        <Button variant="secondary" size="sm" busy={busy === "dismissed"} onClick={() => void set("dismissed")}>Dismiss as false positive</Button>
        <Button variant="secondary" size="sm" busy={busy === "accepted_risk"} onClick={() => void set("accepted_risk")}>Accept risk</Button>
      </div>
    </div>
  );
}

export function FindingDetail({ slug, finding, events, canTriage, onChanged }: { slug: string; finding: Finding; events: FindingEvent[]; canTriage: boolean; onChanged: (f: Finding) => void }) {
  const f = finding;
  return (
    <div className="grid gap-5 lg:grid-cols-3">
      <div className="space-y-5 lg:col-span-2">
        <Card>
          <CardBody className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={f.severity} />
              <FindingStatusBadge status={f.status} />
              <Badge tone="outline">{f.confidence} confidence</Badge>
              <span className="font-mono text-xs text-muted">{f.rule_id}</span>
            </div>
            <p className="text-sm leading-relaxed text-ink-2">{f.description}</p>
            {f.detail && <p className="text-sm leading-relaxed text-ink-2">{f.detail}</p>}
            <div>
              <div className="mb-1.5 flex items-center justify-between text-xs text-muted">
                <span className="font-mono">{f.repository_full_name} · {f.file_path}{f.line ? `:${f.line}` : ""}</span>
                {!f.present && <span>Not in the latest scan</span>}
              </div>
              {f.evidence ? (
                <pre className="overflow-x-auto rounded-md bg-shell px-4 py-3 font-mono text-[12.5px] leading-relaxed text-shell-text"><code>{f.evidence}</code></pre>
              ) : <p className="text-[13px] text-muted">No excerpt for this finding.</p>}
              <p className="mt-1.5 text-[11px] text-muted">Excerpts are redacted for secrets and capped in length. AgentGuard doesn&apos;t keep copies of your files.</p>
            </div>
          </CardBody>
        </Card>
        <Card>
          <CardHeader title="How to fix it" />
          <CardBody><p className="text-sm leading-relaxed text-ink-2">{f.remediation || "See the rule documentation."}</p></CardBody>
        </Card>
      </div>
      <div className="space-y-5">
        <Card>
          <CardHeader title="Triage" />
          <CardBody><TriagePanel slug={slug} finding={f} canTriage={canTriage} onChanged={onChanged} /></CardBody>
        </Card>
        <Card>
          <CardHeader title="History" />
          <CardBody>
            <dl className="mb-4 grid grid-cols-2 gap-y-1.5 text-[13px]">
              <dt className="text-muted">First detected</dt><dd className="text-right" title={dateTime(f.first_detected_at)}>{relativeTime(f.first_detected_at)}</dd>
              <dt className="text-muted">Last detected</dt><dd className="text-right" title={dateTime(f.last_detected_at)}>{relativeTime(f.last_detected_at)}</dd>
              <dt className="text-muted">Reintroduced</dt><dd className="tabular text-right">{f.times_reintroduced}×</dd>
              <dt className="text-muted">Fingerprint</dt><dd className="text-right font-mono text-xs">{shortSha(f.fingerprint)}</dd>
            </dl>
            <ol className="space-y-3 border-l border-line pl-4">
              {events.map((e) => (
                <li key={e.id} className="relative text-[13px]">
                  <span className="absolute -left-[21px] top-1.5 size-2 rounded-full border-2 border-surface bg-line-strong" aria-hidden />
                  <div className="text-ink">{eventText[e.kind] ?? e.kind}{e.actor_login && <span className="text-muted"> by {e.actor_login}</span>}</div>
                  {e.note && <div className="text-xs text-ink-2">“{e.note}”</div>}
                  <div className="text-[11px] text-muted">{dateTime(e.created_at)}</div>
                </li>
              ))}
            </ol>
          </CardBody>
        </Card>
      </div>
    </div>
  );
}
