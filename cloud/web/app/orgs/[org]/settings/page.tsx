"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { useOrg } from "@/components/org-context";
import { useSession } from "@/components/session";
import { Switch } from "@/components/switch";
import { Button } from "@/components/ui/button";
import { Card, CardBody, CardHeader, PageHeader } from "@/components/ui/card";
import { Hint, Input, Label, Textarea } from "@/components/ui/input";
import { DevLabel, ErrorState, Loading, Notice } from "@/components/ui/states";
import { useApi } from "@/hooks/use-api";
import { api, ApiError } from "@/lib/api";

interface Prefs {
  preferences: { in_app_enabled: boolean; email_enabled: boolean; email_recipients: string[]; kinds: string[] };
  kinds: string[];
  email_available: boolean;
  email_provider: string;
  can_edit: boolean;
}

const kindLabels: Record<string, string> = {
  scan_completed: "Scan completed",
  scan_failed: "Scan failed after all retries",
  new_high_findings: "New critical or high findings",
  repository_disconnected: "Repository or installation disconnected",
  usage_limit: "Approaching or reaching a plan limit",
};

function NotificationSettings({ slug, data, onSaved }: { slug: string; data: Prefs; onSaved: () => void }) {
  const [p, setP] = useState(data.preferences);
  const [recipients, setRecipients] = useState(data.preferences.email_recipients.join("\n"));
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ tone: "ok" | "bad" | "warn"; text: string }>();
  const ro = !data.can_edit;

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setMsg(undefined);
    try {
      await api(`/orgs/${slug}/notification-preferences`, { method: "PUT", body: { ...p, email_recipients: recipients.split(/[\s,]+/).filter(Boolean) } });
      setMsg({ tone: "ok", text: "Notification settings saved." });
      onSaved();
    } catch (err) {
      setMsg({ tone: err instanceof ApiError && err.isPlanLimit ? "warn" : "bad", text: err instanceof ApiError ? err.message : "Saving failed." });
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={save} className="space-y-5">
      <div className="flex items-center justify-between">
        <div><div className="text-sm font-medium">In-app notifications</div><div className="text-xs text-muted">Shown under the bell for every member.</div></div>
        <Switch label="In-app notifications" checked={p.in_app_enabled} disabled={ro} onChange={(v) => setP({ ...p, in_app_enabled: v })} />
      </div>
      <div className="flex items-center justify-between">
        <div>
          <div className="flex items-center gap-2 text-sm font-medium">Email notifications {data.email_provider === "log" && <DevLabel>Log only</DevLabel>}</div>
          <div className="text-xs text-muted">
            {data.email_available ? (data.email_provider === "log" ? "Development mode: emails are written to the server log, not sent." : `Sent through ${data.email_provider}.`) : data.email_provider === "none" ? "No email provider is configured on this deployment." : "Email notifications are available on the Business plan."}
          </div>
        </div>
        <Switch label="Email notifications" checked={p.email_enabled} disabled={ro || !data.email_available} onChange={(v) => setP({ ...p, email_enabled: v })} />
      </div>
      {p.email_enabled && (
        <div>
          <Label htmlFor="recipients">Recipients</Label>
          <Textarea id="recipients" rows={3} value={recipients} disabled={ro} onChange={(e) => setRecipients(e.target.value)} placeholder="security@example.com" />
          <Hint>One address per line, up to 20.</Hint>
        </div>
      )}
      <fieldset disabled={ro}>
        <legend className="mb-2 text-[13px] font-medium text-ink-2">Notify about</legend>
        <div className="space-y-1.5">
          {data.kinds.map((k) => (
            <label key={k} className="flex items-center gap-2 text-[13px]">
              <input type="checkbox" className="accent-[var(--color-accent)]" checked={p.kinds.includes(k)} onChange={(e) => setP({ ...p, kinds: e.target.checked ? [...p.kinds, k] : p.kinds.filter((x) => x !== k) })} />
              {kindLabels[k] ?? k}
            </label>
          ))}
        </div>
      </fieldset>
      {msg && <Notice tone={msg.tone}>{msg.text}</Notice>}
      {!ro && <Button type="submit" busy={busy}>Save notification settings</Button>}
    </form>
  );
}

export default function SettingsPage() {
  const { slug, detail, can, reload } = useOrg();
  const { refresh } = useSession();
  const router = useRouter();
  const prefs = useApi<Prefs>(`/orgs/${slug}/notification-preferences`);
  const [name, setName] = useState(detail.organization.name);
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState<string>();
  const [msg, setMsg] = useState<{ tone: "ok" | "bad"; text: string }>();

  async function rename(e: React.FormEvent) {
    e.preventDefault();
    setBusy("rename");
    setMsg(undefined);
    try {
      await api(`/orgs/${slug}`, { method: "PATCH", body: { name } });
      setMsg({ tone: "ok", text: "Organization renamed." });
      reload();
      await refresh();
    } catch (err) {
      setMsg({ tone: "bad", text: err instanceof ApiError ? err.message : "Rename failed." });
    } finally {
      setBusy(undefined);
    }
  }
  async function remove() {
    setBusy("delete");
    setMsg(undefined);
    try {
      await api(`/orgs/${slug}`, { method: "DELETE", body: { confirm_slug: confirm } });
      await refresh();
      router.push("/orgs");
    } catch (err) {
      setMsg({ tone: "bad", text: err instanceof ApiError ? err.message : "Delete failed." });
      setBusy(undefined);
    }
  }

  return (
    <>
      <PageHeader title="Settings" />
      {msg && <Notice tone={msg.tone} className="mb-4">{msg.text}</Notice>}
      <div className="space-y-5">
        <Card>
          <CardHeader title="Organization" />
          <form onSubmit={rename} className="flex flex-wrap items-end gap-3 px-5 py-4">
            <div className="min-w-64 flex-1">
              <Label htmlFor="org-name">Name</Label>
              <Input id="org-name" value={name} disabled={!can("org:update")} maxLength={80} onChange={(e) => setName(e.target.value)} />
              <Hint>URL name: {detail.organization.slug} (can&apos;t be changed)</Hint>
            </div>
            {can("org:update") && <Button type="submit" variant="secondary" busy={busy === "rename"} disabled={!name.trim() || name === detail.organization.name}>Save</Button>}
          </form>
        </Card>
        <Card>
          <CardHeader title="Notifications" />
          <CardBody>
            {prefs.loading ? <Loading /> : prefs.error ? <ErrorState error={prefs.error} onRetry={prefs.reload} /> : <NotificationSettings slug={slug} data={prefs.data!} onSaved={prefs.reload} />}
          </CardBody>
        </Card>
        {can("org:delete") && (
          <Card className="border-bad/30">
            <CardHeader title="Delete organization" description="Deletes the organization, its repositories, scans, findings and policies. GitHub installations are disconnected. This can't be undone." />
            <div className="flex flex-wrap items-end gap-3 px-5 py-4">
              <div className="min-w-64 flex-1">
                <Label htmlFor="confirm-slug">Type <code className="font-mono">{detail.organization.slug}</code> to confirm</Label>
                <Input id="confirm-slug" value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="off" />
              </div>
              <Button variant="danger" disabled={confirm !== detail.organization.slug} busy={busy === "delete"} onClick={() => void remove()}>Delete organization</Button>
            </div>
          </Card>
        )}
      </div>
    </>
  );
}
