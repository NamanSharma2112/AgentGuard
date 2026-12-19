"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { useOrg } from "@/components/org-context";
import { useSession } from "@/components/session";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardHeader, PageHeader } from "@/components/ui/card";
import { Hint, Input, Label, Select } from "@/components/ui/input";
import { ErrorState, Loading, Notice } from "@/components/ui/states";
import { Table, Td, Th, Tr } from "@/components/ui/table";
import { useApi } from "@/hooks/use-api";
import { api, ApiError } from "@/lib/api";
import type { Invitation, Member, Role } from "@/types/api";
import { relativeTime } from "@/lib/utils";

const roleHelp: Record<Role, string> = {
  owner: "Everything, including billing and deleting the organization",
  admin: "Manages GitHub, repositories, policies and members",
  member: "Runs scans and triages findings",
  viewer: "Read-only access",
};

export default function TeamPage() {
  const { slug, can, detail } = useOrg();
  const { session, refresh } = useSession();
  const router = useRouter();
  const members = useApi<{ items: Member[] }>(`/orgs/${slug}/members`);
  const invites = useApi<{ items: Invitation[] }>(can("members:manage") ? `/orgs/${slug}/invitations` : null);
  const [login, setLogin] = useState("");
  const [role, setRole] = useState<Role>("member");
  const [busy, setBusy] = useState<string>();
  const [msg, setMsg] = useState<{ tone: "ok" | "bad" | "warn"; text: string }>();
  const manage = can("members:manage");
  const assignable: Role[] = can("owners:manage") ? ["owner", "admin", "member", "viewer"] : ["admin", "member", "viewer"];

  async function run(key: string, f: () => Promise<unknown>, ok: string) {
    setBusy(key);
    setMsg(undefined);
    try {
      await f();
      setMsg({ tone: "ok", text: ok });
      members.reload();
      invites.reload();
    } catch (e) {
      setMsg({ tone: e instanceof ApiError && e.isPlanLimit ? "warn" : "bad", text: e instanceof ApiError ? e.message : "Request failed." });
    } finally {
      setBusy(undefined);
    }
  }

  async function leave(m: Member) {
    await run(m.user_id, () => api(`/orgs/${slug}/members/${m.user_id}`, { method: "DELETE" }), "You left the organization.");
    await refresh();
    router.push("/orgs");
  }

  const count = (members.data?.items.length ?? 0) + (invites.data?.items.length ?? 0);
  return (
    <>
      <PageHeader title="Team" description={`${count} of ${detail.plan.limits.max_members} seats used, counting pending invitations.`} />
      {msg && <Notice tone={msg.tone} className="mb-4">{msg.text}</Notice>}
      <div className="space-y-5">
        {manage && (
          <Card>
            <CardHeader title="Invite someone" description="Invitations are tied to a GitHub username. They appear when that person signs in." />
            <form className="flex flex-wrap items-end gap-3 px-5 py-4" onSubmit={(e) => { e.preventDefault(); void run("invite", () => api(`/orgs/${slug}/invitations`, { method: "POST", body: { github_login: login, role } }), `Invited ${login}.`).then(() => setLogin("")); }}>
              <div className="min-w-56 flex-1">
                <Label htmlFor="invite-login">GitHub username</Label>
                <Input id="invite-login" value={login} onChange={(e) => setLogin(e.target.value)} required maxLength={39} placeholder="octocat" />
              </div>
              <div className="w-48">
                <Label htmlFor="invite-role">Role</Label>
                <Select id="invite-role" value={role} onChange={(e) => setRole(e.target.value as Role)}>
                  {assignable.map((r) => <option key={r} value={r}>{r[0].toUpperCase() + r.slice(1)}</option>)}
                </Select>
              </div>
              <Button type="submit" busy={busy === "invite"} disabled={!login}>Send invitation</Button>
              <div className="basis-full"><Hint>{roleHelp[role]}.</Hint></div>
            </form>
          </Card>
        )}

        <Card>
          <CardHeader title="Members" />
          {members.loading ? <Loading /> : members.error ? <ErrorState error={members.error} onRetry={members.reload} /> : (
            <Table>
              <thead><tr><Th>Member</Th><Th>Role</Th><Th>Joined</Th><Th className="text-right">Actions</Th></tr></thead>
              <tbody>
                {members.data!.items.map((m) => {
                  const self = m.user_id === session?.user.id;
                  const canEdit = manage && !self && (m.role !== "owner" || can("owners:manage"));
                  return (
                    <Tr key={m.user_id}>
                      <Td>
                        <div className="flex items-center gap-2.5">
                          <span className="grid size-7 place-items-center rounded-full bg-accent-soft text-[11px] font-semibold uppercase text-accent">{m.login.slice(0, 2)}</span>
                          <div><div className="font-medium">{m.login}{self && <span className="font-normal text-muted"> (you)</span>}</div>{m.name && m.name !== m.login && <div className="text-xs text-muted">{m.name}</div>}</div>
                        </div>
                      </Td>
                      <Td>
                        {canEdit ? (
                          <Select aria-label={`Role for ${m.login}`} className="h-8 w-32" value={m.role} disabled={busy === m.user_id}
                            onChange={(e) => void run(m.user_id, () => api(`/orgs/${slug}/members/${m.user_id}`, { method: "PATCH", body: { role: e.target.value } }), `${m.login} is now ${e.target.value}.`)}>
                            {assignable.concat(m.role === "owner" && !assignable.includes("owner") ? ["owner"] : []).map((r) => <option key={r} value={r}>{r[0].toUpperCase() + r.slice(1)}</option>)}
                          </Select>
                        ) : <Badge tone={m.role === "owner" ? "accent" : "outline"} className="capitalize">{m.role}</Badge>}
                      </Td>
                      <Td className="text-ink-2">{relativeTime(m.joined_at)}</Td>
                      <Td className="text-right">
                        {self ? (
                          <Button size="sm" variant="ghost" busy={busy === m.user_id} onClick={() => void leave(m)}>Leave</Button>
                        ) : canEdit && (
                          <Button size="sm" variant="danger" busy={busy === m.user_id} onClick={() => void run(m.user_id, () => api(`/orgs/${slug}/members/${m.user_id}`, { method: "DELETE" }), `Removed ${m.login}.`)}>Remove</Button>
                        )}
                      </Td>
                    </Tr>
                  );
                })}
              </tbody>
            </Table>
          )}
        </Card>

        {manage && (
          <Card>
            <CardHeader title="Pending invitations" />
            {invites.loading ? <Loading /> : invites.error ? <ErrorState error={invites.error} /> : invites.data!.items.length === 0 ? (
              <p className="px-5 py-5 text-[13px] text-muted">No pending invitations.</p>
            ) : (
              <Table>
                <thead><tr><Th>GitHub user</Th><Th>Role</Th><Th>Expires</Th><Th className="text-right">Actions</Th></tr></thead>
                <tbody>
                  {invites.data!.items.map((i) => (
                    <Tr key={i.id}>
                      <Td className="font-medium">{i.github_login}</Td>
                      <Td className="capitalize">{i.role}</Td>
                      <Td className="text-ink-2">{relativeTime(i.expires_at)}</Td>
                      <Td className="text-right"><Button size="sm" variant="ghost" busy={busy === i.id} onClick={() => void run(i.id, () => api(`/orgs/${slug}/invitations/${i.id}`, { method: "DELETE" }), "Invitation revoked.")}>Revoke</Button></Td>
                    </Tr>
                  ))}
                </tbody>
              </Table>
            )}
          </Card>
        )}
      </div>
    </>
  );
}
