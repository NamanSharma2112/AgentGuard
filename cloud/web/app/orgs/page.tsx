"use client";

import Link from "next/link";
import { useState } from "react";
import { useRouter } from "next/navigation";
import { ChevronRight, LogOut } from "lucide-react";
import { api, ApiError, orgPath } from "@/lib/api";
import type { Organization } from "@/types/api";
import { Logo } from "@/components/logo";
import { RequireSession } from "@/components/require-session";
import { useSession } from "@/components/session";
import { Button } from "@/components/ui/button";
import { Card, CardHeader } from "@/components/ui/card";
import { Hint, Input, Label } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Notice } from "@/components/ui/states";
import { relativeTime } from "@/lib/utils";

function slugify(s: string) {
  return s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40);
}

function Orgs() {
  const { session, refresh, logout } = useSession();
  const router = useRouter();
  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [slugTouched, setSlugTouched] = useState(false);
  const [busy, setBusy] = useState<string>();
  const [error, setError] = useState<string>();
  if (!session) return null;

  async function create(e: React.FormEvent) {
    e.preventDefault();
    setBusy("create");
    setError(undefined);
    try {
      const org = await api<Organization>("/orgs", { method: "POST", body: { name, slug } });
      await refresh();
      router.push(orgPath(org.slug));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not create the organization.");
    } finally {
      setBusy(undefined);
    }
  }

  async function respond(id: string, accept: boolean) {
    setBusy(id);
    setError(undefined);
    try {
      await api(`/invitations/${id}/${accept ? "accept" : "decline"}`, { method: "POST" });
      await refresh();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not respond to the invitation.");
    } finally {
      setBusy(undefined);
    }
  }

  return (
    <div className="min-h-screen bg-canvas">
      <header className="border-b border-line bg-surface">
        <div className="mx-auto flex h-14 max-w-3xl items-center justify-between px-6">
          <Logo />
          <div className="flex items-center gap-3 text-sm text-ink-2">
            <span>{session.user.login}</span>
            <Button variant="ghost" size="sm" onClick={() => void logout()}><LogOut /> Sign out</Button>
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-3xl space-y-6 px-6 py-10">
        <h1 className="text-[22px] font-semibold tracking-tight">Organizations</h1>
        {error && <Notice tone="bad">{error}</Notice>}

        {session.invitations.length > 0 && (
          <Card>
            <CardHeader title="Invitations" description="Accepting gives you access with the role shown." />
            <ul className="divide-y divide-line">
              {session.invitations.map((inv) => (
                <li key={inv.id} className="flex items-center justify-between gap-4 px-5 py-3">
                  <div className="text-sm">
                    <span className="font-medium">{inv.org_name}</span> <Badge tone="outline" className="ml-1">{inv.role}</Badge>
                    <div className="text-xs text-muted">Expires {relativeTime(inv.expires_at)}</div>
                  </div>
                  <div className="flex gap-2">
                    <Button size="sm" variant="secondary" busy={busy === inv.id} onClick={() => void respond(inv.id, false)}>Decline</Button>
                    <Button size="sm" busy={busy === inv.id} onClick={() => void respond(inv.id, true)}>Accept</Button>
                  </div>
                </li>
              ))}
            </ul>
          </Card>
        )}

        <Card>
          <CardHeader title="Your organizations" />
          {session.organizations.length === 0 ? (
            <p className="px-5 py-6 text-sm text-muted">You&apos;re not a member of any organization yet. Create one below, or ask an admin to invite your GitHub username.</p>
          ) : (
            <ul className="divide-y divide-line">
              {session.organizations.map((o) => (
                <li key={o.id}>
                  <Link href={orgPath(o.slug)} className="flex items-center justify-between px-5 py-3 hover:bg-canvas">
                    <div>
                      <div className="text-sm font-medium">{o.name}</div>
                      <div className="text-xs text-muted">{o.slug}</div>
                    </div>
                    <div className="flex items-center gap-3">
                      {o.role && <Badge tone="outline">{o.role}</Badge>}
                      <ChevronRight className="size-4 text-muted" aria-hidden />
                    </div>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Card>

        <Card>
          <CardHeader title="Create an organization" description="You'll be its owner. New organizations start on the Free plan." />
          <form onSubmit={create} className="grid gap-4 px-5 py-4 sm:grid-cols-2">
            <div>
              <Label htmlFor="org-name">Name</Label>
              <Input id="org-name" value={name} required maxLength={80} onChange={(e) => { setName(e.target.value); if (!slugTouched) setSlug(slugify(e.target.value)); }} />
            </div>
            <div>
              <Label htmlFor="org-slug">URL name</Label>
              <Input id="org-slug" value={slug} required onChange={(e) => { setSlugTouched(true); setSlug(e.target.value); }} />
              <Hint>Lowercase letters, digits and hyphens.</Hint>
            </div>
            <div className="sm:col-span-2">
              <Button type="submit" busy={busy === "create"} disabled={!name || !slug}>Create organization</Button>
            </div>
          </form>
        </Card>
      </main>
    </div>
  );
}

export default function OrgsPage() {
  return (
    <RequireSession>
      <Orgs />
    </RequireSession>
  );
}
