"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import type { ReactNode } from "react";
import { Activity, CreditCard, FileWarning, FolderGit2, LayoutDashboard, LogOut, ScrollText, Settings, ShieldCheck, Users } from "lucide-react";
import { Logo } from "@/components/logo";
import { NotificationsMenu } from "@/components/notifications-menu";
import { useOrg } from "@/components/org-context";
import { useSession } from "@/components/session";
import { orgPath } from "@/lib/api";
import { cn } from "@/lib/utils";
import type { Permission } from "@/types/api";

const nav: { href: string; label: string; icon: typeof LayoutDashboard; perm?: Permission }[] = [
  { href: "", label: "Overview", icon: LayoutDashboard },
  { href: "/repositories", label: "Repositories", icon: FolderGit2 },
  { href: "/findings", label: "Findings", icon: FileWarning },
  { href: "/scans", label: "Scans", icon: Activity },
  { href: "/policies", label: "Policies", icon: ShieldCheck },
  { href: "/team", label: "Team", icon: Users },
  { href: "/audit", label: "Audit log", icon: ScrollText, perm: "audit:view" },
  { href: "/billing", label: "Billing", icon: CreditCard },
  { href: "/settings", label: "Settings", icon: Settings },
];

export function OrgShell({ children }: { children: ReactNode }) {
  const { slug, detail, can } = useOrg();
  const { session, meta, logout } = useSession();
  const path = usePathname();
  const router = useRouter();
  const base = orgPath(slug);

  return (
    <div className="flex min-h-screen">
      <div className="hidden w-60 shrink-0 bg-shell md:block">
      <aside className="sticky top-0 flex h-screen flex-col text-shell-text">
        <div className="flex h-14 items-center px-5">
          <Link href="/orgs"><Logo dark className="text-[15px]" /></Link>
        </div>
        <div className="px-3 pb-3">
          <label htmlFor="org-switcher" className="sr-only">Organization</label>
          <select
            id="org-switcher"
            value={slug}
            onChange={(e) => router.push(e.target.value === "__all" ? "/orgs" : orgPath(e.target.value))}
            className="h-9 w-full rounded-md border border-shell-line bg-shell-2 px-2.5 text-sm text-white focus:outline-none"
          >
            {session?.organizations.map((o) => <option key={o.id} value={o.slug}>{o.name}</option>)}
            <option value="__all">All organizations…</option>
          </select>
        </div>
        <nav className="flex-1 space-y-0.5 px-3" aria-label="Organization">
          {nav.filter((n) => !n.perm || can(n.perm)).map((n) => {
            const href = base + n.href;
            const active = n.href === "" ? path === base : path.startsWith(href);
            return (
              <Link key={n.label} href={href} aria-current={active ? "page" : undefined}
                className={cn("flex items-center gap-2.5 rounded-md px-2.5 py-1.5 text-[13.5px] transition-colors", active ? "bg-shell-2 text-white" : "hover:bg-shell-2/60 hover:text-white")}>
                <n.icon className="size-4 opacity-80" aria-hidden />
                {n.label}
              </Link>
            );
          })}
        </nav>
        <div className="border-t border-shell-line px-5 py-3 text-xs">
          <div className="flex items-center justify-between">
            <span>{detail.plan.name} plan</span>
            <span className="rounded bg-shell-2 px-1.5 py-0.5 text-[11px] capitalize">{detail.role}</span>
          </div>
          {meta && <div className="mt-1 text-[11px] text-shell-text/60">Scanner {meta.scanner_version}</div>}
        </div>
      </aside>
      </div>

      <div className="flex min-w-0 flex-1 flex-col">
        {meta && meta.environment !== "production" && (
          <div className="border-b border-dashed border-warn/40 bg-warn-bg px-6 py-1.5 text-center text-xs text-warn">
            <strong className="font-semibold uppercase tracking-wide">{meta.environment}</strong> environment
            {meta.billing_provider === "mock" && " · mock billing (no real payments)"}
            {meta.dev_login && " · development sign-in enabled"}
          </div>
        )}
        <header className="flex h-14 items-center justify-between border-b border-line bg-surface px-6">
          <div className="text-sm font-medium text-ink">{detail.organization.name}</div>
          <div className="flex items-center gap-2">
            <NotificationsMenu slug={slug} />
            <div className="ml-1 flex items-center gap-2 text-[13px] text-ink-2">
              {session?.user.avatar_url ? (
                // eslint-disable-next-line @next/next/no-img-element
                <img src={session.user.avatar_url} alt="" className="size-6 rounded-full" />
              ) : (
                <span className="grid size-6 place-items-center rounded-full bg-accent-soft text-[11px] font-semibold uppercase text-accent">{session?.user.login.slice(0, 2)}</span>
              )}
              <span className="hidden sm:inline">{session?.user.login}</span>
            </div>
            <button onClick={() => void logout()} className="grid size-8 place-items-center rounded-md text-ink-2 hover:bg-black/5" aria-label="Sign out">
              <LogOut className="size-4" />
            </button>
          </div>
        </header>
        <main className="mx-auto w-full max-w-6xl flex-1 px-6 py-7">{children}</main>
      </div>
    </div>
  );
}
