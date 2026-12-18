"use client";

import Link from "next/link";
import { ArrowRight, FileSearch, GitBranch, ShieldCheck, Users } from "lucide-react";
import { Logo } from "@/components/logo";
import { PlanCard } from "@/components/pricing";
import { buttonVariants } from "@/components/ui/button";
import { Loading, ErrorState, DevLabel } from "@/components/ui/states";
import { useApi } from "@/hooks/use-api";
import { useSession } from "@/components/session";
import type { Plan } from "@/types/api";

const features = [
  { icon: FileSearch, title: "Scans the files agents read", body: "AGENTS.md, CLAUDE.md, MCP server configs, skills, Cursor and Copilot rules — the same open-source scanner as the AgentGuard CLI and GitHub Action." },
  { icon: GitBranch, title: "Runs on push and on a schedule", body: "Install the GitHub App with read-only access. Scans run on pushes to the default branch, daily or weekly, or whenever you ask." },
  { icon: ShieldCheck, title: "Tracks findings over time", body: "Findings are fingerprinted across scans, so you see what is new, what was fixed and what came back. Triage with a reason; every change is audited." },
  { icon: Users, title: "Built for teams", body: "Organizations, roles, invitations, policies and custom rules, enforced on the server. Repository contents are never executed." },
];

export default function Landing() {
  const { session, meta } = useSession();
  const plans = useApi<{ items: Plan[] }>("/plans");

  return (
    <div className="min-h-screen bg-canvas">
      <header className="border-b border-line bg-surface/80 backdrop-blur">
        <div className="mx-auto flex h-14 max-w-6xl items-center justify-between px-6">
          <Logo />
          <nav className="flex items-center gap-2 text-sm">
            <a href="#pricing" className="px-3 py-1.5 text-ink-2 hover:text-ink">Pricing</a>
            <a href="https://github.com/NamanSharma2112/AgentGuard" className="px-3 py-1.5 text-ink-2 hover:text-ink">Open-source scanner</a>
            {session ? (
              <Link href="/orgs" className={buttonVariants({ size: "sm" })}>Open dashboard</Link>
            ) : (
              <Link href="/login" className={buttonVariants({ size: "sm", variant: "dark" })}>Sign in</Link>
            )}
          </nav>
        </div>
      </header>

      <section className="mx-auto max-w-6xl px-6 pb-16 pt-20">
        {meta && meta.environment !== "production" && (
          <div className="mb-6"><DevLabel>{meta.environment} environment</DevLabel></div>
        )}
        <h1 className="max-w-3xl text-[44px] font-semibold leading-[1.08] tracking-tight text-ink">
          Know what your AI agents are being told to do.
        </h1>
        <p className="mt-5 max-w-2xl text-lg leading-relaxed text-ink-2">
          AgentGuard Cloud continuously scans the instructions, MCP servers and skills in your GitHub repositories for prompt injection,
          exposed secrets, risky permissions and unpinned tools — and keeps a history your whole team can work from.
        </p>
        <div className="mt-8 flex flex-wrap gap-3">
          <Link href={session ? "/orgs" : "/login"} className={buttonVariants({ size: "lg" })}>
            {session ? "Open dashboard" : "Sign in with GitHub"} <ArrowRight />
          </Link>
          <a href="#how" className={buttonVariants({ size: "lg", variant: "secondary" })}>How it works</a>
        </div>
        <p className="mt-4 text-[13px] text-muted">
          Static analysis only. AgentGuard reports likely risks; it cannot prove a repository is safe.
        </p>
      </section>

      <section id="how" className="border-y border-line bg-surface">
        <div className="mx-auto grid max-w-6xl gap-px bg-line sm:grid-cols-2 lg:grid-cols-4">
          {features.map((f) => (
            <div key={f.title} className="bg-surface p-6">
              <f.icon className="size-5 text-accent" aria-hidden />
              <h3 className="mt-3 text-sm font-semibold text-ink">{f.title}</h3>
              <p className="mt-1.5 text-[13px] leading-relaxed text-muted">{f.body}</p>
            </div>
          ))}
        </div>
      </section>

      <section id="pricing" className="mx-auto max-w-6xl px-6 py-16">
        <h2 className="text-2xl font-semibold tracking-tight">Pricing</h2>
        <p className="mt-1 text-sm text-muted">Plans and limits come from the server. Prices are shown before tax.</p>
        {meta && !meta.billing_live && (
          <p className="mt-2 text-[13px] text-warn">Paid plans can&apos;t be purchased on this deployment yet: no payment provider is configured.</p>
        )}
        <div className="mt-6">
          {plans.loading ? <Loading /> : plans.error ? <ErrorState error={plans.error} onRetry={plans.reload} /> : (
            <div className="grid gap-4 md:grid-cols-3">
              {plans.data?.items.map((p) => <PlanCard key={p.id} plan={p} highlight={p.id === "team"} />)}
            </div>
          )}
        </div>
      </section>

      <footer className="border-t border-line py-8 text-center text-xs text-muted">
        AgentGuard Cloud{meta ? ` · scanner ${meta.scanner_version}` : ""}
      </footer>
    </div>
  );
}
