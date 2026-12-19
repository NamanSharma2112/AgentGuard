"use client";

import { useState } from "react";
import { Github } from "@/components/github-icon";
import { api, ApiError } from "@/lib/api";
import type { Meta } from "@/types/api";
import { Logo } from "@/components/logo";
import { Button, buttonVariants } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import { DevLabel, Notice } from "@/components/ui/states";
import { cn } from "@/lib/utils";

const errorText: Record<string, string> = {
  github_not_configured: "Sign-in with GitHub isn't configured on this deployment yet. An administrator needs to set up the GitHub App.",
  access_denied: "GitHub sign-in was cancelled.",
  invalid_state: "That sign-in link expired or was already used. Please try again.",
  signin_required: "Sign in first, then install the GitHub App again.",
  exchange_failed: "GitHub didn't accept the sign-in. Please try again.",
  missing_code: "GitHub didn't return a sign-in code. Please try again.",
  github_error: "Couldn't load your GitHub profile. Please try again.",
};

export function LoginView({ meta, error, returnTo, onSignedIn }: { meta: Meta | null; error?: string | null; returnTo?: string | null; onSignedIn: () => void }) {
  const [login, setLogin] = useState("octo-admin");
  const [busy, setBusy] = useState(false);
  const [devError, setDevError] = useState<string>();
  const ret = returnTo && returnTo.startsWith("/") && !returnTo.startsWith("//") ? returnTo : "/orgs";
  const githubReady = meta?.github_configured ?? false;

  async function devLogin(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setDevError(undefined);
    try {
      await api("/auth/dev-login", { method: "POST", body: { login } });
      onSignedIn();
    } catch (err) {
      setDevError(err instanceof ApiError ? err.message : "Sign-in failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid min-h-screen place-items-center bg-canvas px-4">
      <div className="w-full max-w-sm">
        <div className="mb-8 flex justify-center"><Logo className="text-lg" /></div>
        <div className="rounded-lg border border-line bg-surface p-6">
          <h1 className="text-lg font-semibold">Sign in</h1>
          <p className="mt-1 text-[13px] text-muted">AgentGuard uses your GitHub account. It only reads your profile; repository access comes from the GitHub App you install.</p>

          {error && <Notice tone="bad" className="mt-4">{errorText[error] ?? "Sign-in failed. Please try again."}</Notice>}

          <a
            href={githubReady ? `/api/v1/auth/github/login?return_to=${encodeURIComponent(ret)}` : undefined}
            aria-disabled={!githubReady}
            className={cn(buttonVariants({ size: "lg", variant: "dark" }), "mt-5 w-full", !githubReady && "pointer-events-none opacity-50")}
          >
            <Github /> Continue with GitHub
          </a>
          {meta && !githubReady && (
            <p className="mt-2 text-xs text-muted">GitHub sign-in isn&apos;t configured on this deployment. See docs/github-app-setup.md.</p>
          )}
          {meta && githubReady && meta.environment !== "production" && meta.github_app_slug && (
            <p className="mt-2 text-xs text-muted">Signs in through the configured GitHub endpoint ({meta.environment}).</p>
          )}
        </div>

        {meta?.dev_login && (
          <form onSubmit={devLogin} className="mt-4 rounded-lg border border-dashed border-warn/50 bg-surface p-5">
            <div className="mb-3 flex items-center justify-between">
              <span className="text-sm font-semibold">Development sign-in</span>
              <DevLabel>Dev only</DevLabel>
            </div>
            <p className="mb-3 text-xs text-muted">Signs in as a local test user without GitHub. Disabled in production.</p>
            <Label htmlFor="dev-login">Username</Label>
            <div className="flex gap-2">
              <Input id="dev-login" value={login} onChange={(e) => setLogin(e.target.value)} autoComplete="off" />
              <Button type="submit" variant="secondary" busy={busy}>Sign in</Button>
            </div>
            {devError && <p role="alert" className="mt-2 text-xs text-bad">{devError}</p>}
          </form>
        )}
      </div>
    </div>
  );
}
