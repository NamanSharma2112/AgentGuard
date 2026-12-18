"use client";

import { useParams } from "next/navigation";
import type { ReactNode } from "react";
import { OrgProvider } from "@/components/org-context";
import { OrgShell } from "@/components/org-shell";
import { RequireSession } from "@/components/require-session";
import { ErrorState, Loading } from "@/components/ui/states";
import { useApi } from "@/hooks/use-api";
import type { OrgDetail } from "@/types/api";

function OrgLoader({ children }: { children: ReactNode }) {
  const { org } = useParams<{ org: string }>();
  const slug = decodeURIComponent(org);
  const { data, error, loading, reload } = useApi<OrgDetail>(`/orgs/${encodeURIComponent(slug)}`);
  if (loading && !data) return <Loading />;
  if (error) return <div className="mx-auto max-w-lg pt-20"><ErrorState error={error} onRetry={reload} /></div>;
  if (!data) return null;
  return (
    <OrgProvider value={{ slug, detail: data, reload }}>
      <OrgShell>{children}</OrgShell>
    </OrgProvider>
  );
}

export default function OrgLayout({ children }: { children: ReactNode }) {
  return (
    <RequireSession>
      <OrgLoader>{children}</OrgLoader>
    </RequireSession>
  );
}
