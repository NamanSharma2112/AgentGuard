"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useOrg } from "@/components/org-context";
import { FindingDetail } from "@/components/finding-detail";
import { PageHeader } from "@/components/ui/card";
import { ErrorState, Loading } from "@/components/ui/states";
import { useApi } from "@/hooks/use-api";
import { orgPath } from "@/lib/api";
import type { Finding, FindingEvent } from "@/types/api";

export default function FindingPage() {
  const { id } = useParams<{ id: string }>();
  const { slug } = useOrg();
  const { data, error, loading, reload } = useApi<{ finding: Finding; events: FindingEvent[]; can_triage: boolean }>(`/orgs/${slug}/findings/${id}`);
  if (loading) return <Loading />;
  if (error) return <ErrorState error={error} onRetry={reload} />;
  const f = data!.finding;
  return (
    <>
      <div className="mb-2 text-[13px] text-muted"><Link href={orgPath(slug, "/findings")} className="hover:underline">Findings</Link> /</div>
      <PageHeader title={f.title} />
      <FindingDetail slug={slug} finding={f} events={data!.events} canTriage={data!.can_triage} onChanged={reload} />
    </>
  );
}
