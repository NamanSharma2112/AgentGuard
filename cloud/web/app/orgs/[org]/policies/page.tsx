"use client";

import { useOrg } from "@/components/org-context";
import { OrgPolicyForm } from "@/components/policy-form";
import { Card, CardBody, CardHeader, PageHeader } from "@/components/ui/card";
import { ErrorState, Loading, Notice } from "@/components/ui/states";
import { useApi } from "@/hooks/use-api";
import type { PolicyResponse, RuleInfo } from "@/types/api";

export default function PoliciesPage() {
  const { slug } = useOrg();
  const policy = useApi<PolicyResponse>(`/orgs/${slug}/policy`);
  const rules = useApi<{ items: RuleInfo[] }>("/rules");

  return (
    <>
      <PageHeader title="Policies" description="The organization policy applies to every repository unless a repository overrides it. Rules come from the same rule set as the AgentGuard CLI." />
      {policy.loading || rules.loading ? <Loading /> : policy.error ? <ErrorState error={policy.error} onRetry={policy.reload} /> : rules.error ? <ErrorState error={rules.error} onRetry={rules.reload} /> : (
        <div className="grid gap-5 lg:grid-cols-3">
          <Card className="lg:col-span-2">
            <CardHeader title="Organization policy" />
            <CardBody>
              {!policy.data!.plan_allows.policies && <Notice className="mb-5">Your plan uses the default policy. Upgrade to Team or Business to change it.</Notice>}
              <OrgPolicyForm slug={slug} data={policy.data!} rules={rules.data!.items} onSaved={() => policy.reload()} />
            </CardBody>
          </Card>
          <Card className="self-start">
            <CardHeader title="In effect" />
            <CardBody>
              <ul className="list-inside list-disc space-y-1 text-[13px] text-ink-2">
                {policy.data!.description.map((d) => <li key={d}>{d}</li>)}
              </ul>
            </CardBody>
          </Card>
        </div>
      )}
    </>
  );
}
