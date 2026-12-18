"use client";

import { Suspense, useEffect } from "react";
import { useSearchParams } from "next/navigation";
import { BillingView } from "@/components/billing-view";
import { useOrg } from "@/components/org-context";
import { PageHeader } from "@/components/ui/card";
import { ErrorState, Loading } from "@/components/ui/states";
import { useApi } from "@/hooks/use-api";
import type { Billing } from "@/types/api";

function BillingPage() {
  const { slug, reload: reloadOrg } = useOrg();
  const params = useSearchParams();
  const checkout = params.get("checkout");
  const { data, error, loading, reload } = useApi<Billing>(`/orgs/${slug}/billing`);
  useEffect(() => {
    if (checkout === "success") reloadOrg();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [checkout]);
  return (
    <>
      <PageHeader title="Billing and usage" />
      {loading ? <Loading /> : error ? <ErrorState error={error} onRetry={reload} /> : <BillingView slug={slug} data={data!} checkoutResult={checkout} />}
    </>
  );
}

export default function Page() {
  return <Suspense fallback={<Loading />}><BillingPage /></Suspense>;
}
