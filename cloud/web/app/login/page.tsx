"use client";

import { Suspense, useEffect } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { LoginView } from "@/components/login-view";
import { useSession } from "@/components/session";
import { Loading } from "@/components/ui/states";

function Login() {
  const params = useSearchParams();
  const router = useRouter();
  const { session, meta, loading, refresh } = useSession();
  const ret = params.get("return_to");

  useEffect(() => {
    if (session) router.replace(ret && ret.startsWith("/") && !ret.startsWith("//") ? ret : "/orgs");
  }, [session, ret, router]);

  if (loading) return <Loading />;
  return <LoginView meta={meta} error={params.get("error")} returnTo={ret} onSignedIn={() => void refresh()} />;
}

export default function LoginPage() {
  return (
    <Suspense fallback={<Loading />}>
      <Login />
    </Suspense>
  );
}
