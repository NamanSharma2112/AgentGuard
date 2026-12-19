"use client";

import { useEffect, type ReactNode } from "react";
import { usePathname, useRouter } from "next/navigation";
import { useSession } from "@/components/session";
import { ErrorState, Loading } from "@/components/ui/states";

/** Sends signed-out visitors to /login and returns them here afterwards. */
export function RequireSession({ children }: { children: ReactNode }) {
  const { session, loading, error, refresh } = useSession();
  const router = useRouter();
  const path = usePathname();

  useEffect(() => {
    if (!loading && !session && !error) router.replace(`/login?return_to=${encodeURIComponent(path)}`);
  }, [loading, session, error, router, path]);

  if (error) return <ErrorState error={error} onRetry={() => void refresh()} />;
  if (!session) return <Loading />;
  return <>{children}</>;
}
