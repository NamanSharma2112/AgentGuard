"use client";

import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { useRouter } from "next/navigation";
import { api, ApiError, setCsrfToken } from "@/lib/api";
import type { Meta, Session } from "@/types/api";

interface SessionState {
  session: Session | null;
  meta: Meta | null;
  loading: boolean;
  error: ApiError | null;
  refresh: () => Promise<void>;
  logout: () => Promise<void>;
}

const Ctx = createContext<SessionState | null>(null);

export function SessionProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<Session | null>(null);
  const [meta, setMeta] = useState<Meta | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiError | null>(null);
  const router = useRouter();

  const refresh = useCallback(async () => {
    try {
      const [m, s] = await Promise.all([
        api<Meta>("/meta"),
        api<Session>("/auth/session").catch((e: unknown) => {
          if (e instanceof ApiError && e.status === 401) return null;
          throw e;
        }),
      ]);
      setMeta(m);
      setSession(s);
      setCsrfToken(s?.csrf_token ?? "");
      setError(null);
    } catch (e) {
      setError(e instanceof ApiError ? e : new ApiError(0, "unknown", String(e)));
    } finally {
      setLoading(false);
    }
  }, []);

  const logout = useCallback(async () => {
    try {
      await api("/auth/logout", { method: "POST" });
    } finally {
      setSession(null);
      setCsrfToken("");
      router.push("/");
    }
  }, [router]);

  useEffect(() => {
    // Loading the session is an external sync; refresh sets state when it resolves.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void refresh();
  }, [refresh]);

  return <Ctx.Provider value={{ session, meta, loading, error, refresh, logout }}>{children}</Ctx.Provider>;
}

export function useSession(): SessionState {
  const v = useContext(Ctx);
  if (!v) throw new Error("useSession must be used inside SessionProvider");
  return v;
}

/** For tests and previews: provides a fixed session value. */
export function StaticSession({ value, children }: { value: Partial<SessionState>; children: ReactNode }) {
  const full: SessionState = {
    session: null, meta: null, loading: false, error: null,
    refresh: async () => {}, logout: async () => {}, ...value,
  };
  return <Ctx.Provider value={full}>{children}</Ctx.Provider>;
}
