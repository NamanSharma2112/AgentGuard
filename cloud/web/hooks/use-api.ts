"use client";

import { useCallback, useEffect, useState } from "react";
import { api, ApiError } from "@/lib/api";

export interface ApiState<T> {
  data: T | undefined;
  error: ApiError | undefined;
  loading: boolean;
  reload: () => void;
}

interface Result<T> {
  path: string | null;
  data?: T;
  error?: ApiError;
}

/**
 * Loads a GET endpoint. Pass null to skip loading. While a reload or poll
 * refreshes the same path, the previous data stays on screen.
 */
export function useApi<T>(path: string | null, opts: { pollMs?: number } = {}): ApiState<T> {
  const [result, setResult] = useState<Result<T>>({ path: null });
  const [tick, setTick] = useState(0);

  useEffect(() => {
    if (path === null) return;
    const ctrl = new AbortController();
    api<T>(path, { signal: ctrl.signal })
      .then((data) => setResult({ path, data }))
      .catch((e: unknown) => {
        if (e instanceof DOMException && e.name === "AbortError") return;
        setResult((prev) => ({ path, data: prev.path === path ? prev.data : undefined, error: e instanceof ApiError ? e : new ApiError(0, "unknown", String(e)) }));
      });
    return () => ctrl.abort();
  }, [path, tick]);

  useEffect(() => {
    if (!opts.pollMs || path === null) return;
    const t = setInterval(() => setTick((n) => n + 1), opts.pollMs);
    return () => clearInterval(t);
  }, [opts.pollMs, path]);

  const reload = useCallback(() => setTick((n) => n + 1), []);
  const current = result.path === path;
  return {
    data: current ? result.data : undefined,
    // A failed poll keeps showing the data loaded before it.
    error: current && !result.data ? result.error : undefined,
    loading: path !== null && !current,
    reload,
  };
}
