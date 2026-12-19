"use client";

import { createContext, useContext, type ReactNode } from "react";
import type { OrgDetail, Permission } from "@/types/api";

interface OrgState {
  slug: string;
  detail: OrgDetail;
  reload: () => void;
}

const Ctx = createContext<OrgState | null>(null);

export function OrgProvider({ value, children }: { value: OrgState; children: ReactNode }) {
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useOrg(): OrgState & { can: (p: Permission) => boolean; feature: (f: string) => boolean } {
  const v = useContext(Ctx);
  if (!v) throw new Error("useOrg must be used inside OrgProvider");
  return {
    ...v,
    // The UI hides what a role cannot do; the API enforces it regardless.
    can: (p) => v.detail.permissions.includes(p),
    feature: (f) => Boolean(v.detail.plan.features?.[f]),
  };
}
