"use client";

import { Search, X } from "lucide-react";
import type { Confidence, FindingStatus, Repository, Severity } from "@/types/api";
import { Input, Select } from "@/components/ui/input";
import { cn } from "@/lib/utils";

export interface FindingFilters {
  q: string;
  severity: Severity[];
  status: FindingStatus | "";
  confidence: Confidence | "";
  repository_id: string;
  rule_id: string;
}

export const defaultFilters: FindingFilters = { q: "", severity: [], status: "open", confidence: "", repository_id: "", rule_id: "" };

const sevs: Severity[] = ["critical", "high", "medium", "low", "info"];
const sevOn: Record<Severity, string> = {
  critical: "border-sev-critical bg-sev-critical-bg text-sev-critical",
  high: "border-sev-high bg-sev-high-bg text-sev-high",
  medium: "border-sev-medium bg-sev-medium-bg text-sev-medium",
  low: "border-sev-low bg-sev-low-bg text-sev-low",
  info: "border-sev-info bg-sev-info-bg text-sev-info",
};

export function FindingsFilters({ value, onChange, repositories, rules }: {
  value: FindingFilters;
  onChange: (f: FindingFilters) => void;
  repositories: Pick<Repository, "id" | "full_name">[];
  rules: { rule_id: string; title: string; count: number }[];
}) {
  const set = <K extends keyof FindingFilters>(k: K, v: FindingFilters[K]) => onChange({ ...value, [k]: v });
  const changed = JSON.stringify(value) !== JSON.stringify(defaultFilters);
  return (
    <div className="space-y-3 border-b border-line px-5 py-3.5">
      <div className="flex flex-wrap gap-2">
        <div className="relative min-w-56 flex-1">
          <Search className="pointer-events-none absolute left-2.5 top-2.5 size-4 text-muted" aria-hidden />
          <Input aria-label="Search findings" placeholder="Search title, file or rule" className="pl-8" value={value.q} onChange={(e) => set("q", e.target.value)} />
        </div>
        <Select aria-label="Status" className="w-40" value={value.status} onChange={(e) => set("status", e.target.value as FindingStatus | "")}>
          <option value="">Any status</option>
          <option value="open">Open</option>
          <option value="resolved">Resolved</option>
          <option value="dismissed">Dismissed</option>
          <option value="accepted_risk">Accepted risk</option>
        </Select>
        <Select aria-label="Repository" className="w-52" value={value.repository_id} onChange={(e) => set("repository_id", e.target.value)}>
          <option value="">All repositories</option>
          {repositories.map((r) => <option key={r.id} value={r.id}>{r.full_name}</option>)}
        </Select>
        <Select aria-label="Rule" className="w-52" value={value.rule_id} onChange={(e) => set("rule_id", e.target.value)}>
          <option value="">All rules</option>
          {rules.map((r) => <option key={r.rule_id} value={r.rule_id}>{r.rule_id} · {r.title}</option>)}
        </Select>
        <Select aria-label="Confidence" className="w-44" value={value.confidence} onChange={(e) => set("confidence", e.target.value as Confidence | "")}>
          <option value="">Any confidence</option>
          <option value="high">High confidence</option>
          <option value="medium">Medium confidence</option>
          <option value="low">Low confidence</option>
        </Select>
      </div>
      <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Severity">
        {sevs.map((s) => {
          const on = value.severity.includes(s);
          return (
            <button key={s} type="button" aria-pressed={on}
              onClick={() => set("severity", on ? value.severity.filter((x) => x !== s) : [...value.severity, s])}
              className={cn("rounded-full border px-2.5 py-0.5 text-xs font-medium capitalize transition-colors", on ? sevOn[s] : "border-line-strong text-ink-2 hover:bg-canvas")}>
              {s}
            </button>
          );
        })}
        {changed && (
          <button type="button" onClick={() => onChange(defaultFilters)} className="ml-2 inline-flex items-center gap-1 text-xs font-medium text-muted hover:text-ink">
            <X className="size-3.5" aria-hidden /> Reset filters
          </button>
        )}
      </div>
    </div>
  );
}
