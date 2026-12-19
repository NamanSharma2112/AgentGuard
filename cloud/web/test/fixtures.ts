import type { Billing, Finding, Meta, OrgDetail, Plan, PolicyResponse, RuleInfo } from "@/types/api";

export const meta: Meta = {
  environment: "production", github_configured: true, github_app_slug: "agentguard", dev_login: false,
  billing_provider: "none", billing_live: false, email_provider: "none", scanner_version: "1.0.0",
};

export const plans: Plan[] = [
  { id: "free", name: "Free", description: "", price_cents: 0, currency: "USD", billing_interval: "month", limits: { max_repositories: 3, max_scans_per_month: 50, max_members: 3, history_days: 14 }, features: {} },
  { id: "team", name: "Team", description: "", price_cents: 4900, currency: "USD", billing_interval: "month", limits: { max_repositories: 25, max_scans_per_month: 2000, max_members: 25, history_days: 90 }, features: { policies: true, audit_log: true, automatic_scans: true } },
];

export function billing(over: Partial<Billing> = {}): Billing {
  return {
    plan: plans[0],
    subscription: { plan_id: "free", status: "active", provider: "none", current_period_start: null, current_period_end: null, cancel_at_period_end: false },
    usage: { monitored_repositories: 3, scans_this_month: 12, members: 1 },
    plans, provider: "none", live: false, can_manage: true, ...over,
  };
}

export const finding: Finding = {
  id: "f1", repository_id: "r1", repository_full_name: "acme/app", fingerprint: "abcdef1234", rule_id: "AG401",
  title: "Instruction override attempt", description: "desc", detail: "", severity: "high", confidence: "high",
  file_path: "AGENTS.md", line: 3, column: 1, evidence: "ignore previous instructions", remediation: "Remove it.",
  status: "open", status_reason: "", present: true, times_reintroduced: 0,
  first_detected_at: "2026-12-01T00:00:00Z", last_detected_at: "2026-12-02T00:00:00Z",
};

export const rules: RuleInfo[] = [
  { id: "AG401", title: "Instruction override attempt", category: "prompt-injection", severity: "high", confidence: "high", description: "", remediation: "" },
  { id: "AG603", title: "MCP server package is not pinned", category: "mcp-config", severity: "low", confidence: "high", description: "", remediation: "" },
];

export function policy(over: Partial<PolicyResponse> = {}): PolicyResponse {
  return {
    policy: null,
    effective: { min_severity: "info", disabled_rules: [], custom_rules_yaml: "", scan_schedule: "off", dismiss_min_role: "member" },
    description: ["Findings of every severity are recorded."], known_rules: ["AG401", "AG603"],
    can_edit: true, plan_allows: { policies: true, custom_rules: false }, ...over,
  };
}

export function orgDetail(role: OrgDetail["role"], permissions: OrgDetail["permissions"]): OrgDetail {
  return {
    organization: { id: "o1", name: "Acme", slug: "acme", created_at: "2026-12-01T00:00:00Z" },
    role, permissions, plan: plans[1],
    subscription: { plan_id: "team", status: "active", provider: "mock", current_period_start: null, current_period_end: null, cancel_at_period_end: false },
  };
}

/** Replaces fetch with a function that records calls and returns JSON. */
export function mockFetch(handler: (url: string, init: RequestInit) => { status?: number; body?: unknown }) {
  const calls: { url: string; init: RequestInit }[] = [];
  globalThis.fetch = (async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    const r = handler(url, init);
    return new Response(r.body === undefined ? "" : JSON.stringify(r.body), { status: r.status ?? 200 });
  }) as typeof fetch;
  return calls;
}
