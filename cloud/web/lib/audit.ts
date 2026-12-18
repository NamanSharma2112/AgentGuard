import type { AuditEntry } from "@/types/api";

const phrases: Record<string, string> = {
  "auth.sign_in": "signed in",
  "org.created": "created the organization",
  "org.updated": "updated organization settings",
  "member.invited": "invited",
  "member.removed": "removed a member",
  "member.role_changed": "changed a member's role",
  "invitation.accepted": "accepted an invitation",
  "invitation.declined": "declined an invitation",
  "invitation.revoked": "revoked an invitation",
  "github.installation_connected": "connected GitHub installation",
  "github.installation_removed": "removed GitHub installation",
  "repository.monitoring_enabled": "turned on monitoring for",
  "repository.monitoring_disabled": "turned off monitoring for",
  "repository.removed": "lost access to",
  "scan.triggered": "started a scan of",
  "scan.cancelled": "cancelled a scan",
  "finding.dismissed": "dismissed a finding",
  "finding.accepted_risk": "accepted the risk of a finding",
  "finding.reopened": "reopened a finding",
  "policy.updated": "updated the organization policy",
  "policy.custom_rules_changed": "changed custom rules",
  "policy.repository_override_updated": "updated a repository policy",
  "policy.repository_override_removed": "removed a repository policy",
  "notifications.updated": "updated notification settings",
  "billing.checkout_started": "started checkout",
  "billing.subscription_changed": "subscription changed",
};

function str(v: unknown): string | undefined {
  return typeof v === "string" && v ? v : undefined;
}

/** A short human description of an audit entry, without the actor. */
export function describeAudit(a: AuditEntry): string {
  const m = a.metadata ?? {};
  const base = phrases[a.action] ?? a.action.replace(/[._]/g, " ");
  const target = str(m.repository) ?? str(m.github_login) ?? str(m.account);
  let extra = "";
  if (a.action === "member.role_changed" && str(m.from) && str(m.to)) extra = ` (${m.from} → ${m.to})`;
  if (a.action === "member.invited" && str(m.role)) extra = ` as ${m.role}`;
  if (a.action === "billing.subscription_changed" && str(m.plan)) extra = ` to ${m.plan}`;
  const joiner = a.action.startsWith("finding.") ? " in " : " ";
  return target ? `${base}${joiner}${target}${extra}` : base + extra;
}

export const auditActions = Object.keys(phrases);
