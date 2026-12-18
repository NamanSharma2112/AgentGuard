// Types for the AgentGuard Cloud API (/api/v1). They mirror
// cloud/openapi.yaml, which is the contract.

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "high" | "medium" | "low";
export type Role = "owner" | "admin" | "member" | "viewer";
export type ScanStatus = "queued" | "running" | "completed" | "failed" | "cancelled";
export type FindingStatus = "open" | "resolved" | "dismissed" | "accepted_risk";
export type Permission =
  | "org:view" | "org:update" | "org:delete" | "members:manage" | "owners:manage" | "github:manage"
  | "repositories:manage" | "scans:trigger" | "scans:cancel" | "findings:triage" | "policies:manage"
  | "audit:view" | "billing:manage" | "notifications:manage";

export interface ApiErrorBody {
  error: { code: string; message: string; details?: Record<string, unknown> };
}

export interface Page<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export interface Meta {
  environment: "development" | "test" | "production";
  github_configured: boolean;
  github_app_slug: string;
  dev_login: boolean;
  billing_provider: string;
  billing_live: boolean;
  email_provider: string;
  scanner_version: string;
}

export interface User {
  id: string;
  github_user_id: number;
  login: string;
  name: string;
  avatar_url: string;
}

export interface Organization {
  id: string;
  name: string;
  slug: string;
  created_at: string;
  role?: Role;
}

export interface Invitation {
  id: string;
  org_id: string;
  org_name?: string;
  org_slug?: string;
  github_login: string;
  role: Role;
  status: string;
  expires_at: string;
  created_at: string;
}

export interface Session {
  user: User;
  csrf_token: string;
  expires_at: string;
  organizations: Organization[];
  invitations: Invitation[];
  github_token_valid: boolean;
}

export interface PlanLimits {
  max_repositories: number;
  max_scans_per_month: number;
  max_members: number;
  history_days: number;
}

export interface Plan {
  id: string;
  name: string;
  description: string;
  price_cents: number;
  currency: string;
  billing_interval: string;
  limits: PlanLimits;
  features: Record<string, boolean>;
}

export interface Subscription {
  plan_id: string;
  status: string;
  provider: string;
  current_period_start: string | null;
  current_period_end: string | null;
  cancel_at_period_end: boolean;
}

export interface OrgDetail {
  organization: Organization;
  role: Role;
  permissions: Permission[];
  plan: Plan;
  subscription: Subscription;
}

export interface Counts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface Installation {
  id: string;
  installation_id: number;
  account_login: string;
  account_type: string;
  repository_selection: string;
  suspended_at?: string;
  created_at: string;
  repository_count: number;
}

export interface Repository {
  id: string;
  github_repo_id: number;
  name: string;
  full_name: string;
  default_branch: string;
  private: boolean;
  monitoring_enabled: boolean;
  removed_at?: string;
  last_scan_status: ScanStatus | null;
  last_scan_at: string | null;
  last_successful_scan_at: string | null;
  created_at: string;
  updated_at: string;
  open_findings: number;
  open_critical: number;
  open_high: number;
}

export interface Scan {
  id: string;
  repository_id: string;
  repository_full_name: string;
  trigger: "manual" | "push" | "schedule";
  status: ScanStatus;
  ref: string;
  commit_sha: string;
  scanner_version: string;
  files_found: number;
  files_scanned: number;
  counts: Counts;
  new_findings: number;
  resolved_findings: number;
  error_message?: string;
  attempts: number;
  max_attempts: number;
  next_attempt_at?: string;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
  duration_ms: number | null;
}

export interface Finding {
  id: string;
  repository_id: string;
  repository_full_name: string;
  fingerprint: string;
  rule_id: string;
  title: string;
  description: string;
  detail: string;
  severity: Severity;
  confidence: Confidence;
  file_path: string;
  line: number;
  column: number;
  evidence: string;
  remediation: string;
  status: FindingStatus;
  status_reason: string;
  status_changed_at?: string;
  present: boolean;
  times_reintroduced: number;
  first_detected_at: string;
  last_detected_at: string;
  resolved_at?: string;
}

export interface FindingEvent {
  id: string;
  kind: string;
  scan_id?: string;
  actor_login?: string;
  note: string;
  created_at: string;
}

export interface TrendPoint {
  day: string;
  scans: number;
  failed: number;
  critical: number;
  high: number;
  medium: number;
  low_info: number;
}

export interface Overview {
  stats: {
    repositories_monitored: number;
    repositories_total: number;
    findings_total: number;
    open_findings: number;
    open_critical: number;
    open_high: number;
    resolved: number;
    dismissed: number;
    scans_last_30_days: number;
    failed_scans_last_30_days: number;
    installations: number;
  };
  recent_scans: Scan[];
  recent_activity: AuditEntry[];
  trend: TrendPoint[];
}

export interface AuditEntry {
  id: string;
  actor_login: string;
  action: string;
  resource_type: string;
  resource_id: string;
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface Member {
  user_id: string;
  login: string;
  name: string;
  avatar_url: string;
  role: Role;
  joined_at: string;
}

export interface PolicyRow {
  id: string;
  repository_id: string | null;
  min_severity: Severity | null;
  disabled_rules: string[] | null;
  custom_rules_yaml: string | null;
  scan_schedule: "off" | "daily" | "weekly" | null;
  dismiss_min_role: "owner" | "admin" | "member" | null;
  updated_at: string;
}

export interface PolicyResponse {
  policy: PolicyRow | null;
  effective: {
    min_severity: Severity;
    disabled_rules: string[] | null;
    custom_rules_yaml: string;
    scan_schedule: string;
    dismiss_min_role: string;
  };
  description: string[];
  known_rules: string[];
  can_edit: boolean;
  plan_allows: { policies: boolean; custom_rules: boolean };
}

export interface RuleInfo {
  id: string;
  title: string;
  category: string;
  severity: Severity;
  confidence: Confidence;
  description: string;
  remediation: string;
}

export interface Notification {
  id: string;
  kind: string;
  title: string;
  body: string;
  link: string;
  read_at: string | null;
  created_at: string;
}

export interface Billing {
  plan: Plan;
  subscription: Subscription;
  usage: { monitored_repositories: number; scans_this_month: number; members: number };
  plans: Plan[];
  provider: string;
  live: boolean;
  can_manage: boolean;
}
