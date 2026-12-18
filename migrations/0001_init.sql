-- AgentGuard Cloud initial schema.
--
-- Tenant isolation is enforced in the database as well as in the API:
-- every organization-owned table carries org_id, and child rows reference
-- their parents through composite (org_id, id) foreign keys, so a row can
-- never point at a parent that belongs to another organization.

-- Requires PostgreSQL 13 or later (gen_random_uuid is built in).

CREATE TABLE users (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    github_user_id  bigint NOT NULL UNIQUE,
    login           text NOT NULL,
    name            text NOT NULL DEFAULT '',
    avatar_url      text NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    last_login_at   timestamptz
);
CREATE INDEX users_login_idx ON users (lower(login));

-- Sessions are server-side. The browser holds only a random token; the
-- table stores its SHA-256 hash, so a database leak does not leak live
-- sessions. The GitHub user token is encrypted (AES-256-GCM) and is used
-- only to confirm which App installations the user can access.
CREATE TABLE sessions (
    id                      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    token_hash              bytea NOT NULL UNIQUE,
    user_id                 uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    github_token_enc        bytea,
    github_token_expires_at timestamptz,
    created_at              timestamptz NOT NULL DEFAULT now(),
    last_seen_at            timestamptz NOT NULL DEFAULT now(),
    expires_at              timestamptz NOT NULL,
    user_agent              text NOT NULL DEFAULT '',
    ip                      text NOT NULL DEFAULT ''
);
CREATE INDEX sessions_user_idx ON sessions (user_id);
CREATE INDEX sessions_expires_idx ON sessions (expires_at);

CREATE TABLE plans (
    id            text PRIMARY KEY,
    name          text NOT NULL,
    description   text NOT NULL DEFAULT '',
    price_cents   integer NOT NULL DEFAULT 0 CHECK (price_cents >= 0),
    currency      text NOT NULL DEFAULT 'USD',
    billing_interval text NOT NULL DEFAULT 'month' CHECK (billing_interval IN ('month', 'year')),
    -- limits: max_repositories, max_scans_per_month, max_members,
    -- history_days. A negative value means unlimited.
    limits        jsonb NOT NULL,
    -- features: automatic_scans, policies, custom_rules, audit_log,
    -- notifications_email.
    features      jsonb NOT NULL,
    public        boolean NOT NULL DEFAULT true,
    sort_order    integer NOT NULL DEFAULT 0,
    provider_price_id text NOT NULL DEFAULT ''
);

-- Initial plans. These are product concepts, not final prices; change
-- them with a migration or directly in the table (see
-- docs/billing-configuration.md).
INSERT INTO plans (id, name, description, price_cents, limits, features, sort_order) VALUES
('free', 'Free', 'For individuals and small projects.', 0,
 '{"max_repositories": 3, "max_scans_per_month": 50, "max_members": 3, "history_days": 14}',
 '{"automatic_scans": false, "policies": false, "custom_rules": false, "audit_log": false, "notifications_email": false}', 1),
('team', 'Team', 'Centralized findings and automatic scans for teams.', 4900,
 '{"max_repositories": 25, "max_scans_per_month": 2000, "max_members": 25, "history_days": 90}',
 '{"automatic_scans": true, "policies": true, "custom_rules": false, "audit_log": true, "notifications_email": false}', 2),
('business', 'Business', 'Custom rules, audit logs and notifications for larger organizations.', 19900,
 '{"max_repositories": 200, "max_scans_per_month": 20000, "max_members": 200, "history_days": 365}',
 '{"automatic_scans": true, "policies": true, "custom_rules": true, "audit_log": true, "notifications_email": true}', 3);

CREATE TABLE organizations (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    slug        text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$'),
    created_by  uuid REFERENCES users (id) ON DELETE SET NULL,
    settings    jsonb NOT NULL DEFAULT '{}',
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE organization_memberships (
    org_id      uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    user_id     uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    role        text NOT NULL CHECK (role IN ('owner', 'admin', 'member', 'viewer')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, user_id)
);
CREATE INDEX memberships_user_idx ON organization_memberships (user_id);

-- Invitations are addressed to a GitHub login, since every user signs in
-- with GitHub. The invitee sees and accepts them after signing in.
CREATE TABLE invitations (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    github_login  text NOT NULL,
    role          text NOT NULL CHECK (role IN ('admin', 'member', 'viewer')),
    status        text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'accepted', 'declined', 'revoked')),
    invited_by    uuid REFERENCES users (id) ON DELETE SET NULL,
    responded_by  uuid REFERENCES users (id) ON DELETE SET NULL,
    expires_at    timestamptz NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    responded_at  timestamptz,
    UNIQUE (org_id, id)
);
CREATE UNIQUE INDEX invitations_pending_idx ON invitations (org_id, lower(github_login)) WHERE status = 'pending';
CREATE INDEX invitations_login_idx ON invitations (lower(github_login)) WHERE status = 'pending';

CREATE TABLE subscriptions (
    id                        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id                    uuid NOT NULL UNIQUE REFERENCES organizations (id) ON DELETE CASCADE,
    plan_id                   text NOT NULL REFERENCES plans (id),
    status                    text NOT NULL DEFAULT 'active'
                              CHECK (status IN ('active', 'trialing', 'past_due', 'canceled', 'incomplete')),
    provider                  text NOT NULL DEFAULT 'none',
    provider_customer_id      text NOT NULL DEFAULT '',
    provider_subscription_id  text NOT NULL DEFAULT '',
    current_period_start      timestamptz,
    current_period_end        timestamptz,
    cancel_at_period_end      boolean NOT NULL DEFAULT false,
    created_at                timestamptz NOT NULL DEFAULT now(),
    updated_at                timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX subscriptions_provider_idx ON subscriptions (provider, provider_subscription_id)
    WHERE provider_subscription_id <> '';

-- A GitHub App installation belongs to at most one organization. It can
-- arrive by webhook before anyone claims it, so org_id may be NULL until
-- the setup callback links it.
CREATE TABLE github_installations (
    id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id                uuid REFERENCES organizations (id) ON DELETE CASCADE,
    installation_id       bigint NOT NULL UNIQUE,
    account_login         text NOT NULL DEFAULT '',
    account_type          text NOT NULL DEFAULT '',
    account_id            bigint NOT NULL DEFAULT 0,
    repository_selection  text NOT NULL DEFAULT '',
    suspended_at          timestamptz,
    removed_at            timestamptz,
    created_at            timestamptz NOT NULL DEFAULT now(),
    updated_at            timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, id)
);

CREATE TABLE repositories (
    id                       uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id                   uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    installation_ref         uuid NOT NULL,
    github_repo_id           bigint NOT NULL,
    name                     text NOT NULL,
    full_name                text NOT NULL,
    default_branch           text NOT NULL DEFAULT 'main',
    private                  boolean NOT NULL DEFAULT true,
    monitoring_enabled       boolean NOT NULL DEFAULT false,
    removed_at               timestamptz,
    last_scan_status         text,
    last_scan_at             timestamptz,
    last_successful_scan_at  timestamptz,
    last_scheduled_scan_at   timestamptz,
    created_at               timestamptz NOT NULL DEFAULT now(),
    updated_at               timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, github_repo_id),
    UNIQUE (org_id, id),
    FOREIGN KEY (org_id, installation_ref) REFERENCES github_installations (org_id, id) ON DELETE CASCADE
);
CREATE INDEX repositories_installation_idx ON repositories (installation_ref);
CREATE INDEX repositories_github_idx ON repositories (github_repo_id);

CREATE TABLE scans (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id            uuid NOT NULL,
    repository_id     uuid NOT NULL,
    trigger           text NOT NULL CHECK (trigger IN ('manual', 'push', 'schedule')),
    status            text NOT NULL DEFAULT 'queued'
                      CHECK (status IN ('queued', 'running', 'completed', 'failed', 'cancelled')),
    ref               text NOT NULL DEFAULT '',
    commit_sha        text NOT NULL DEFAULT '',
    scanner_version   text NOT NULL DEFAULT '',
    requested_by      uuid REFERENCES users (id) ON DELETE SET NULL,
    files_found       integer NOT NULL DEFAULT 0,
    files_scanned     integer NOT NULL DEFAULT 0,
    count_critical    integer NOT NULL DEFAULT 0,
    count_high        integer NOT NULL DEFAULT 0,
    count_medium      integer NOT NULL DEFAULT 0,
    count_low         integer NOT NULL DEFAULT 0,
    count_info        integer NOT NULL DEFAULT 0,
    new_findings      integer NOT NULL DEFAULT 0,
    resolved_findings integer NOT NULL DEFAULT 0,
    error_message     text NOT NULL DEFAULT '',
    created_at        timestamptz NOT NULL DEFAULT now(),
    started_at        timestamptz,
    completed_at      timestamptz,
    UNIQUE (org_id, id),
    FOREIGN KEY (org_id, repository_id) REFERENCES repositories (org_id, id) ON DELETE CASCADE
);
CREATE INDEX scans_org_created_idx ON scans (org_id, created_at DESC);
CREATE INDEX scans_repo_created_idx ON scans (repository_id, created_at DESC);
-- At most one queued or running scan per repository: duplicate requests
-- (a double click, a burst of pushes) join the existing scan.
CREATE UNIQUE INDEX scans_one_active_idx ON scans (repository_id) WHERE status IN ('queued', 'running');

-- The job queue. A worker claims a job with FOR UPDATE SKIP LOCKED and
-- holds a lease (locked_until). A job whose lease expired is reclaimed;
-- results are written only if the worker still holds the lease, so a
-- stalled worker that wakes up late cannot overwrite a newer attempt.
CREATE TABLE scan_jobs (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL,
    scan_id       uuid NOT NULL UNIQUE,
    status        text NOT NULL DEFAULT 'queued'
                  CHECK (status IN ('queued', 'running', 'done', 'failed', 'cancelled')),
    attempts      integer NOT NULL DEFAULT 0,
    max_attempts  integer NOT NULL DEFAULT 3,
    run_after     timestamptz NOT NULL DEFAULT now(),
    locked_by     text NOT NULL DEFAULT '',
    lease_token   uuid,
    locked_until  timestamptz,
    last_error    text NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (org_id, scan_id) REFERENCES scans (org_id, id) ON DELETE CASCADE
);
CREATE INDEX scan_jobs_ready_idx ON scan_jobs (run_after) WHERE status = 'queued';
CREATE INDEX scan_jobs_lease_idx ON scan_jobs (locked_until) WHERE status = 'running';

-- One row per distinct issue in a repository, identified by a stable
-- fingerprint (rule, file and normalized content, not line number).
CREATE TABLE findings (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id              uuid NOT NULL,
    repository_id       uuid NOT NULL,
    fingerprint         text NOT NULL,
    rule_id             text NOT NULL,
    title               text NOT NULL,
    description         text NOT NULL DEFAULT '',
    detail              text NOT NULL DEFAULT '',
    severity            text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    confidence          text NOT NULL CHECK (confidence IN ('high', 'medium', 'low')),
    file_path           text NOT NULL,
    line                integer NOT NULL DEFAULT 0,
    col                 integer NOT NULL DEFAULT 0,
    evidence            text NOT NULL DEFAULT '',
    remediation         text NOT NULL DEFAULT '',
    status              text NOT NULL DEFAULT 'open'
                        CHECK (status IN ('open', 'resolved', 'dismissed', 'accepted_risk')),
    status_reason       text NOT NULL DEFAULT '',
    status_changed_by   uuid REFERENCES users (id) ON DELETE SET NULL,
    status_changed_at   timestamptz,
    present             boolean NOT NULL DEFAULT true,
    times_reintroduced  integer NOT NULL DEFAULT 0,
    first_scan_id       uuid,
    last_scan_id        uuid,
    first_detected_at   timestamptz NOT NULL DEFAULT now(),
    last_detected_at    timestamptz NOT NULL DEFAULT now(),
    resolved_at         timestamptz,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    UNIQUE (repository_id, fingerprint),
    UNIQUE (org_id, id),
    FOREIGN KEY (org_id, repository_id) REFERENCES repositories (org_id, id) ON DELETE CASCADE
);
CREATE INDEX findings_org_status_idx ON findings (org_id, status, severity);
CREATE INDEX findings_repo_idx ON findings (repository_id, status);

-- Which findings each scan saw, with the location in that scan's commit.
CREATE TABLE scan_findings (
    org_id      uuid NOT NULL,
    scan_id     uuid NOT NULL,
    finding_id  uuid NOT NULL,
    line        integer NOT NULL DEFAULT 0,
    col         integer NOT NULL DEFAULT 0,
    is_new      boolean NOT NULL DEFAULT false,
    PRIMARY KEY (scan_id, finding_id),
    FOREIGN KEY (org_id, scan_id) REFERENCES scans (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, finding_id) REFERENCES findings (org_id, id) ON DELETE CASCADE
);
CREATE INDEX scan_findings_finding_idx ON scan_findings (finding_id);

CREATE TABLE finding_events (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id      uuid NOT NULL,
    finding_id  uuid NOT NULL,
    scan_id     uuid,
    kind        text NOT NULL CHECK (kind IN ('detected', 'resolved', 'reintroduced', 'dismissed', 'accepted_risk', 'reopened')),
    actor_id    uuid REFERENCES users (id) ON DELETE SET NULL,
    note        text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (org_id, finding_id) REFERENCES findings (org_id, id) ON DELETE CASCADE
);
CREATE INDEX finding_events_finding_idx ON finding_events (finding_id, created_at);

-- Security policy: one organization-wide row (repository_id NULL) and
-- optional per-repository overrides. NULL columns in an override inherit
-- the organization value.
CREATE TABLE security_policies (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id             uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    repository_id      uuid,
    min_severity       text CHECK (min_severity IN ('critical', 'high', 'medium', 'low', 'info')),
    disabled_rules     text[],
    custom_rules_yaml  text,
    scan_schedule      text CHECK (scan_schedule IN ('off', 'daily', 'weekly')),
    dismiss_min_role   text CHECK (dismiss_min_role IN ('owner', 'admin', 'member')),
    updated_by         uuid REFERENCES users (id) ON DELETE SET NULL,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (org_id, repository_id) REFERENCES repositories (org_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX security_policies_org_idx ON security_policies (org_id) WHERE repository_id IS NULL;
CREATE UNIQUE INDEX security_policies_repo_idx ON security_policies (org_id, repository_id) WHERE repository_id IS NOT NULL;

-- Audit log: append-only. Updates are always refused; deletes only when
-- the transaction has set agentguard.allow_audit_delete (organization
-- deletion and retention cleanup do that, nothing else).
CREATE TABLE audit_logs (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id         uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    actor_id       uuid REFERENCES users (id) ON DELETE SET NULL,
    actor_login    text NOT NULL DEFAULT '',
    action         text NOT NULL,
    resource_type  text NOT NULL DEFAULT '',
    resource_id    text NOT NULL DEFAULT '',
    metadata       jsonb NOT NULL DEFAULT '{}',
    created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_logs_org_created_idx ON audit_logs (org_id, created_at DESC);

CREATE FUNCTION audit_logs_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION 'audit_logs is append-only';
    END IF;
    IF coalesce(current_setting('agentguard.allow_audit_delete', true), '') <> 'on' THEN
        RAISE EXCEPTION 'audit_logs rows can only be deleted by retention or organization deletion';
    END IF;
    RETURN OLD;
END;
$$;
CREATE TRIGGER audit_logs_append_only BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION audit_logs_guard();

-- In-app notifications, one row per recipient.
CREATE TABLE notifications (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id      uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    user_id     uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    kind        text NOT NULL,
    title       text NOT NULL,
    body        text NOT NULL DEFAULT '',
    link        text NOT NULL DEFAULT '',
    read_at     timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX notifications_user_idx ON notifications (user_id, org_id, created_at DESC);

CREATE TABLE notification_preferences (
    org_id          uuid PRIMARY KEY REFERENCES organizations (id) ON DELETE CASCADE,
    in_app_enabled  boolean NOT NULL DEFAULT true,
    email_enabled   boolean NOT NULL DEFAULT false,
    email_recipients text[] NOT NULL DEFAULT '{}',
    kinds           text[] NOT NULL DEFAULT '{scan_failed,new_high_findings,repository_disconnected,usage_limit}',
    updated_at      timestamptz NOT NULL DEFAULT now()
);

-- The notification outbox. Events are written in the same transaction as
-- the change that caused them, then delivered by the worker with retries.
CREATE TABLE notification_outbox (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    kind          text NOT NULL,
    payload       jsonb NOT NULL DEFAULT '{}',
    dedupe_key    text,
    status        text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'delivered', 'failed')),
    attempts      integer NOT NULL DEFAULT 0,
    run_after     timestamptz NOT NULL DEFAULT now(),
    last_error    text NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now(),
    delivered_at  timestamptz
);
CREATE INDEX notification_outbox_ready_idx ON notification_outbox (run_after) WHERE status = 'pending';
CREATE UNIQUE INDEX notification_outbox_dedupe_idx ON notification_outbox (org_id, dedupe_key) WHERE dedupe_key IS NOT NULL;

CREATE TABLE usage_records (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    metric        text NOT NULL CHECK (metric IN ('scan')),
    quantity      integer NOT NULL DEFAULT 1,
    period_start  date NOT NULL,
    reference_id  uuid,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX usage_records_org_period_idx ON usage_records (org_id, metric, period_start);

-- Webhook deliveries already processed, for idempotency.
CREATE TABLE webhook_deliveries (
    source        text NOT NULL,
    delivery_id   text NOT NULL,
    event         text NOT NULL DEFAULT '',
    received_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (source, delivery_id)
);
CREATE INDEX webhook_deliveries_received_idx ON webhook_deliveries (received_at);
