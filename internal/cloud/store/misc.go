package store

import (
	"context"
	"encoding/json"
	"time"
)

// Policy is a security policy row. In a repository override, nil fields
// inherit the organization policy.
type Policy struct {
	ID              string    `json:"id"`
	RepositoryID    *string   `json:"repository_id"`
	MinSeverity     *string   `json:"min_severity"`
	DisabledRules   []string  `json:"disabled_rules"`
	CustomRulesYAML *string   `json:"custom_rules_yaml"`
	ScanSchedule    *string   `json:"scan_schedule"`
	DismissMinRole  *string   `json:"dismiss_min_role"`
	UpdatedBy       *string   `json:"updated_by,omitempty"`
	UpdatedAt       time.Time `json:"updated_at"`
}

const policyCols = `id, repository_id, min_severity, disabled_rules, custom_rules_yaml, scan_schedule, dismiss_min_role, updated_by, updated_at`

func scanPolicy(row interface{ Scan(...any) error }) (*Policy, error) {
	var p Policy
	if err := row.Scan(&p.ID, &p.RepositoryID, &p.MinSeverity, &p.DisabledRules, &p.CustomRulesYAML, &p.ScanSchedule, &p.DismissMinRole, &p.UpdatedBy, &p.UpdatedAt); err != nil {
		return nil, notFound(err)
	}
	return &p, nil
}

// OrgPolicy returns the organization-wide policy.
func (s *Store) OrgPolicy(ctx context.Context, orgID string) (*Policy, error) {
	return scanPolicy(s.db.QueryRow(ctx, `SELECT `+policyCols+` FROM security_policies WHERE org_id = $1 AND repository_id IS NULL`, orgID))
}

// RepoPolicy returns a repository's override, or ErrNotFound.
func (s *Store) RepoPolicy(ctx context.Context, orgID, repoID string) (*Policy, error) {
	return scanPolicy(s.db.QueryRow(ctx, `SELECT `+policyCols+` FROM security_policies WHERE org_id = $1 AND repository_id = $2`, orgID, repoID))
}

// SavePolicy writes the organization policy (repoID nil) or a
// repository override.
func (s *Store) SavePolicy(ctx context.Context, orgID string, repoID *string, p Policy, actorID string) (*Policy, error) {
	if p.DisabledRules == nil && repoID == nil {
		p.DisabledRules = []string{}
	}
	if repoID == nil {
		return scanPolicy(s.db.QueryRow(ctx, `
			UPDATE security_policies SET min_severity = $2, disabled_rules = $3, custom_rules_yaml = $4, scan_schedule = $5,
			  dismiss_min_role = $6, updated_by = $7, updated_at = now()
			WHERE org_id = $1 AND repository_id IS NULL RETURNING `+policyCols,
			orgID, p.MinSeverity, p.DisabledRules, p.CustomRulesYAML, p.ScanSchedule, p.DismissMinRole, actorID))
	}
	return scanPolicy(s.db.QueryRow(ctx, `
		INSERT INTO security_policies (org_id, repository_id, min_severity, disabled_rules, custom_rules_yaml, scan_schedule, dismiss_min_role, updated_by)
		VALUES ($1, $2, $3, $4, $5, $6, NULL, $7)
		ON CONFLICT (org_id, repository_id) WHERE repository_id IS NOT NULL DO UPDATE SET
		  min_severity = EXCLUDED.min_severity, disabled_rules = EXCLUDED.disabled_rules, custom_rules_yaml = EXCLUDED.custom_rules_yaml,
		  scan_schedule = EXCLUDED.scan_schedule, updated_by = EXCLUDED.updated_by, updated_at = now()
		RETURNING `+policyCols, orgID, *repoID, p.MinSeverity, p.DisabledRules, p.CustomRulesYAML, p.ScanSchedule, actorID))
}

// DeleteRepoPolicy removes a repository override.
func (s *Store) DeleteRepoPolicy(ctx context.Context, orgID, repoID string) error {
	tag, err := s.db.Exec(ctx, `DELETE FROM security_policies WHERE org_id = $1 AND repository_id = $2`, orgID, repoID)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// AuditEntry is one audit log record.
type AuditEntry struct {
	ID           string          `json:"id"`
	ActorID      *string         `json:"actor_id,omitempty"`
	ActorLogin   string          `json:"actor_login"`
	Action       string          `json:"action"`
	ResourceType string          `json:"resource_type"`
	ResourceID   string          `json:"resource_id"`
	Metadata     json.RawMessage `json:"metadata"`
	CreatedAt    time.Time       `json:"created_at"`
}

// AppendAudit adds an audit record. metadata must not contain secrets.
func (s *Store) AppendAudit(ctx context.Context, orgID string, actorID *string, actorLogin, action, resourceType, resourceID string, metadata map[string]any) error {
	if metadata == nil {
		metadata = map[string]any{}
	}
	data, err := json.Marshal(metadata)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(ctx, `INSERT INTO audit_logs (org_id, actor_id, actor_login, action, resource_type, resource_id, metadata)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`, orgID, actorID, actorLogin, action, resourceType, resourceID, data)
	return err
}

// AuditFilter filters ListAudit.
type AuditFilter struct {
	Action string
	Page   Page
}

// ListAudit lists audit records, newest first.
func (s *Store) ListAudit(ctx context.Context, orgID string, f AuditFilter) ([]AuditEntry, int, error) {
	where := ` WHERE org_id = $1 AND ($2 = '' OR action LIKE $2 || '%')`
	var total int
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM audit_logs`+where, orgID, f.Action).Scan(&total); err != nil {
		return nil, 0, err
	}
	p := f.Page.clamp()
	rows, err := s.db.Query(ctx, `SELECT id, actor_id, actor_login, action, resource_type, resource_id, metadata, created_at FROM audit_logs`+where+
		` ORDER BY created_at DESC, id LIMIT $3 OFFSET $4`, orgID, f.Action, p.Limit, p.Offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var a AuditEntry
		if err := rows.Scan(&a.ID, &a.ActorID, &a.ActorLogin, &a.Action, &a.ResourceType, &a.ResourceID, &a.Metadata, &a.CreatedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, a)
	}
	return out, total, rows.Err()
}

// Notification is an in-app notification.
type Notification struct {
	ID        string     `json:"id"`
	Kind      string     `json:"kind"`
	Title     string     `json:"title"`
	Body      string     `json:"body"`
	Link      string     `json:"link"`
	ReadAt    *time.Time `json:"read_at"`
	CreatedAt time.Time  `json:"created_at"`
}

// ListNotifications lists a user's notifications in an organization.
func (s *Store) ListNotifications(ctx context.Context, orgID, userID string, limit int) ([]Notification, int, error) {
	var unread int
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM notifications WHERE org_id = $1 AND user_id = $2 AND read_at IS NULL`, orgID, userID).Scan(&unread); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.Query(ctx, `SELECT id, kind, title, body, link, read_at, created_at FROM notifications
		WHERE org_id = $1 AND user_id = $2 ORDER BY created_at DESC LIMIT $3`, orgID, userID, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Notification{}
	for rows.Next() {
		var n Notification
		if err := rows.Scan(&n.ID, &n.Kind, &n.Title, &n.Body, &n.Link, &n.ReadAt, &n.CreatedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, n)
	}
	return out, unread, rows.Err()
}

// MarkNotificationsRead marks one (id) or all (id empty) as read.
func (s *Store) MarkNotificationsRead(ctx context.Context, orgID, userID, id string) error {
	_, err := s.db.Exec(ctx, `UPDATE notifications SET read_at = now() WHERE org_id = $1 AND user_id = $2 AND ($3 = '' OR id::text = $3) AND read_at IS NULL`, orgID, userID, id)
	return err
}

// NotificationPrefs are an organization's notification settings.
type NotificationPrefs struct {
	InAppEnabled    bool     `json:"in_app_enabled"`
	EmailEnabled    bool     `json:"email_enabled"`
	EmailRecipients []string `json:"email_recipients"`
	Kinds           []string `json:"kinds"`
}

// GetNotificationPrefs returns an organization's notification settings.
func (s *Store) GetNotificationPrefs(ctx context.Context, orgID string) (*NotificationPrefs, error) {
	var p NotificationPrefs
	err := s.db.QueryRow(ctx, `SELECT in_app_enabled, email_enabled, email_recipients, kinds FROM notification_preferences WHERE org_id = $1`, orgID).
		Scan(&p.InAppEnabled, &p.EmailEnabled, &p.EmailRecipients, &p.Kinds)
	return &p, notFound(err)
}

// SaveNotificationPrefs writes an organization's notification settings.
func (s *Store) SaveNotificationPrefs(ctx context.Context, orgID string, p NotificationPrefs) error {
	_, err := s.db.Exec(ctx, `INSERT INTO notification_preferences (org_id, in_app_enabled, email_enabled, email_recipients, kinds)
		VALUES ($1, $2, $3, $4, $5) ON CONFLICT (org_id) DO UPDATE SET in_app_enabled = $2, email_enabled = $3, email_recipients = $4, kinds = $5, updated_at = now()`,
		orgID, p.InAppEnabled, p.EmailEnabled, nonNil(p.EmailRecipients), nonNil(p.Kinds))
	return err
}

// EnqueueNotification adds an event to the outbox. A non-empty dedupeKey
// makes the insert idempotent.
func (s *Store) EnqueueNotification(ctx context.Context, orgID, kind string, payload map[string]any, dedupeKey string) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	var key *string
	if dedupeKey != "" {
		key = &dedupeKey
	}
	_, err = s.db.Exec(ctx, `INSERT INTO notification_outbox (org_id, kind, payload, dedupe_key) VALUES ($1, $2, $3, $4)
		ON CONFLICT (org_id, dedupe_key) WHERE dedupe_key IS NOT NULL DO NOTHING`, orgID, kind, data, key)
	return err
}

// OutboxItem is a pending notification event.
type OutboxItem struct {
	ID       string
	OrgID    string
	Kind     string
	Payload  map[string]any
	Attempts int
}

// ClaimOutbox locks up to limit pending events for delivery within the
// caller's transaction.
func (s *Store) ClaimOutbox(ctx context.Context, limit int) ([]OutboxItem, error) {
	rows, err := s.db.Query(ctx, `SELECT id, org_id, kind, payload, attempts FROM notification_outbox
		WHERE status = 'pending' AND run_after <= now() ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OutboxItem
	for rows.Next() {
		var it OutboxItem
		var data []byte
		if err := rows.Scan(&it.ID, &it.OrgID, &it.Kind, &data, &it.Attempts); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(data, &it.Payload); err != nil {
			it.Payload = map[string]any{}
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// FinishOutbox marks an event delivered, or schedules a retry (failing it
// permanently after maxAttempts).
func (s *Store) FinishOutbox(ctx context.Context, id string, deliveryErr string, backoff time.Duration, maxAttempts int) error {
	if deliveryErr == "" {
		_, err := s.db.Exec(ctx, `UPDATE notification_outbox SET status = 'delivered', delivered_at = now(), attempts = attempts + 1 WHERE id = $1`, id)
		return err
	}
	_, err := s.db.Exec(ctx, `UPDATE notification_outbox SET attempts = attempts + 1, last_error = left($2, 500),
		status = CASE WHEN attempts + 1 >= $4 THEN 'failed' ELSE 'pending' END,
		run_after = now() + make_interval(secs => $3) WHERE id = $1`, id, deliveryErr, backoff.Seconds(), maxAttempts)
	return err
}

// InsertNotificationForMembers creates an in-app notification for every
// member of an organization at or above minRole.
func (s *Store) InsertNotificationForMembers(ctx context.Context, orgID, kind, title, body, link string, roles []string) error {
	_, err := s.db.Exec(ctx, `INSERT INTO notifications (org_id, user_id, kind, title, body, link)
		SELECT $1, user_id, $2, $3, $4, $5 FROM organization_memberships WHERE org_id = $1 AND role = ANY($6)`,
		orgID, kind, title, body, link, roles)
	return err
}

// RecordWebhookDelivery records a delivery ID. It returns false if the
// delivery was already recorded (a redelivery), so the caller skips it.
func (s *Store) RecordWebhookDelivery(ctx context.Context, source, deliveryID, event string) (bool, error) {
	tag, err := s.db.Exec(ctx, `INSERT INTO webhook_deliveries (source, delivery_id, event) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, source, deliveryID, event)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// ForgetWebhookDelivery removes a delivery record so a failed delivery
// can be processed when GitHub retries it.
func (s *Store) ForgetWebhookDelivery(ctx context.Context, source, deliveryID string) error {
	_, err := s.db.Exec(ctx, `DELETE FROM webhook_deliveries WHERE source = $1 AND delivery_id = $2`, source, deliveryID)
	return err
}

// Plan is a subscription plan.
type Plan struct {
	ID              string          `json:"id"`
	Name            string          `json:"name"`
	Description     string          `json:"description"`
	PriceCents      int             `json:"price_cents"`
	Currency        string          `json:"currency"`
	BillingInterval string          `json:"billing_interval"`
	Limits          PlanLimits      `json:"limits"`
	Features        map[string]bool `json:"features"`
	ProviderPriceID string          `json:"-"`
}

// PlanLimits are a plan's numeric limits; negative means unlimited.
type PlanLimits struct {
	MaxRepositories  int `json:"max_repositories"`
	MaxScansPerMonth int `json:"max_scans_per_month"`
	MaxMembers       int `json:"max_members"`
	HistoryDays      int `json:"history_days"`
}

func scanPlan(row interface{ Scan(...any) error }) (*Plan, error) {
	var p Plan
	var limits, features []byte
	if err := row.Scan(&p.ID, &p.Name, &p.Description, &p.PriceCents, &p.Currency, &p.BillingInterval, &limits, &features, &p.ProviderPriceID); err != nil {
		return nil, notFound(err)
	}
	if err := json.Unmarshal(limits, &p.Limits); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(features, &p.Features); err != nil {
		return nil, err
	}
	return &p, nil
}

const planCols = `id, name, description, price_cents, currency, billing_interval, limits, features, provider_price_id`

// ListPlans lists public plans in display order.
func (s *Store) ListPlans(ctx context.Context) ([]Plan, error) {
	rows, err := s.db.Query(ctx, `SELECT `+planCols+` FROM plans WHERE public ORDER BY sort_order`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Plan{}
	for rows.Next() {
		p, err := scanPlan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

// GetPlan returns a plan.
func (s *Store) GetPlan(ctx context.Context, id string) (*Plan, error) {
	return scanPlan(s.db.QueryRow(ctx, `SELECT `+planCols+` FROM plans WHERE id = $1`, id))
}

// Subscription is an organization's subscription.
type Subscription struct {
	PlanID                 string     `json:"plan_id"`
	Status                 string     `json:"status"`
	Provider               string     `json:"provider"`
	ProviderCustomerID     string     `json:"-"`
	ProviderSubscriptionID string     `json:"-"`
	CurrentPeriodStart     *time.Time `json:"current_period_start"`
	CurrentPeriodEnd       *time.Time `json:"current_period_end"`
	CancelAtPeriodEnd      bool       `json:"cancel_at_period_end"`
	UpdatedAt              time.Time  `json:"updated_at"`
}

// GetSubscription returns an organization's subscription.
func (s *Store) GetSubscription(ctx context.Context, orgID string) (*Subscription, error) {
	var sub Subscription
	err := s.db.QueryRow(ctx, `SELECT plan_id, status, provider, provider_customer_id, provider_subscription_id, current_period_start,
		current_period_end, cancel_at_period_end, updated_at FROM subscriptions WHERE org_id = $1`, orgID).
		Scan(&sub.PlanID, &sub.Status, &sub.Provider, &sub.ProviderCustomerID, &sub.ProviderSubscriptionID, &sub.CurrentPeriodStart,
			&sub.CurrentPeriodEnd, &sub.CancelAtPeriodEnd, &sub.UpdatedAt)
	return &sub, notFound(err)
}

// SaveSubscription writes an organization's subscription state.
func (s *Store) SaveSubscription(ctx context.Context, orgID string, sub Subscription) error {
	_, err := s.db.Exec(ctx, `UPDATE subscriptions SET plan_id = $2, status = $3, provider = $4, provider_customer_id = $5,
		provider_subscription_id = $6, current_period_start = $7, current_period_end = $8, cancel_at_period_end = $9, updated_at = now()
		WHERE org_id = $1`, orgID, sub.PlanID, sub.Status, sub.Provider, sub.ProviderCustomerID, sub.ProviderSubscriptionID,
		sub.CurrentPeriodStart, sub.CurrentPeriodEnd, sub.CancelAtPeriodEnd)
	return err
}

// OrgBySubscription finds the organization holding a provider
// subscription.
func (s *Store) OrgBySubscription(ctx context.Context, provider, subscriptionID string) (string, error) {
	var orgID string
	err := s.db.QueryRow(ctx, `SELECT org_id FROM subscriptions WHERE provider = $1 AND provider_subscription_id = $2`, provider, subscriptionID).Scan(&orgID)
	return orgID, notFound(err)
}

// RecordUsage adds a usage record.
func (s *Store) RecordUsage(ctx context.Context, orgID, metric string, quantity int, ref string) error {
	_, err := s.db.Exec(ctx, `INSERT INTO usage_records (org_id, metric, quantity, period_start, reference_id)
		VALUES ($1, $2, $3, date_trunc('month', now())::date, $4)`, orgID, metric, quantity, ref)
	return err
}

// UsageThisMonth sums a metric for the current calendar month.
func (s *Store) UsageThisMonth(ctx context.Context, orgID, metric string) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `SELECT coalesce(sum(quantity), 0) FROM usage_records
		WHERE org_id = $1 AND metric = $2 AND period_start = date_trunc('month', now())::date`, orgID, metric).Scan(&n)
	return n, err
}

// HistoryDaysByOrg returns each organization's plan history_days, for
// retention.
func (s *Store) HistoryDaysByOrg(ctx context.Context) (map[string]int, error) {
	rows, err := s.db.Query(ctx, `SELECT s.org_id, (p.limits->>'history_days')::int FROM subscriptions s JOIN plans p ON p.id = s.plan_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var id string
		var d int
		if err := rows.Scan(&id, &d); err != nil {
			return nil, err
		}
		out[id] = d
	}
	return out, rows.Err()
}

// RecentActivity is a merged feed for the dashboard: latest audit records.
func (s *Store) RecentActivity(ctx context.Context, orgID string, limit int) ([]AuditEntry, error) {
	out, _, err := s.ListAudit(ctx, orgID, AuditFilter{Page: Page{Limit: limit}})
	return out, err
}
