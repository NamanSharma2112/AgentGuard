// Package billing holds plans, subscriptions and the one place where plan
// limits and features are enforced (Entitlements). Payment providers sit
// behind the Provider interface; no live provider is integrated yet, and
// the mock provider exists only for development.
package billing

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/NamanSharma2112/AgentGuard/internal/cloud/store"
)

// Feature names, matching plans.features in the database.
const (
	FeatureAutomaticScans     = "automatic_scans"
	FeaturePolicies           = "policies"
	FeatureCustomRules        = "custom_rules"
	FeatureAuditLog           = "audit_log"
	FeatureEmailNotifications = "notifications_email"
)

// LimitError reports a plan limit that would be exceeded.
type LimitError struct {
	Limit   string
	Max     int
	Current int
	PlanID  string
}

func (e *LimitError) Error() string {
	return fmt.Sprintf("the %s plan allows %d %s; this organization has %d. Upgrade the plan to add more.", e.PlanID, e.Max, limitNoun[e.Limit], e.Current)
}

var limitNoun = map[string]string{
	"max_repositories":    "monitored repositories",
	"max_scans_per_month": "scans per month",
	"max_members":         "members (including pending invitations)",
}

// FeatureError reports a feature the plan lacks.
type FeatureError struct {
	Feature string
	PlanID  string
}

func (e *FeatureError) Error() string {
	return fmt.Sprintf("%s is not included in the %s plan", featureName[e.Feature], e.PlanID)
}

var featureName = map[string]string{
	FeatureAutomaticScans:     "Automatic scanning (push and scheduled scans)",
	FeaturePolicies:           "Security policy configuration",
	FeatureCustomRules:        "Custom rules",
	FeatureAuditLog:           "The audit log",
	FeatureEmailNotifications: "Email notifications",
}

// Entitlements answers what an organization's plan allows. Every limit
// and feature check in Cloud goes through it.
type Entitlements struct {
	Store *store.Store
}

// Current returns the organization's effective plan and subscription. A
// subscription that is canceled (after its period) or incomplete falls
// back to the free plan; past_due keeps the paid plan during the
// provider's retry period.
func (e *Entitlements) Current(ctx context.Context, orgID string) (*store.Plan, *store.Subscription, error) {
	sub, err := e.Store.GetSubscription(ctx, orgID)
	if err != nil {
		return nil, nil, err
	}
	planID := sub.PlanID
	switch sub.Status {
	case "canceled", "incomplete":
		planID = "free"
	}
	if sub.CurrentPeriodEnd != nil && sub.Status == "past_due" && time.Now().After(sub.CurrentPeriodEnd.Add(14*24*time.Hour)) {
		planID = "free"
	}
	plan, err := e.Store.GetPlan(ctx, planID)
	if err != nil {
		return nil, nil, err
	}
	return plan, sub, nil
}

// Has reports whether the plan includes a feature.
func (e *Entitlements) Has(ctx context.Context, orgID, feature string) (bool, error) {
	plan, _, err := e.Current(ctx, orgID)
	if err != nil {
		return false, err
	}
	return plan.Features[feature], nil
}

// Require returns a FeatureError if the plan lacks a feature.
func (e *Entitlements) Require(ctx context.Context, orgID, feature string) error {
	plan, _, err := e.Current(ctx, orgID)
	if err != nil {
		return err
	}
	if !plan.Features[feature] {
		return &FeatureError{Feature: feature, PlanID: plan.ID}
	}
	return nil
}

// CheckRepositories returns a LimitError if enabling one more monitored
// repository would exceed the plan. tx should hold LockOrganization.
func (e *Entitlements) CheckRepositories(ctx context.Context, tx *store.Store, orgID string) error {
	plan, _, err := e.Current(ctx, orgID)
	if err != nil {
		return err
	}
	if plan.Limits.MaxRepositories < 0 {
		return nil
	}
	n, err := tx.CountMonitored(ctx, orgID)
	if err != nil {
		return err
	}
	if n+1 > plan.Limits.MaxRepositories {
		return &LimitError{Limit: "max_repositories", Max: plan.Limits.MaxRepositories, Current: n, PlanID: plan.ID}
	}
	return nil
}

// CheckScan returns a LimitError if one more scan this month would exceed
// the plan.
func (e *Entitlements) CheckScan(ctx context.Context, tx *store.Store, orgID string) error {
	plan, _, err := e.Current(ctx, orgID)
	if err != nil {
		return err
	}
	if plan.Limits.MaxScansPerMonth < 0 {
		return nil
	}
	n, err := tx.UsageThisMonth(ctx, orgID, "scan")
	if err != nil {
		return err
	}
	if n+1 > plan.Limits.MaxScansPerMonth {
		return &LimitError{Limit: "max_scans_per_month", Max: plan.Limits.MaxScansPerMonth, Current: n, PlanID: plan.ID}
	}
	return nil
}

// CheckMembers returns a LimitError if adding a member (or invitation)
// would exceed the plan.
func (e *Entitlements) CheckMembers(ctx context.Context, tx *store.Store, orgID string, pendingInvites int) error {
	plan, _, err := e.Current(ctx, orgID)
	if err != nil {
		return err
	}
	if plan.Limits.MaxMembers < 0 {
		return nil
	}
	n, err := tx.CountMembers(ctx, orgID)
	if err != nil {
		return err
	}
	if n+pendingInvites+1 > plan.Limits.MaxMembers {
		return &LimitError{Limit: "max_members", Max: plan.Limits.MaxMembers, Current: n + pendingInvites, PlanID: plan.ID}
	}
	return nil
}

// Usage is an organization's usage against its plan.
type Usage struct {
	MonitoredRepositories int `json:"monitored_repositories"`
	ScansThisMonth        int `json:"scans_this_month"`
	Members               int `json:"members"`
}

// GetUsage returns current usage.
func (e *Entitlements) GetUsage(ctx context.Context, orgID string) (*Usage, error) {
	var u Usage
	var err error
	if u.MonitoredRepositories, err = e.Store.CountMonitored(ctx, orgID); err != nil {
		return nil, err
	}
	if u.ScansThisMonth, err = e.Store.UsageThisMonth(ctx, orgID, "scan"); err != nil {
		return nil, err
	}
	if u.Members, err = e.Store.CountMembers(ctx, orgID); err != nil {
		return nil, err
	}
	return &u, nil
}

// Provider is a payment provider integration.
type Provider interface {
	// Name identifies the provider ("mock", or a real provider later).
	Name() string
	// Live reports whether it moves real money.
	Live() bool
	// StartCheckout begins a subscription to plan and returns a URL to
	// send the user to.
	StartCheckout(ctx context.Context, orgID string, plan *store.Plan, returnURL string) (string, error)
	// PortalURL returns a self-service billing page for the customer.
	PortalURL(ctx context.Context, sub *store.Subscription, returnURL string) (string, error)
	// ParseWebhook verifies a webhook's signature and returns the event.
	ParseWebhook(body []byte, headers map[string]string) (*Event, error)
}

// ErrNoProvider is returned when billing is not configured.
var ErrNoProvider = errors.New("billing is not configured: no payment provider is set up, so plans can only be changed by an operator (see docs/billing-configuration.md)")

// ErrInvalidSignature is returned for a webhook that fails verification.
var ErrInvalidSignature = errors.New("invalid webhook signature")

// Event is a provider-independent subscription event.
type Event struct {
	ID                     string    `json:"id"`
	Type                   string    `json:"type"` // subscription.activated, subscription.renewed, subscription.canceled, subscription.payment_failed
	OrgID                  string    `json:"org_id"`
	PlanID                 string    `json:"plan_id"`
	ProviderCustomerID     string    `json:"customer_id"`
	ProviderSubscriptionID string    `json:"subscription_id"`
	PeriodStart            time.Time `json:"period_start"`
	PeriodEnd              time.Time `json:"period_end"`
	CancelAtPeriodEnd      bool      `json:"cancel_at_period_end"`
}

// Apply updates the subscription from a verified provider event. The
// caller records the event ID for idempotency in the same transaction.
func Apply(ctx context.Context, tx *store.Store, provider string, ev *Event) (orgID string, err error) {
	orgID = ev.OrgID
	if orgID == "" {
		if orgID, err = tx.OrgBySubscription(ctx, provider, ev.ProviderSubscriptionID); err != nil {
			return "", fmt.Errorf("event %s: unknown subscription", ev.ID)
		}
	}
	sub, err := tx.GetSubscription(ctx, orgID)
	if err != nil {
		return "", err
	}
	if sub.ProviderSubscriptionID != "" && ev.ProviderSubscriptionID != "" && sub.ProviderSubscriptionID != ev.ProviderSubscriptionID && ev.Type != "subscription.activated" {
		return "", fmt.Errorf("event %s: subscription does not match the organization's", ev.ID)
	}
	if ev.PlanID != "" {
		if _, err := tx.GetPlan(ctx, ev.PlanID); err != nil {
			return "", fmt.Errorf("event %s: unknown plan %q", ev.ID, ev.PlanID)
		}
	}
	start, end := ev.PeriodStart, ev.PeriodEnd
	switch ev.Type {
	case "subscription.activated", "subscription.renewed":
		sub.Status = "active"
		if ev.PlanID != "" {
			sub.PlanID = ev.PlanID
		}
		sub.Provider = provider
		sub.ProviderCustomerID = ev.ProviderCustomerID
		sub.ProviderSubscriptionID = ev.ProviderSubscriptionID
		sub.CurrentPeriodStart, sub.CurrentPeriodEnd = &start, &end
		sub.CancelAtPeriodEnd = ev.CancelAtPeriodEnd
	case "subscription.canceled":
		if ev.CancelAtPeriodEnd {
			sub.CancelAtPeriodEnd = true
		} else {
			sub.Status = "canceled"
			sub.PlanID = "free"
		}
	case "subscription.payment_failed":
		sub.Status = "past_due"
	default:
		return orgID, fmt.Errorf("event %s: unsupported type %q", ev.ID, ev.Type)
	}
	return orgID, tx.SaveSubscription(ctx, orgID, *sub)
}
