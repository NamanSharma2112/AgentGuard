// Package notifications delivers organization notifications reliably:
// events are written to an outbox table in the same transaction as the
// change that caused them, and the worker delivers them (in-app rows,
// and email when a provider is configured), retrying with backoff.
package notifications

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/NamanSharma2112/AgentGuard/internal/cloud/store"
)

// Kinds of notification.
const (
	KindScanCompleted          = "scan_completed"
	KindScanFailed             = "scan_failed"
	KindNewHighFindings        = "new_high_findings"
	KindRepositoryDisconnected = "repository_disconnected"
	KindUsageLimit             = "usage_limit"
)

// AllKinds lists the configurable kinds.
var AllKinds = []string{KindScanCompleted, KindScanFailed, KindNewHighFindings, KindRepositoryDisconnected, KindUsageLimit}

// Email is an outgoing email.
type Email struct {
	To      []string
	Subject string
	Text    string
}

// EmailProvider sends email. No provider is hardcoded: deployments pick
// one and implement this interface; until then, email is off.
type EmailProvider interface {
	Name() string
	Send(ctx context.Context, e Email) error
}

// LogEmail is a development provider that logs emails instead of sending.
type LogEmail struct{ Log *slog.Logger }

// Name implements EmailProvider.
func (l LogEmail) Name() string { return "log" }

// Send implements EmailProvider.
func (l LogEmail) Send(_ context.Context, e Email) error {
	l.Log.Info("email (development: not sent)", "to", len(e.To), "subject", e.Subject)
	return nil
}

// Dispatcher delivers outbox events.
type Dispatcher struct {
	Store *store.Store
	Email EmailProvider // nil: email disabled
	Log   *slog.Logger
	// EmailAllowed reports whether the organization's plan includes email.
	EmailAllowed func(ctx context.Context, orgID string) bool
	PublicURL    string
}

const maxAttempts = 8

// RunOnce delivers up to limit pending events and returns how many it
// handled.
func (d *Dispatcher) RunOnce(ctx context.Context, limit int) (int, error) {
	handled := 0
	err := d.Store.InTx(ctx, func(tx *store.Store) error {
		items, err := tx.ClaimOutbox(ctx, limit)
		if err != nil {
			return err
		}
		for _, it := range items {
			derr := d.deliver(ctx, tx, it)
			msg := ""
			if derr != nil {
				msg = derr.Error()
				d.Log.Warn("notification delivery failed", "id", it.ID, "kind", it.Kind, "attempt", it.Attempts+1, "error", msg)
			}
			backoff := time.Duration(1<<min(it.Attempts, 10)) * 30 * time.Second
			if err := tx.FinishOutbox(ctx, it.ID, msg, backoff, maxAttempts); err != nil {
				return err
			}
			handled++
		}
		return nil
	})
	return handled, err
}

func (d *Dispatcher) deliver(ctx context.Context, tx *store.Store, it store.OutboxItem) error {
	prefs, err := tx.GetNotificationPrefs(ctx, it.OrgID)
	if err != nil {
		return err
	}
	if !slices.Contains(prefs.Kinds, it.Kind) {
		return nil // turned off for this organization
	}
	title, body, link := render(it)
	if prefs.InAppEnabled {
		roles := []string{"owner", "admin", "member"}
		if it.Kind == KindUsageLimit || it.Kind == KindRepositoryDisconnected {
			roles = []string{"owner", "admin"}
		}
		if err := tx.InsertNotificationForMembers(ctx, it.OrgID, it.Kind, title, body, link, roles); err != nil {
			return err
		}
	}
	if prefs.EmailEnabled && d.Email != nil && len(prefs.EmailRecipients) > 0 && (d.EmailAllowed == nil || d.EmailAllowed(ctx, it.OrgID)) {
		text := body
		if link != "" {
			text += "\n\n" + d.PublicURL + link
		}
		if err := d.Email.Send(ctx, Email{To: prefs.EmailRecipients, Subject: "[AgentGuard] " + title, Text: text}); err != nil {
			return fmt.Errorf("email: %w", err)
		}
	}
	return nil
}

func str(m map[string]any, k string) string {
	if v, ok := m[k].(string); ok {
		return v
	}
	return ""
}

func num(m map[string]any, k string) int {
	if v, ok := m[k].(float64); ok {
		return int(v)
	}
	return 0
}

// render turns an event into text. Values come from our own database
// (repository names, counts), and the web app escapes them on display.
func render(it store.OutboxItem) (title, body, link string) {
	p := it.Payload
	org := str(p, "org_slug")
	repo := str(p, "repository")
	switch it.Kind {
	case KindScanCompleted:
		return "Scan completed for " + repo,
			fmt.Sprintf("%d findings at commit %s; %d new, %d resolved.", num(p, "total"), short(str(p, "commit")), num(p, "new"), num(p, "resolved")),
			"/orgs/" + org + "/scans/" + str(p, "scan_id")
	case KindScanFailed:
		return "Scan failed for " + repo, str(p, "error"), "/orgs/" + org + "/scans/" + str(p, "scan_id")
	case KindNewHighFindings:
		return fmt.Sprintf("%d new critical or high findings in %s", num(p, "count"), repo),
			"Rules: " + str(p, "rules") + ". Review them before an agent loads these files.",
			"/orgs/" + org + "/findings?repository_id=" + str(p, "repository_id") + "&status=open"
	case KindRepositoryDisconnected:
		return "Repository access removed: " + repo, "AgentGuard can no longer scan it. Its findings history is kept until retention removes it.",
			"/orgs/" + org + "/repositories"
	case KindUsageLimit:
		return "Approaching the plan's " + str(p, "limit") + " limit",
			fmt.Sprintf("%d of %d used this period.", num(p, "current"), num(p, "max")), "/orgs/" + org + "/billing"
	}
	return it.Kind, "", ""
}

func short(sha string) string {
	if len(sha) > 7 {
		return sha[:7]
	}
	return strings.TrimSpace(sha)
}
