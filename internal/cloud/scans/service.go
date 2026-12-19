// Package scans queues scans and runs them. The worker downloads a
// repository snapshot through the GitHub App, extracts only agent files,
// and runs the open-source scanner (internal/scanner) on them: Cloud has
// no detection logic of its own.
package scans

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/NamanSharma2112/AgentGuard/internal/cloud/billing"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/notifications"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/store"
	"github.com/NamanSharma2112/AgentGuard/internal/findings"
	"github.com/NamanSharma2112/AgentGuard/internal/rules"
)

// MaxAttempts is how many times a scan job is tried.
const MaxAttempts = 3

// Service queues scans with plan enforcement.
type Service struct {
	Store        *store.Store
	Entitlements *billing.Entitlements
}

// ErrNotScannable is returned for a repository that cannot be scanned.
var ErrNotScannable = errors.New("the repository is not monitored or AgentGuard no longer has access to it; enable monitoring first")

// Enqueue queues a scan of repo. Manual scans need monitoring enabled;
// push and scheduled scans also need the automatic_scans feature. If a
// scan is already queued or running, it is returned with
// store.ErrScanActive and no usage is recorded.
func (s *Service) Enqueue(ctx context.Context, org *store.Organization, repo *store.Repository, trigger, ref string, actorID *string) (*store.Scan, error) {
	if !repo.MonitoringEnabled || repo.RemovedAt != nil {
		return nil, ErrNotScannable
	}
	if trigger != "manual" {
		if err := s.Entitlements.Require(ctx, org.ID, billing.FeatureAutomaticScans); err != nil {
			return nil, err
		}
	}
	var scan *store.Scan
	err := s.Store.InTx(ctx, func(tx *store.Store) error {
		if err := tx.LockOrganization(ctx, org.ID); err != nil {
			return err
		}
		if err := s.Entitlements.CheckScan(ctx, tx, org.ID); err != nil {
			return err
		}
		var err error
		scan, err = tx.CreateScan(ctx, org.ID, repo.ID, trigger, ref, actorID, MaxAttempts)
		if err != nil {
			return err
		}
		if err := tx.RecordUsage(ctx, org.ID, "scan", 1, scan.ID); err != nil {
			return err
		}
		return s.warnUsage(ctx, tx, org)
	})
	if errors.Is(err, store.ErrScanActive) {
		return scan, store.ErrScanActive
	}
	return scan, err
}

// warnUsage queues a notification once usage passes 80% of the monthly
// scan limit.
func (s *Service) warnUsage(ctx context.Context, tx *store.Store, org *store.Organization) error {
	plan, _, err := s.Entitlements.Current(ctx, org.ID)
	if err != nil || plan.Limits.MaxScansPerMonth <= 0 {
		return err
	}
	used, err := tx.UsageThisMonth(ctx, org.ID, "scan")
	if err != nil {
		return err
	}
	if used*5 < plan.Limits.MaxScansPerMonth*4 {
		return nil
	}
	// One warning per organization per month.
	key := "usage-scans-" + monthKey()
	return tx.EnqueueNotification(ctx, org.ID, notifications.KindUsageLimit, map[string]any{
		"org_slug": org.Slug, "limit": "monthly scan", "current": used, "max": plan.Limits.MaxScansPerMonth,
	}, key)
}

// Fingerprint identifies a finding across scans: the rule, the file and
// the normalized content of the match, plus its position among identical
// matches in the file. Line numbers are left out on purpose, so a finding
// keeps its identity when lines above it are added or removed.
func Fingerprint(repoID, ruleID, file, evidence, detail string, occurrence int) string {
	h := sha256.New()
	for _, part := range []string{repoID, ruleID, file, normalize(evidence), normalize(detail), fmt.Sprint(occurrence)} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func normalize(s string) string { return strings.Join(strings.Fields(s), " ") }

// Limits on stored text, beyond the scanner's own sanitizing.
const (
	maxEvidence = 300
	maxDetail   = 300
)

// Detected converts scanner findings into stored findings: filtered by
// policy, re-redacted and length-limited, and fingerprinted.
func Detected(repoID string, fs []findings.Finding, keep func(findings.Finding) bool) []store.DetectedFinding {
	out := make([]store.DetectedFinding, 0, len(fs))
	occurrences := map[string]int{}
	for _, f := range fs {
		if keep != nil && !keep(f) {
			continue
		}
		// Evidence was sanitized and redacted by the scanner; redacting
		// again costs little and protects against a future rule that
		// forgets to.
		evidence := findings.Sanitize(rules.RedactSecrets(f.Evidence), maxEvidence)
		detail := findings.Sanitize(rules.RedactSecrets(f.Detail), maxDetail)
		key := f.RuleID + "\x00" + f.File + "\x00" + normalize(evidence) + "\x00" + normalize(detail)
		n := occurrences[key]
		occurrences[key] = n + 1
		out = append(out, store.DetectedFinding{
			Fingerprint: Fingerprint(repoID, f.RuleID, f.File, evidence, detail, n),
			RuleID:      f.RuleID,
			Title:       f.Title,
			Description: f.Description,
			Detail:      detail,
			Severity:    strings.ToLower(f.Severity.String()),
			Confidence:  strings.ToLower(f.Confidence.String()),
			FilePath:    f.File,
			Line:        f.Line,
			Column:      f.Column,
			Evidence:    evidence,
			Remediation: f.Remediation,
		})
	}
	return out
}

func monthKey() string { return time.Now().UTC().Format("2006-01") }
