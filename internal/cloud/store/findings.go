package store

import (
	"context"
	"time"
)

// Finding statuses.
const (
	FindingOpen         = "open"
	FindingResolved     = "resolved"
	FindingDismissed    = "dismissed"
	FindingAcceptedRisk = "accepted_risk"
)

// Finding is a distinct issue in a repository, tracked across scans.
type Finding struct {
	ID                string     `json:"id"`
	OrgID             string     `json:"org_id"`
	RepositoryID      string     `json:"repository_id"`
	RepositoryName    string     `json:"repository_full_name"`
	Fingerprint       string     `json:"fingerprint"`
	RuleID            string     `json:"rule_id"`
	Title             string     `json:"title"`
	Description       string     `json:"description"`
	Detail            string     `json:"detail"`
	Severity          string     `json:"severity"`
	Confidence        string     `json:"confidence"`
	FilePath          string     `json:"file_path"`
	Line              int        `json:"line"`
	Column            int        `json:"column"`
	Evidence          string     `json:"evidence"`
	Remediation       string     `json:"remediation"`
	Status            string     `json:"status"`
	StatusReason      string     `json:"status_reason"`
	StatusChangedBy   *string    `json:"status_changed_by,omitempty"`
	StatusChangedAt   *time.Time `json:"status_changed_at,omitempty"`
	Present           bool       `json:"present"`
	TimesReintroduced int        `json:"times_reintroduced"`
	FirstScanID       *string    `json:"first_scan_id,omitempty"`
	LastScanID        *string    `json:"last_scan_id,omitempty"`
	FirstDetectedAt   time.Time  `json:"first_detected_at"`
	LastDetectedAt    time.Time  `json:"last_detected_at"`
	ResolvedAt        *time.Time `json:"resolved_at,omitempty"`
}

const findingCols = `f.id, f.org_id, f.repository_id, r.full_name, f.fingerprint, f.rule_id, f.title, f.description, f.detail, f.severity, f.confidence,
	f.file_path, f.line, f.col, f.evidence, f.remediation, f.status, f.status_reason, f.status_changed_by, f.status_changed_at, f.present,
	f.times_reintroduced, f.first_scan_id, f.last_scan_id, f.first_detected_at, f.last_detected_at, f.resolved_at`

const findingFrom = ` FROM findings f JOIN repositories r ON r.id = f.repository_id `

func scanFinding(row interface{ Scan(...any) error }) (*Finding, error) {
	var f Finding
	err := row.Scan(&f.ID, &f.OrgID, &f.RepositoryID, &f.RepositoryName, &f.Fingerprint, &f.RuleID, &f.Title, &f.Description, &f.Detail, &f.Severity, &f.Confidence,
		&f.FilePath, &f.Line, &f.Column, &f.Evidence, &f.Remediation, &f.Status, &f.StatusReason, &f.StatusChangedBy, &f.StatusChangedAt, &f.Present,
		&f.TimesReintroduced, &f.FirstScanID, &f.LastScanID, &f.FirstDetectedAt, &f.LastDetectedAt, &f.ResolvedAt)
	if err != nil {
		return nil, notFound(err)
	}
	return &f, nil
}

// FindingFilter filters ListFindings. Empty fields do not filter.
type FindingFilter struct {
	Query        string
	Severities   []string
	Confidences  []string
	Statuses     []string
	RepositoryID string
	RuleID       string
	ScanID       string
	Page         Page
}

// ListFindings lists an organization's findings, most severe first.
func (s *Store) ListFindings(ctx context.Context, orgID string, f FindingFilter) ([]Finding, int, error) {
	where := ` WHERE f.org_id = $1
		AND (cardinality($2::text[]) = 0 OR f.severity = ANY($2))
		AND (cardinality($3::text[]) = 0 OR f.confidence = ANY($3))
		AND (cardinality($4::text[]) = 0 OR f.status = ANY($4))
		AND ($5 = '' OR f.repository_id::text = $5)
		AND ($6 = '' OR f.rule_id = $6)
		AND ($7 = '' OR f.file_path ILIKE '%' || $7 || '%' OR f.title ILIKE '%' || $7 || '%' OR f.rule_id ILIKE '%' || $7 || '%' OR r.full_name ILIKE '%' || $7 || '%')
		AND ($8 = '' OR EXISTS (SELECT 1 FROM scan_findings sf WHERE sf.finding_id = f.id AND sf.scan_id::text = $8))`
	args := []any{orgID, nonNil(f.Severities), nonNil(f.Confidences), nonNil(f.Statuses), f.RepositoryID, f.RuleID, escapeLike(f.Query), f.ScanID}
	var total int
	if err := s.db.QueryRow(ctx, `SELECT count(*)`+findingFrom+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	p := f.Page.clamp()
	rows, err := s.db.Query(ctx, `SELECT `+findingCols+findingFrom+where+`
		ORDER BY CASE f.status WHEN 'open' THEN 0 ELSE 1 END,
		  CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
		  f.last_detected_at DESC, f.file_path, f.line
		LIMIT $9 OFFSET $10`, append(args, p.Limit, p.Offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Finding{}
	for rows.Next() {
		fd, err := scanFinding(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *fd)
	}
	return out, total, rows.Err()
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// GetFinding returns one of an organization's findings.
func (s *Store) GetFinding(ctx context.Context, orgID, id string) (*Finding, error) {
	return scanFinding(s.db.QueryRow(ctx, `SELECT `+findingCols+findingFrom+` WHERE f.org_id = $1 AND f.id = $2`, orgID, id))
}

// FindingEvent is one entry in a finding's history.
type FindingEvent struct {
	ID         string    `json:"id"`
	Kind       string    `json:"kind"`
	ScanID     *string   `json:"scan_id,omitempty"`
	ActorID    *string   `json:"actor_id,omitempty"`
	ActorLogin *string   `json:"actor_login,omitempty"`
	Note       string    `json:"note"`
	CreatedAt  time.Time `json:"created_at"`
}

// FindingEvents returns a finding's history, oldest first.
func (s *Store) FindingEvents(ctx context.Context, orgID, findingID string) ([]FindingEvent, error) {
	rows, err := s.db.Query(ctx, `
		SELECT e.id, e.kind, e.scan_id, e.actor_id, u.login, e.note, e.created_at
		FROM finding_events e LEFT JOIN users u ON u.id = e.actor_id
		WHERE e.org_id = $1 AND e.finding_id = $2 ORDER BY e.created_at, e.id LIMIT 500`, orgID, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingEvent{}
	for rows.Next() {
		var e FindingEvent
		if err := rows.Scan(&e.ID, &e.Kind, &e.ScanID, &e.ActorID, &e.ActorLogin, &e.Note, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// SetFindingStatus changes a finding's triage status and records the
// event. Reopening sets it back to open if still present, else resolved.
func (s *Store) SetFindingStatus(ctx context.Context, orgID, id, status, reason, actorID string) (*Finding, error) {
	err := s.InTx(ctx, func(tx *Store) error {
		var present bool
		if err := tx.db.QueryRow(ctx, `SELECT present FROM findings WHERE org_id = $1 AND id = $2 FOR UPDATE`, orgID, id).Scan(&present); err != nil {
			return notFound(err)
		}
		kind := status
		if status == FindingOpen {
			kind = "reopened"
			if !present {
				status = FindingResolved
			}
		}
		if _, err := tx.db.Exec(ctx, `UPDATE findings SET status = $3, status_reason = $4, status_changed_by = $5, status_changed_at = now(), updated_at = now(),
			resolved_at = CASE WHEN $3 = 'resolved' THEN coalesce(resolved_at, now()) ELSE resolved_at END
			WHERE org_id = $1 AND id = $2`, orgID, id, status, reason, actorID); err != nil {
			return err
		}
		_, err := tx.db.Exec(ctx, `INSERT INTO finding_events (org_id, finding_id, kind, actor_id, note) VALUES ($1, $2, $3, $4, $5)`, orgID, id, kind, actorID, reason)
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.GetFinding(ctx, orgID, id)
}

// DetectedFinding is a finding from a scan, ready to store.
type DetectedFinding struct {
	Fingerprint string
	RuleID      string
	Title       string
	Description string
	Detail      string
	Severity    string
	Confidence  string
	FilePath    string
	Line        int
	Column      int
	Evidence    string
	Remediation string
}

// ScanOutcome is the result of a completed scan.
type ScanOutcome struct {
	CommitSHA      string
	Ref            string
	ScannerVersion string
	FilesFound     int
	FilesScanned   int
	Findings       []DetectedFinding
}

// ScanSummary reports what changed.
type ScanSummary struct {
	Scan     *Scan
	New      []DetectedFinding // new or reintroduced, open
	Resolved int
}

// CompleteScan stores a scan's findings and marks it completed, in one
// transaction that first checks the worker still holds the job's lease.
// Findings are matched to existing ones by fingerprint: a match updates
// the existing finding (reopening it if it had been resolved); findings
// previously present but not seen now are marked resolved. Dismissed
// and accepted-risk findings keep their status. extra runs inside the
// same transaction (the notification outbox uses it).
func (s *Store) CompleteScan(ctx context.Context, j *Job, out ScanOutcome, extra func(tx *Store, sum *ScanSummary) error) (*ScanSummary, error) {
	sum := &ScanSummary{}
	err := s.InTx(ctx, func(tx *Store) error {
		if err := tx.checkLease(ctx, j); err != nil {
			return err
		}
		var repoID string
		if err := tx.db.QueryRow(ctx, `SELECT repository_id FROM scans WHERE id = $1 AND org_id = $2`, j.ScanID, j.OrgID).Scan(&repoID); err != nil {
			return notFound(err)
		}
		// A retried attempt may have saved partial rows before failing;
		// they were rolled back with its transaction, but be explicit.
		if _, err := tx.db.Exec(ctx, `DELETE FROM scan_findings WHERE scan_id = $1`, j.ScanID); err != nil {
			return err
		}

		var counts Counts
		seen := make(map[string]bool, len(out.Findings))
		for _, d := range out.Findings {
			if seen[d.Fingerprint] {
				continue
			}
			seen[d.Fingerprint] = true
			switch d.Severity {
			case "critical":
				counts.Critical++
			case "high":
				counts.High++
			case "medium":
				counts.Medium++
			case "low":
				counts.Low++
			default:
				counts.Info++
			}

			var id, status string
			var exists bool
			err := tx.db.QueryRow(ctx, `SELECT id, status FROM findings WHERE repository_id = $1 AND fingerprint = $2 FOR UPDATE`, repoID, d.Fingerprint).Scan(&id, &status)
			if err == nil {
				exists = true
			} else if err := notFound(err); err != ErrNotFound {
				return err
			}

			isNew := false
			switch {
			case !exists:
				isNew = true
				if err := tx.db.QueryRow(ctx, `
					INSERT INTO findings (org_id, repository_id, fingerprint, rule_id, title, description, detail, severity, confidence,
					  file_path, line, col, evidence, remediation, first_scan_id, last_scan_id)
					VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $15) RETURNING id`,
					j.OrgID, repoID, d.Fingerprint, d.RuleID, d.Title, d.Description, d.Detail, d.Severity, d.Confidence,
					d.FilePath, d.Line, d.Column, d.Evidence, d.Remediation, j.ScanID).Scan(&id); err != nil {
					return err
				}
				if _, err := tx.db.Exec(ctx, `INSERT INTO finding_events (org_id, finding_id, scan_id, kind) VALUES ($1, $2, $3, 'detected')`, j.OrgID, id, j.ScanID); err != nil {
					return err
				}
			default:
				reintroduced := status == FindingResolved
				isNew = reintroduced
				if _, err := tx.db.Exec(ctx, `
					UPDATE findings SET title = $2, description = $3, detail = $4, severity = $5, confidence = $6, line = $7, col = $8,
					  evidence = $9, remediation = $10, last_scan_id = $11, last_detected_at = now(), present = true, updated_at = now(),
					  status = CASE WHEN $12 THEN 'open' ELSE status END,
					  resolved_at = CASE WHEN $12 THEN NULL ELSE resolved_at END,
					  times_reintroduced = times_reintroduced + CASE WHEN $12 THEN 1 ELSE 0 END
					WHERE id = $1`, id, d.Title, d.Description, d.Detail, d.Severity, d.Confidence, d.Line, d.Column,
					d.Evidence, d.Remediation, j.ScanID, reintroduced); err != nil {
					return err
				}
				if reintroduced {
					if _, err := tx.db.Exec(ctx, `INSERT INTO finding_events (org_id, finding_id, scan_id, kind) VALUES ($1, $2, $3, 'reintroduced')`, j.OrgID, id, j.ScanID); err != nil {
						return err
					}
				}
			}
			if isNew {
				sum.New = append(sum.New, d)
			}
			if _, err := tx.db.Exec(ctx, `INSERT INTO scan_findings (org_id, scan_id, finding_id, line, col, is_new) VALUES ($1, $2, $3, $4, $5, $6)`,
				j.OrgID, j.ScanID, id, d.Line, d.Column, isNew); err != nil {
				return err
			}
		}

		// Findings no longer present.
		rows, err := tx.db.Query(ctx, `
			UPDATE findings SET present = false, updated_at = now(),
			  status = CASE WHEN status = 'open' THEN 'resolved' ELSE status END,
			  resolved_at = CASE WHEN status = 'open' THEN now() ELSE resolved_at END
			WHERE repository_id = $1 AND present AND NOT EXISTS (SELECT 1 FROM scan_findings sf WHERE sf.scan_id = $2 AND sf.finding_id = findings.id)
			RETURNING id, status`, repoID, j.ScanID)
		if err != nil {
			return err
		}
		var resolvedIDs []string
		for rows.Next() {
			var id, status string
			if err := rows.Scan(&id, &status); err != nil {
				rows.Close()
				return err
			}
			if status == FindingResolved {
				resolvedIDs = append(resolvedIDs, id)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range resolvedIDs {
			if _, err := tx.db.Exec(ctx, `INSERT INTO finding_events (org_id, finding_id, scan_id, kind, note) VALUES ($1, $2, $3, 'resolved', 'No longer detected.')`, j.OrgID, id, j.ScanID); err != nil {
				return err
			}
		}
		sum.Resolved = len(resolvedIDs)

		if _, err := tx.db.Exec(ctx, `
			UPDATE scans SET status = 'completed', completed_at = now(), commit_sha = $2, ref = $3, scanner_version = $4,
			  files_found = $5, files_scanned = $6, count_critical = $7, count_high = $8, count_medium = $9, count_low = $10, count_info = $11,
			  new_findings = $12, resolved_findings = $13, error_message = ''
			WHERE id = $1`, j.ScanID, out.CommitSHA, out.Ref, out.ScannerVersion, out.FilesFound, out.FilesScanned,
			counts.Critical, counts.High, counts.Medium, counts.Low, counts.Info, len(sum.New), sum.Resolved); err != nil {
			return err
		}
		if _, err := tx.db.Exec(ctx, `UPDATE repositories SET last_scan_status = 'completed', last_scan_at = now(), last_successful_scan_at = now() WHERE id = $1`, repoID); err != nil {
			return err
		}
		if _, err := tx.db.Exec(ctx, `UPDATE scan_jobs SET status = 'done', lease_token = NULL, locked_until = NULL, last_error = '', updated_at = now() WHERE id = $1`, j.ID); err != nil {
			return err
		}
		sc, err := tx.GetScan(ctx, j.OrgID, j.ScanID)
		if err != nil {
			return err
		}
		sum.Scan = sc
		if extra != nil {
			return extra(tx, sum)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return sum, nil
}

// Overview is the organization dashboard summary.
type Overview struct {
	RepositoriesMonitored int `json:"repositories_monitored"`
	RepositoriesTotal     int `json:"repositories_total"`
	FindingsTotal         int `json:"findings_total"`
	OpenFindings          int `json:"open_findings"`
	OpenCritical          int `json:"open_critical"`
	OpenHigh              int `json:"open_high"`
	Resolved              int `json:"resolved"`
	Dismissed             int `json:"dismissed"`
	ScansLast30Days       int `json:"scans_last_30_days"`
	FailedScansLast30Days int `json:"failed_scans_last_30_days"`
	Installations         int `json:"installations"`
}

// GetOverview computes the dashboard summary.
func (s *Store) GetOverview(ctx context.Context, orgID string) (*Overview, error) {
	var o Overview
	err := s.db.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM repositories WHERE org_id = $1 AND monitoring_enabled AND removed_at IS NULL),
		(SELECT count(*) FROM repositories WHERE org_id = $1 AND removed_at IS NULL),
		(SELECT count(*) FROM findings WHERE org_id = $1),
		(SELECT count(*) FROM findings WHERE org_id = $1 AND status = 'open'),
		(SELECT count(*) FROM findings WHERE org_id = $1 AND status = 'open' AND severity = 'critical'),
		(SELECT count(*) FROM findings WHERE org_id = $1 AND status = 'open' AND severity = 'high'),
		(SELECT count(*) FROM findings WHERE org_id = $1 AND status = 'resolved'),
		(SELECT count(*) FROM findings WHERE org_id = $1 AND status IN ('dismissed', 'accepted_risk')),
		(SELECT count(*) FROM scans WHERE org_id = $1 AND created_at > now() - interval '30 days'),
		(SELECT count(*) FROM scans WHERE org_id = $1 AND status = 'failed' AND created_at > now() - interval '30 days'),
		(SELECT count(*) FROM github_installations WHERE org_id = $1 AND removed_at IS NULL)`, orgID).
		Scan(&o.RepositoriesMonitored, &o.RepositoriesTotal, &o.FindingsTotal, &o.OpenFindings, &o.OpenCritical, &o.OpenHigh,
			&o.Resolved, &o.Dismissed, &o.ScansLast30Days, &o.FailedScansLast30Days, &o.Installations)
	return &o, err
}

// RuleCount is how many open findings a rule has, for the rule filter.
type RuleCount struct {
	RuleID string `json:"rule_id"`
	Title  string `json:"title"`
	Count  int    `json:"count"`
}

// FindingRules lists the rules with findings in an organization.
func (s *Store) FindingRules(ctx context.Context, orgID string) ([]RuleCount, error) {
	rows, err := s.db.Query(ctx, `SELECT rule_id, min(title), count(*) FROM findings WHERE org_id = $1 GROUP BY rule_id ORDER BY rule_id`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RuleCount{}
	for rows.Next() {
		var r RuleCount
		if err := rows.Scan(&r.RuleID, &r.Title, &r.Count); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ApplyRetention deletes, for each organization, scans and resolved
// findings older than its retention period (days, by organization ID;
// defaultDays for the rest), plus expired sessions, old webhook delivery
// records and old notifications. It never deletes open findings.
func (s *Store) ApplyRetention(ctx context.Context, historyDays map[string]int, defaultDays int) (int64, error) {
	var total int64
	for orgID, days := range historyDays {
		if days < 0 {
			continue // unlimited
		}
		if days == 0 {
			days = defaultDays
		}
		err := s.InTx(ctx, func(tx *Store) error {
			tag, err := tx.db.Exec(ctx, `DELETE FROM scans WHERE org_id = $1 AND created_at < now() - make_interval(days => $2) AND status NOT IN ('queued', 'running')`, orgID, days)
			if err != nil {
				return err
			}
			total += tag.RowsAffected()
			tag, err = tx.db.Exec(ctx, `DELETE FROM findings WHERE org_id = $1 AND status = 'resolved' AND resolved_at < now() - make_interval(days => $2)`, orgID, days)
			if err != nil {
				return err
			}
			total += tag.RowsAffected()
			if _, err := tx.db.Exec(ctx, `SELECT set_config('agentguard.allow_audit_delete', 'on', true)`); err != nil {
				return err
			}
			// Audit records are kept for at least a year regardless of plan.
			tag, err = tx.db.Exec(ctx, `DELETE FROM audit_logs WHERE org_id = $1 AND created_at < now() - make_interval(days => GREATEST($2, 365))`, orgID, days)
			if err != nil {
				return err
			}
			total += tag.RowsAffected()
			return nil
		})
		if err != nil {
			return total, err
		}
	}
	for _, q := range []string{
		`DELETE FROM sessions WHERE expires_at < now()`,
		`DELETE FROM webhook_deliveries WHERE received_at < now() - interval '30 days'`,
		`DELETE FROM notifications WHERE created_at < now() - interval '90 days'`,
		`DELETE FROM notification_outbox WHERE status <> 'pending' AND created_at < now() - interval '30 days'`,
	} {
		tag, err := s.db.Exec(ctx, q)
		if err != nil {
			return total, err
		}
		total += tag.RowsAffected()
	}
	return total, nil
}
