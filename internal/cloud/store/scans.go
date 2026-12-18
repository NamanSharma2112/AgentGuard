package store

import (
	"context"
	"errors"
	"time"
)

// Scan statuses.
const (
	ScanQueued    = "queued"
	ScanRunning   = "running"
	ScanCompleted = "completed"
	ScanFailed    = "failed"
	ScanCancelled = "cancelled"
)

// Scan is one scan of one repository at one commit.
type Scan struct {
	ID               string     `json:"id"`
	OrgID            string     `json:"org_id"`
	RepositoryID     string     `json:"repository_id"`
	RepositoryName   string     `json:"repository_full_name"`
	Trigger          string     `json:"trigger"`
	Status           string     `json:"status"`
	Ref              string     `json:"ref"`
	CommitSHA        string     `json:"commit_sha"`
	ScannerVersion   string     `json:"scanner_version"`
	RequestedBy      *string    `json:"requested_by,omitempty"`
	FilesFound       int        `json:"files_found"`
	FilesScanned     int        `json:"files_scanned"`
	Counts           Counts     `json:"counts"`
	NewFindings      int        `json:"new_findings"`
	ResolvedFindings int        `json:"resolved_findings"`
	ErrorMessage     string     `json:"error_message,omitempty"`
	Attempts         int        `json:"attempts"`
	MaxAttempts      int        `json:"max_attempts"`
	NextAttemptAt    *time.Time `json:"next_attempt_at,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	StartedAt        *time.Time `json:"started_at"`
	CompletedAt      *time.Time `json:"completed_at"`
	DurationMS       *int64     `json:"duration_ms"`
}

// Counts are findings by severity.
type Counts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
}

const scanCols = `s.id, s.org_id, s.repository_id, r.full_name, s.trigger, s.status, s.ref, s.commit_sha, s.scanner_version, s.requested_by,
	s.files_found, s.files_scanned, s.count_critical, s.count_high, s.count_medium, s.count_low, s.count_info,
	s.new_findings, s.resolved_findings, s.error_message, coalesce(j.attempts, 0), coalesce(j.max_attempts, 0),
	CASE WHEN j.status = 'queued' AND j.attempts > 0 THEN j.run_after END,
	s.created_at, s.started_at, s.completed_at`

const scanFrom = ` FROM scans s JOIN repositories r ON r.id = s.repository_id LEFT JOIN scan_jobs j ON j.scan_id = s.id `

func scanScan(row interface{ Scan(...any) error }) (*Scan, error) {
	var s Scan
	err := row.Scan(&s.ID, &s.OrgID, &s.RepositoryID, &s.RepositoryName, &s.Trigger, &s.Status, &s.Ref, &s.CommitSHA, &s.ScannerVersion, &s.RequestedBy,
		&s.FilesFound, &s.FilesScanned, &s.Counts.Critical, &s.Counts.High, &s.Counts.Medium, &s.Counts.Low, &s.Counts.Info,
		&s.NewFindings, &s.ResolvedFindings, &s.ErrorMessage, &s.Attempts, &s.MaxAttempts, &s.NextAttemptAt,
		&s.CreatedAt, &s.StartedAt, &s.CompletedAt)
	if err != nil {
		return nil, notFound(err)
	}
	if s.StartedAt != nil && s.CompletedAt != nil {
		d := s.CompletedAt.Sub(*s.StartedAt).Milliseconds()
		s.DurationMS = &d
	}
	return &s, nil
}

// ErrScanActive is returned by CreateScan when the repository already has
// a queued or running scan; the existing scan is returned with it.
var ErrScanActive = errors.New("a scan of this repository is already queued or running")

// CreateScan queues a scan and its job. If one is already active, it
// returns that scan and ErrScanActive.
func (s *Store) CreateScan(ctx context.Context, orgID, repoID, trigger, ref string, requestedBy *string, maxAttempts int) (*Scan, error) {
	var id string
	err := s.InTx(ctx, func(tx *Store) error {
		err := tx.db.QueryRow(ctx, `
			INSERT INTO scans (org_id, repository_id, trigger, ref, requested_by)
			VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (repository_id) WHERE status IN ('queued', 'running') DO NOTHING
			RETURNING id`, orgID, repoID, trigger, ref, requestedBy).Scan(&id)
		if err != nil {
			if err := notFound(err); errors.Is(err, ErrNotFound) {
				return ErrScanActive
			}
			return err
		}
		if _, err := tx.db.Exec(ctx, `INSERT INTO scan_jobs (org_id, scan_id, max_attempts) VALUES ($1, $2, $3)`, orgID, id, maxAttempts); err != nil {
			return err
		}
		_, err = tx.db.Exec(ctx, `UPDATE repositories SET last_scan_status = 'queued', last_scan_at = now(),
			last_scheduled_scan_at = CASE WHEN $3 = 'schedule' THEN now() ELSE last_scheduled_scan_at END
			WHERE org_id = $1 AND id = $2`, orgID, repoID, trigger)
		return err
	})
	if errors.Is(err, ErrScanActive) {
		active, gerr := scanScan(s.db.QueryRow(ctx, `SELECT `+scanCols+scanFrom+` WHERE s.org_id = $1 AND s.repository_id = $2 AND s.status IN ('queued', 'running')`, orgID, repoID))
		if gerr != nil {
			return nil, gerr
		}
		return active, ErrScanActive
	}
	if err != nil {
		return nil, err
	}
	return s.GetScan(ctx, orgID, id)
}

// GetScan returns one of an organization's scans.
func (s *Store) GetScan(ctx context.Context, orgID, id string) (*Scan, error) {
	return scanScan(s.db.QueryRow(ctx, `SELECT `+scanCols+scanFrom+` WHERE s.org_id = $1 AND s.id = $2`, orgID, id))
}

// ScanFilter filters ListScans.
type ScanFilter struct {
	RepositoryID string
	Statuses     []string
	Page         Page
}

// ListScans lists an organization's scans, newest first.
func (s *Store) ListScans(ctx context.Context, orgID string, f ScanFilter) ([]Scan, int, error) {
	statuses := f.Statuses
	if statuses == nil {
		statuses = []string{}
	}
	where := ` WHERE s.org_id = $1 AND ($2 = '' OR s.repository_id::text = $2) AND (cardinality($3::text[]) = 0 OR s.status = ANY($3::text[]))`
	var total int
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM scans s`+where, orgID, f.RepositoryID, statuses).Scan(&total); err != nil {
		return nil, 0, err
	}
	p := f.Page.clamp()
	rows, err := s.db.Query(ctx, `SELECT `+scanCols+scanFrom+where+` ORDER BY s.created_at DESC LIMIT $4 OFFSET $5`, orgID, f.RepositoryID, statuses, p.Limit, p.Offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Scan{}
	for rows.Next() {
		sc, err := scanScan(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *sc)
	}
	return out, total, rows.Err()
}

// CancelScan cancels a queued scan. A running scan is cancelled too: its
// job is marked cancelled, and the worker, which checks its lease before
// saving, discards its results.
func (s *Store) CancelScan(ctx context.Context, orgID, id string) error {
	return s.InTx(ctx, func(tx *Store) error {
		var repoID string
		err := tx.db.QueryRow(ctx, `UPDATE scans SET status = 'cancelled', completed_at = now(), error_message = 'Cancelled by a user.'
			WHERE org_id = $1 AND id = $2 AND status IN ('queued', 'running') RETURNING repository_id`, orgID, id).Scan(&repoID)
		if err != nil {
			return notFound(err)
		}
		if _, err := tx.db.Exec(ctx, `UPDATE scan_jobs SET status = 'cancelled', lease_token = NULL, locked_until = NULL, updated_at = now() WHERE scan_id = $1`, id); err != nil {
			return err
		}
		_, err = tx.db.Exec(ctx, `UPDATE repositories SET last_scan_status = 'cancelled' WHERE id = $1`, repoID)
		return err
	})
}

// Job is a claimed scan job.
type Job struct {
	ID          string
	OrgID       string
	ScanID      string
	Attempts    int
	MaxAttempts int
	LeaseToken  string
}

// ClaimJob claims the next runnable job: a queued job whose time has
// come, or a running job whose lease expired (its worker died). The
// claim takes a new lease token; only the holder of the current token
// can complete the job.
func (s *Store) ClaimJob(ctx context.Context, workerID string, lease time.Duration) (*Job, error) {
	var j Job
	err := s.db.QueryRow(ctx, `
		UPDATE scan_jobs SET status = 'running', attempts = attempts + 1, locked_by = $1,
		       lease_token = gen_random_uuid(), locked_until = now() + make_interval(secs => $2), updated_at = now()
		WHERE id = (
			SELECT id FROM scan_jobs
			WHERE (status = 'queued' AND run_after <= now()) OR (status = 'running' AND locked_until < now())
			ORDER BY run_after
			FOR UPDATE SKIP LOCKED LIMIT 1)
		RETURNING id, org_id, scan_id, attempts, max_attempts, lease_token`, workerID, lease.Seconds()).
		Scan(&j.ID, &j.OrgID, &j.ScanID, &j.Attempts, &j.MaxAttempts, &j.LeaseToken)
	if err != nil {
		return nil, notFound(err)
	}
	return &j, nil
}

// ErrLeaseLost is returned when a worker no longer holds a job's lease:
// it expired and another worker took over, or the scan was cancelled.
var ErrLeaseLost = errors.New("job lease lost")

// checkLease locks the job row and verifies the lease is still held.
func (s *Store) checkLease(ctx context.Context, j *Job) error {
	var ok bool
	err := s.db.QueryRow(ctx, `SELECT status = 'running' AND lease_token = $2 FROM scan_jobs WHERE id = $1 FOR UPDATE`, j.ID, j.LeaseToken).Scan(&ok)
	if err != nil {
		return notFound(err)
	}
	if !ok {
		return ErrLeaseLost
	}
	return nil
}

// StartScan marks the scan running, if the lease is still held.
func (s *Store) StartScan(ctx context.Context, j *Job) error {
	return s.InTx(ctx, func(tx *Store) error {
		if err := tx.checkLease(ctx, j); err != nil {
			return err
		}
		var repoID string
		if err := tx.db.QueryRow(ctx, `UPDATE scans SET status = 'running', started_at = now(), error_message = ''
			WHERE id = $1 AND status IN ('queued', 'running') RETURNING repository_id`, j.ScanID).Scan(&repoID); err != nil {
			return notFound(err)
		}
		_, err := tx.db.Exec(ctx, `UPDATE repositories SET last_scan_status = 'running', last_scan_at = now() WHERE id = $1`, repoID)
		return err
	})
}

// ExtendLease pushes the lease forward while a long scan runs.
func (s *Store) ExtendLease(ctx context.Context, j *Job, lease time.Duration) error {
	tag, err := s.db.Exec(ctx, `UPDATE scan_jobs SET locked_until = now() + make_interval(secs => $3) WHERE id = $1 AND lease_token = $2 AND status = 'running'`,
		j.ID, j.LeaseToken, lease.Seconds())
	if err == nil && tag.RowsAffected() == 0 {
		return ErrLeaseLost
	}
	return err
}

// FailJob records a failed attempt. If attempts remain and the error is
// retryable, the job is requeued after backoff and the scan shows as
// queued with the error; otherwise the scan fails. It reports whether
// the scan failed permanently.
func (s *Store) FailJob(ctx context.Context, j *Job, message string, retryable bool, backoff time.Duration) (final bool, err error) {
	err = s.InTx(ctx, func(tx *Store) error {
		if err := tx.checkLease(ctx, j); err != nil {
			return err
		}
		final = !retryable || j.Attempts >= j.MaxAttempts
		if final {
			if _, err := tx.db.Exec(ctx, `UPDATE scan_jobs SET status = 'failed', last_error = $2, lease_token = NULL, locked_until = NULL, updated_at = now() WHERE id = $1`, j.ID, message); err != nil {
				return err
			}
			var repoID string
			if err := tx.db.QueryRow(ctx, `UPDATE scans SET status = 'failed', error_message = $2, completed_at = now() WHERE id = $1 RETURNING repository_id`, j.ScanID, message).Scan(&repoID); err != nil {
				return err
			}
			_, err := tx.db.Exec(ctx, `UPDATE repositories SET last_scan_status = 'failed' WHERE id = $1`, repoID)
			return err
		}
		if _, err := tx.db.Exec(ctx, `UPDATE scan_jobs SET status = 'queued', last_error = $2, lease_token = NULL, locked_until = NULL,
			run_after = now() + make_interval(secs => $3), updated_at = now() WHERE id = $1`, j.ID, message, backoff.Seconds()); err != nil {
			return err
		}
		var repoID string
		if err := tx.db.QueryRow(ctx, `UPDATE scans SET status = 'queued', error_message = $2 WHERE id = $1 RETURNING repository_id`, j.ScanID,
			"Attempt failed and will be retried: "+message).Scan(&repoID); err != nil {
			return err
		}
		_, err := tx.db.Exec(ctx, `UPDATE repositories SET last_scan_status = 'queued' WHERE id = $1`, repoID)
		return err
	})
	return final, err
}

// ScanJobRow exposes a job's raw state, for tests and diagnostics.
func (s *Store) ScanJobRow(ctx context.Context, scanID string) (status string, attempts int, err error) {
	err = s.db.QueryRow(ctx, `SELECT status, attempts FROM scan_jobs WHERE scan_id = $1`, scanID).Scan(&status, &attempts)
	return status, attempts, notFound(err)
}

// MakeJobRunnable moves a queued job's next attempt to now (tests and
// operators use it to skip the backoff).
func (s *Store) MakeJobRunnable(ctx context.Context, scanID string) error {
	_, err := s.db.Exec(ctx, `UPDATE scan_jobs SET run_after = now() WHERE scan_id = $1 AND status = 'queued'`, scanID)
	return err
}

// DueScheduledRepos lists monitored repositories whose effective policy
// schedules a scan and whose last scheduled scan is older than the
// schedule's interval.
func (s *Store) DueScheduledRepos(ctx context.Context, limit int) ([]Repository, error) {
	rows, err := s.db.Query(ctx, `
		SELECT `+repoCols+repoFrom+`
		JOIN security_policies op ON op.org_id = r.org_id AND op.repository_id IS NULL
		LEFT JOIN security_policies rp ON rp.org_id = r.org_id AND rp.repository_id = r.id
		WHERE r.monitoring_enabled AND r.removed_at IS NULL AND i.removed_at IS NULL AND i.suspended_at IS NULL
		  AND coalesce(rp.scan_schedule, op.scan_schedule) IN ('daily', 'weekly')
		  AND (r.last_scheduled_scan_at IS NULL OR r.last_scheduled_scan_at <
		       now() - CASE coalesce(rp.scan_schedule, op.scan_schedule) WHEN 'daily' THEN interval '1 day' ELSE interval '7 days' END)
		  AND NOT EXISTS (SELECT 1 FROM scans a WHERE a.repository_id = r.id AND a.status IN ('queued', 'running'))
		ORDER BY r.last_scheduled_scan_at NULLS FIRST LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Repository
	for rows.Next() {
		r, err := scanRepo(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

// TouchScheduled records that a scheduled scan was considered for a
// repository even if it could not be queued (e.g. a plan limit), so the
// scheduler does not retry it every minute.
func (s *Store) TouchScheduled(ctx context.Context, repoID string) error {
	_, err := s.db.Exec(ctx, `UPDATE repositories SET last_scheduled_scan_at = now() WHERE id = $1`, repoID)
	return err
}

// ScanTrend is one day of scan results for a chart.
type ScanTrend struct {
	Day      time.Time `json:"day"`
	Scans    int       `json:"scans"`
	Failed   int       `json:"failed"`
	Critical int       `json:"critical"`
	High     int       `json:"high"`
	Medium   int       `json:"medium"`
	LowInfo  int       `json:"low_info"`
}

// Trend returns per-day scan counts and findings seen by the last
// completed scan of each repository that day, for the last days days.
func (s *Store) Trend(ctx context.Context, orgID, repoID string, days int) ([]ScanTrend, error) {
	rows, err := s.db.Query(ctx, `
		WITH d AS (SELECT generate_series(date_trunc('day', now()) - make_interval(days => $3 - 1), date_trunc('day', now()), interval '1 day') AS day),
		     last AS (
		       SELECT DISTINCT ON (date_trunc('day', s.created_at), s.repository_id)
		              date_trunc('day', s.created_at) AS day, s.count_critical, s.count_high, s.count_medium, s.count_low + s.count_info AS li
		       FROM scans s WHERE s.org_id = $1 AND ($2 = '' OR s.repository_id::text = $2) AND s.status = 'completed'
		         AND s.created_at >= now() - make_interval(days => $3)
		       ORDER BY date_trunc('day', s.created_at), s.repository_id, s.created_at DESC)
		SELECT d.day,
		  (SELECT count(*) FROM scans s WHERE s.org_id = $1 AND ($2 = '' OR s.repository_id::text = $2) AND date_trunc('day', s.created_at) = d.day),
		  (SELECT count(*) FROM scans s WHERE s.org_id = $1 AND ($2 = '' OR s.repository_id::text = $2) AND date_trunc('day', s.created_at) = d.day AND s.status = 'failed'),
		  coalesce((SELECT sum(count_critical) FROM last WHERE last.day = d.day), 0),
		  coalesce((SELECT sum(count_high) FROM last WHERE last.day = d.day), 0),
		  coalesce((SELECT sum(count_medium) FROM last WHERE last.day = d.day), 0),
		  coalesce((SELECT sum(li) FROM last WHERE last.day = d.day), 0)
		FROM d ORDER BY d.day`, orgID, repoID, days)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScanTrend{}
	for rows.Next() {
		var t ScanTrend
		if err := rows.Scan(&t.Day, &t.Scans, &t.Failed, &t.Critical, &t.High, &t.Medium, &t.LowInfo); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}
