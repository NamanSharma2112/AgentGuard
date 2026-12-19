package scans

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/NamanSharma2112/AgentGuard/internal/cli"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/archive"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/config"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/github"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/notifications"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/policies"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/store"
	"github.com/NamanSharma2112/AgentGuard/internal/scanner"
)

// Worker processes scan jobs.
type Worker struct {
	Store   *store.Store
	GitHub  *github.Client
	Service *Service
	Config  config.WorkerConfig
	Log     *slog.Logger
	ID      string
	// Notify delivers the notification outbox; may be nil.
	Notify *notifications.Dispatcher
}

// permanentError marks failures that retrying cannot fix.
type permanentError struct{ msg string }

func (e *permanentError) Error() string { return e.msg }

func permanent(format string, args ...any) error {
	return &permanentError{fmt.Sprintf(format, args...)}
}

// Run processes jobs until ctx is cancelled, with Concurrency goroutines,
// plus the scheduler, the notification dispatcher and retention.
func (w *Worker) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for i := 0; i < w.Config.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				worked, err := w.RunOnce(ctx)
				if err != nil && ctx.Err() == nil {
					w.Log.Error("job loop", "error", err)
				}
				if !worked {
					sleep(ctx, w.Config.PollInterval)
				}
			}
		}()
	}
	wg.Add(3)
	go func() { defer wg.Done(); w.every(ctx, time.Minute, w.ScheduleDue) }()
	go func() {
		defer wg.Done()
		if w.Notify == nil {
			return
		}
		w.every(ctx, 3*time.Second, func(ctx context.Context) error { _, err := w.Notify.RunOnce(ctx, 50); return err })
	}()
	go func() { defer wg.Done(); w.every(ctx, time.Hour, w.Retention) }()
	wg.Wait()
}

func (w *Worker) every(ctx context.Context, d time.Duration, fn func(context.Context) error) {
	for ctx.Err() == nil {
		if err := fn(ctx); err != nil && ctx.Err() == nil {
			w.Log.Error("periodic task", "error", err)
		}
		sleep(ctx, d)
	}
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// RunOnce claims and processes one job. It reports whether there was one.
func (w *Worker) RunOnce(ctx context.Context) (bool, error) {
	job, err := w.Store.ClaimJob(ctx, w.ID, w.Config.LeaseDuration)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	log := w.Log.With("scan_id", job.ScanID, "org_id", job.OrgID, "attempt", job.Attempts)
	log.Info("scan started")
	start := time.Now()

	if job.Attempts > job.MaxAttempts {
		// A job reclaimed after its worker died on the last attempt.
		_, err := w.Store.FailJob(ctx, job, "The scan did not finish after the maximum number of attempts.", false, 0)
		return true, err
	}
	if err := w.Store.StartScan(ctx, job); err != nil {
		if errors.Is(err, store.ErrLeaseLost) || errors.Is(err, store.ErrNotFound) {
			return true, nil // cancelled meanwhile
		}
		return true, err
	}

	// Keep the lease alive while the scan runs.
	leaseCtx, stopLease := context.WithCancel(ctx)
	go func() {
		t := time.NewTicker(w.Config.LeaseDuration / 3)
		defer t.Stop()
		for {
			select {
			case <-leaseCtx.Done():
				return
			case <-t.C:
				if err := w.Store.ExtendLease(leaseCtx, job, w.Config.LeaseDuration); err != nil {
					return
				}
			}
		}
	}()
	sum, err := w.process(ctx, job)
	stopLease()

	if err == nil {
		log.Info("scan completed", "duration_ms", time.Since(start).Milliseconds(), "findings",
			sum.Scan.Counts.Critical+sum.Scan.Counts.High+sum.Scan.Counts.Medium+sum.Scan.Counts.Low+sum.Scan.Counts.Info, "new", len(sum.New))
		return true, nil
	}
	if errors.Is(err, store.ErrLeaseLost) {
		log.Warn("scan result discarded: the job was cancelled or reassigned")
		return true, nil
	}

	msg, retryable, backoff := classify(err, job.Attempts)
	final, ferr := w.Store.FailJob(ctx, job, msg, retryable, backoff)
	if ferr != nil {
		if errors.Is(ferr, store.ErrLeaseLost) {
			return true, nil
		}
		return true, ferr
	}
	log.Warn("scan attempt failed", "error", msg, "final", final, "retry_in", backoff)
	if final {
		w.notifyFailure(ctx, job, msg)
	}
	return true, nil
}

// classify turns an error into a user-facing message, whether to retry,
// and the backoff (exponential: 30s, 60s, 120s ...; or GitHub's
// rate-limit reset).
func classify(err error, attempt int) (string, bool, time.Duration) {
	backoff := time.Duration(1<<min(attempt-1, 6)) * 30 * time.Second
	var rl *github.RateLimitError
	if errors.As(err, &rl) {
		return rl.Error(), true, rl.RetryAfter
	}
	var pe *permanentError
	switch {
	case errors.As(err, &pe):
		return pe.msg, false, 0
	case errors.Is(err, context.DeadlineExceeded):
		return "The scan took longer than the time limit.", true, backoff
	case errors.Is(err, github.ErrNotFound):
		return "GitHub reported the repository or commit as not found; the App may have lost access to it.", false, 0
	case errors.Is(err, github.ErrNotConfigured):
		return "The GitHub App is not configured on this server.", false, 0
	case errors.Is(err, github.ErrArchiveTooLarge), errors.Is(err, archive.ErrTooManyEntries), errors.Is(err, archive.ErrTooMuchData):
		return "The repository is too large to scan within this server's limits: " + err.Error() + ".", false, 0
	}
	return "Temporary error: " + err.Error(), github.Retryable(err), backoff
}

func (w *Worker) process(ctx context.Context, job *store.Job) (*store.ScanSummary, error) {
	ctx, cancel := context.WithTimeout(ctx, w.Config.ScanTimeout)
	defer cancel()

	scan, err := w.Store.GetScan(ctx, job.OrgID, job.ScanID)
	if err != nil {
		return nil, err
	}
	org, err := w.Store.GetOrganization(ctx, job.OrgID)
	if err != nil {
		return nil, err
	}
	repo, err := w.Store.GetRepository(ctx, job.OrgID, scan.RepositoryID)
	if err != nil {
		return nil, err
	}
	if repo.RemovedAt != nil {
		return nil, permanent("AgentGuard no longer has access to this repository.")
	}
	orgPolicy, err := w.Store.OrgPolicy(ctx, job.OrgID)
	if err != nil {
		return nil, err
	}
	repoPolicy, err := w.Store.RepoPolicy(ctx, job.OrgID, repo.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	eff := policies.Merge(orgPolicy, repoPolicy)
	if ok, _ := w.Service.Entitlements.Has(ctx, org.ID, "custom_rules"); !ok {
		eff.CustomRulesYAML = "" // plan downgraded since the rules were saved
	}
	opts, keep, err := policies.ScannerOptions(eff, w.Config.MaxFileBytes)
	if err != nil {
		return nil, permanent("%v", err)
	}

	sha := scan.Ref
	if !github.ValidSHA(sha) {
		sha, err = w.GitHub.BranchHead(ctx, repo.InstallationID, repo.FullName, repo.DefaultBranch)
		if err != nil {
			return nil, err
		}
	}

	work, err := os.MkdirTemp(w.Config.WorkDir, "agentguard-scan-*")
	if err != nil {
		return nil, fmt.Errorf("create workspace: %w", err)
	}
	defer os.RemoveAll(work) // the snapshot never outlives the scan

	result, err := w.fetchAndScan(ctx, work, repo, sha, opts)
	if err != nil {
		return nil, err
	}

	out := store.ScanOutcome{
		CommitSHA:      sha,
		Ref:            repo.DefaultBranch,
		ScannerVersion: cli.Version(),
		FilesFound:     len(result.Files),
		FilesScanned:   result.Scanned,
		Findings:       Detected(repo.ID, result.Findings, keep),
	}
	return w.Store.CompleteScan(ctx, job, out, func(tx *store.Store, sum *store.ScanSummary) error {
		total := sum.Scan.Counts.Critical + sum.Scan.Counts.High + sum.Scan.Counts.Medium + sum.Scan.Counts.Low + sum.Scan.Counts.Info
		if err := tx.EnqueueNotification(ctx, org.ID, notifications.KindScanCompleted, map[string]any{
			"org_slug": org.Slug, "repository": repo.FullName, "scan_id": sum.Scan.ID, "commit": sha,
			"total": total, "new": len(sum.New), "resolved": sum.Resolved,
		}, "scan-completed-"+sum.Scan.ID); err != nil {
			return err
		}
		var high []string
		for _, d := range sum.New {
			if d.Severity == "critical" || d.Severity == "high" {
				high = append(high, d.RuleID)
			}
		}
		if len(high) == 0 {
			return nil
		}
		return tx.EnqueueNotification(ctx, org.ID, notifications.KindNewHighFindings, map[string]any{
			"org_slug": org.Slug, "repository": repo.FullName, "repository_id": repo.ID, "count": len(high), "rules": uniqueJoin(high),
		}, "new-high-"+sum.Scan.ID)
	})
}

// fetchAndScan downloads the snapshot, extracts agent files and runs the
// shared scanner, all within ctx's deadline.
func (w *Worker) fetchAndScan(ctx context.Context, work string, repo *store.Repository, sha string, opts scanner.Options) (*scanner.Result, error) {
	archivePath := filepath.Join(work, "snapshot.tar.gz")
	f, err := os.OpenFile(archivePath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	err = w.GitHub.DownloadTarball(ctx, repo.InstallationID, repo.FullName, sha, f, w.Config.MaxArchiveBytes)
	if err != nil {
		f.Close()
		return nil, err
	}
	if _, err := f.Seek(0, 0); err != nil {
		f.Close()
		return nil, err
	}
	tree := filepath.Join(work, "tree")
	if err := os.Mkdir(tree, 0o700); err != nil {
		f.Close()
		return nil, err
	}
	_, err = archive.ExtractAgentFiles(f, tree, archive.Limits{
		MaxEntries:    w.Config.MaxEntries,
		MaxTotalBytes: w.Config.MaxExtractBytes,
		MaxFileBytes:  w.Config.MaxFileBytes,
		MaxFiles:      10000,
	})
	f.Close()
	os.Remove(archivePath) // the full snapshot is no longer needed
	if err != nil {
		return nil, err
	}

	type res struct {
		r   *scanner.Result
		err error
	}
	done := make(chan res, 1)
	go func() {
		r, err := scanner.Scan(tree, opts)
		done <- res{r, err}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-done:
		if r.err != nil {
			return nil, fmt.Errorf("scanner: %w", r.err)
		}
		return r.r, nil
	}
}

func uniqueJoin(ids []string) string {
	seen := map[string]bool{}
	var out []string
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

func (w *Worker) notifyFailure(ctx context.Context, job *store.Job, msg string) {
	scan, err := w.Store.GetScan(ctx, job.OrgID, job.ScanID)
	if err != nil {
		return
	}
	org, err := w.Store.GetOrganization(ctx, job.OrgID)
	if err != nil {
		return
	}
	err = w.Store.EnqueueNotification(ctx, org.ID, notifications.KindScanFailed, map[string]any{
		"org_slug": org.Slug, "repository": scan.RepositoryName, "scan_id": scan.ID, "error": msg,
	}, "scan-failed-"+scan.ID)
	if err != nil {
		w.Log.Error("queue failure notification", "error", err)
	}
}

// ScheduleDue queues scheduled scans for repositories that are due.
func (w *Worker) ScheduleDue(ctx context.Context) error {
	repos, err := w.Store.DueScheduledRepos(ctx, 100)
	if err != nil {
		return err
	}
	for _, r := range repos {
		org, err := w.Store.GetOrganization(ctx, r.OrgID)
		if err != nil {
			continue
		}
		repo := r
		if _, err := w.Service.Enqueue(ctx, org, &repo, "schedule", "", nil); err != nil && !errors.Is(err, store.ErrScanActive) {
			w.Log.Info("scheduled scan not queued", "repository_id", r.ID, "reason", err.Error())
			_ = w.Store.TouchScheduled(ctx, r.ID)
		}
	}
	return nil
}

// Retention deletes data past each organization's history period.
func (w *Worker) Retention(ctx context.Context) error {
	days, err := w.Store.HistoryDaysByOrg(ctx)
	if err != nil {
		return err
	}
	if w.Config.RetentionDays > 0 {
		for k := range days {
			days[k] = w.Config.RetentionDays
		}
	}
	n, err := w.Store.ApplyRetention(ctx, days, 90)
	if n > 0 {
		w.Log.Info("retention removed rows", "count", n)
	}
	return err
}
