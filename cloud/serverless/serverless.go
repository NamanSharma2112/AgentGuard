// Package serverless (outside internal/ so that Vercel's generated
// handler module may import it) runs AgentGuard Cloud on a host that runs HTTP
// functions instead of long-lived processes, such as Vercel. The API is
// served as is; the background worker becomes an endpoint that a scheduler
// calls, which drains queued jobs for a bounded time and returns.
package serverless

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/NamanSharma2112/AgentGuard/internal/cloud/api"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/billing"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/config"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/db"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/github"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/logging"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/notifications"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/scans"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/secretbox"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/store"
)

// app is built on the first request of a function instance and reused.
type app struct {
	cfg  *config.Config
	log  *slog.Logger
	pool *pgxpool.Pool
	api  http.Handler
}

var (
	mu     sync.Mutex
	shared *app
)

// load returns the instance's app, building it if needed. A failure is not
// cached, so the next request tries again (for example once a database has
// been attached).
func load() (*app, error) {
	mu.Lock()
	defer mu.Unlock()
	if shared != nil {
		return shared, nil
	}
	a, err := build()
	if err != nil {
		return nil, err
	}
	shared = a
	return a, nil
}

// reload makes the next request rebuild the app with fresh settings.
func reload() {
	mu.Lock()
	defer mu.Unlock()
	if shared != nil {
		shared.pool.Close()
		shared = nil
	}
}

func build() (*app, error) {
	url := databaseURL()
	if url == "" {
		return nil, errors.New("no database: set DATABASE_URL (or attach a Postgres database to the project)")
	}
	if !strings.Contains(url, "pool_max_conns") {
		sep := "?"
		if strings.Contains(url, "?") {
			sep = "&"
		}
		url += sep + "pool_max_conns=3"
	}
	os.Setenv("DATABASE_URL", url)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := db.Open(ctx, url)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*app, error) { pool.Close(); return nil, err }
	if err := exportSettings(ctx, pool); err != nil {
		return fail(err)
	}
	cfg, err := config.Load()
	if err != nil {
		return fail(err)
	}
	log := logging.New(os.Stdout, cfg.LogLevel)
	if os.Getenv("AUTO_MIGRATE") != "false" {
		if err := db.Migrate(ctx, pool, log); err != nil {
			return fail(err)
		}
	}
	srv, err := api.New(cfg, store.New(pool), github.New(cfg.GitHub), log)
	if err != nil {
		return fail(err)
	}
	return &app{cfg: cfg, log: log, pool: pool, api: srv.Handler()}, nil
}

func unavailable(w http.ResponseWriter, err error) {
	// The configuration error lists variable names, never their values.
	slog.Error("AgentGuard Cloud failed to start", "error", err)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusServiceUnavailable)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{
		"code": "unavailable", "message": "AgentGuard Cloud is not configured correctly; see the server log",
	}})
}

// API serves the AgentGuard Cloud API.
func API(w http.ResponseWriter, r *http.Request) {
	a, err := load()
	if err != nil {
		unavailable(w, err)
		return
	}
	if !a.cfg.GitHub.Configured && githubAddedElsewhere(r.Context(), a) {
		reload()
		if a, err = load(); err != nil {
			unavailable(w, err)
			return
		}
	}
	a.api.ServeHTTP(w, r)
}

var lastCheck time.Time

// githubAddedElsewhere reports, at most every 30 seconds, whether another
// instance's setup page has stored GitHub App credentials since this
// instance started.
func githubAddedElsewhere(ctx context.Context, a *app) bool {
	mu.Lock()
	if time.Since(lastCheck) < 30*time.Second {
		mu.Unlock()
		return false
	}
	lastCheck = time.Now()
	mu.Unlock()
	id, err := getSetting(ctx, a.pool, "GITHUB_APP_ID")
	return err == nil && id != ""
}

// Worker drains queued scans and notifications for up to budget, then runs
// the scheduler and retention once. Callers must send
// "Authorization: Bearer $CRON_SECRET" when it is set (Vercel Cron does).
func Worker(w http.ResponseWriter, r *http.Request, budget time.Duration) {
	// Jobs are claimed with leases, so extra calls are harmless; a secret
	// still keeps strangers from spending the function's time.
	if secret := os.Getenv("CRON_SECRET"); secret != "" &&
		subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+secret)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	a, err := load()
	if err != nil {
		unavailable(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), budget)
	defer cancel()

	st := store.New(a.pool)
	ent := &billing.Entitlements{Store: st}
	host, _ := os.Hostname()
	wk := &scans.Worker{
		Store:   st,
		GitHub:  github.New(a.cfg.GitHub),
		Service: &scans.Service{Store: st, Entitlements: ent},
		Config:  a.cfg.Worker,
		Log:     a.log,
		ID:      "fn-" + host + "-" + secretbox.RandomToken(4),
		Notify: &notifications.Dispatcher{
			Store: st, Log: a.log, PublicURL: a.cfg.PublicURL,
			EmailAllowed: func(ctx context.Context, orgID string) bool {
				ok, _ := ent.Has(ctx, orgID, billing.FeatureEmailNotifications)
				return ok
			},
		},
	}

	report := map[string]any{}
	if err := wk.ScheduleDue(ctx); err != nil {
		a.log.Error("schedule due scans", "error", err)
	}
	// Leave room for a whole scan before the function's hard limit.
	jobs := 0
	for ctx.Err() == nil {
		if dl, ok := ctx.Deadline(); ok && time.Until(dl) < a.cfg.Worker.ScanTimeout {
			break
		}
		worked, err := wk.RunOnce(ctx)
		if err != nil {
			a.log.Error("job", "error", err)
		}
		if !worked {
			break
		}
		jobs++
	}
	report["jobs"] = jobs
	if sent, err := wk.Notify.RunOnce(ctx, 200); err != nil {
		a.log.Error("notifications", "error", err)
	} else {
		report["notifications"] = sent
	}
	if err := wk.Retention(ctx); err != nil {
		a.log.Error("retention", "error", err)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(report)
}
