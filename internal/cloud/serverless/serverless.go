// Package serverless runs AgentGuard Cloud on a host that runs HTTP
// functions instead of long-lived processes, such as Vercel. The API is
// served as is; the background worker becomes an endpoint that a scheduler
// calls, which drains queued jobs for a bounded time and returns.
package serverless

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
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

// app is built once per function instance and reused across invocations.
type app struct {
	cfg  *config.Config
	log  *slog.Logger
	pool *pgxpool.Pool
	api  http.Handler
}

var (
	once    sync.Once
	shared  *app
	initErr error
)

func load() (*app, error) {
	once.Do(func() {
		cfg, err := config.Load()
		if err != nil {
			initErr = err
			return
		}
		log := logging.New(os.Stdout, cfg.LogLevel)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		pool, err := db.Open(ctx, cfg.DatabaseURL)
		if err != nil {
			initErr = err
			return
		}
		if os.Getenv("AUTO_MIGRATE") == "true" {
			if err := db.Migrate(ctx, pool, log); err != nil {
				pool.Close()
				initErr = err
				return
			}
		}
		srv, err := api.New(cfg, store.New(pool), github.New(cfg.GitHub), log)
		if err != nil {
			pool.Close()
			initErr = err
			return
		}
		shared = &app{cfg: cfg, log: log, pool: pool, api: srv.Handler()}
	})
	return shared, initErr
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
	a.api.ServeHTTP(w, r)
}

// Worker drains queued scans and notifications for up to budget, then runs
// the scheduler and retention once. Callers must send
// "Authorization: Bearer $CRON_SECRET" (Vercel Cron does this itself).
func Worker(w http.ResponseWriter, r *http.Request, budget time.Duration) {
	secret := os.Getenv("CRON_SECRET")
	if len(secret) < 16 || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+secret)) != 1 {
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
