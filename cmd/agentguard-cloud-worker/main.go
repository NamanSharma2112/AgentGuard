// Command agentguard-cloud-worker runs AgentGuard Cloud's background
// jobs: repository scans, scheduled scans, notification delivery and
// data retention. Run one or more instances; jobs are claimed with
// leases in PostgreSQL, so instances never process the same job at once.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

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

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "agentguard-cloud-worker:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	log := logging.New(os.Stdout, cfg.LogLevel)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()

	st := store.New(pool)
	ent := &billing.Entitlements{Store: st}
	var email notifications.EmailProvider
	if cfg.EmailProvider == "log" {
		email = notifications.LogEmail{Log: log}
	}
	host, _ := os.Hostname()
	w := &scans.Worker{
		Store:   st,
		GitHub:  github.New(cfg.GitHub),
		Service: &scans.Service{Store: st, Entitlements: ent},
		Config:  cfg.Worker,
		Log:     log,
		ID:      host + "-" + secretbox.RandomToken(4),
		Notify: &notifications.Dispatcher{
			Store: st, Email: email, Log: log, PublicURL: cfg.PublicURL,
			EmailAllowed: func(ctx context.Context, orgID string) bool {
				ok, _ := ent.Has(ctx, orgID, billing.FeatureEmailNotifications)
				return ok
			},
		},
	}
	if !cfg.GitHub.Configured {
		log.Warn("GitHub App is not configured: scans will fail until it is (see docs/github-app-setup.md)")
	}
	log.Info("worker started", "id", w.ID, "concurrency", cfg.Worker.Concurrency)
	w.Run(ctx)
	log.Info("worker stopped")
	return nil
}
