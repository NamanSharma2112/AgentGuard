// Command agentguard-cloud-api serves the AgentGuard Cloud HTTP API.
//
//	agentguard-cloud-api           run the server (applies migrations first when AUTO_MIGRATE=true)
//	agentguard-cloud-api migrate   apply database migrations and exit
package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/NamanSharma2112/AgentGuard/internal/cloud/api"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/config"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/db"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/github"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/logging"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/store"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "agentguard-cloud-api:", err)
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

	if len(os.Args) > 1 {
		if os.Args[1] != "migrate" {
			return fmt.Errorf("unknown command %q (want: migrate)", os.Args[1])
		}
		return db.Migrate(ctx, pool, log)
	}
	if os.Getenv("AUTO_MIGRATE") == "true" {
		if err := db.Migrate(ctx, pool, log); err != nil {
			return err
		}
	}

	srv, err := api.New(cfg, store.New(pool), github.New(cfg.GitHub), log)
	if err != nil {
		return err
	}
	if !cfg.GitHub.Configured {
		log.Warn("GitHub App is not configured: sign-in with GitHub and repository access are unavailable (see docs/github-app-setup.md)")
	}
	if cfg.DevLogin {
		log.Warn("development sign-in is enabled (AGENTGUARD_DEV_LOGIN); never enable it in a shared deployment")
	}
	httpSrv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	errc := make(chan error, 1)
	go func() {
		log.Info("listening", "addr", cfg.HTTPAddr, "env", cfg.Env)
		errc <- httpSrv.ListenAndServe()
	}()
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	log.Info("shutting down")
	return httpSrv.Shutdown(shutdown)
}
