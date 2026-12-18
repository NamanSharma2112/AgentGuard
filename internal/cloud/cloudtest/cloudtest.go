// Package cloudtest provides a migrated PostgreSQL database for tests.
//
// Tests that need it are skipped unless AGENTGUARD_TEST_DATABASE_URL is
// set, e.g. postgres://agentguard:agentguard@localhost:5432/agentguard_test?sslmode=disable.
// Each call gets its own schema, dropped when the test ends, so packages
// can run in parallel against one database.
package cloudtest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"log/slog"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/NamanSharma2112/AgentGuard/internal/cloud/db"
)

// DB returns a pool on a fresh, migrated schema.
func DB(t testing.TB) *pgxpool.Pool {
	t.Helper()
	url := os.Getenv("AGENTGUARD_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("AGENTGUARD_TEST_DATABASE_URL is not set; skipping PostgreSQL integration test")
	}
	ctx := context.Background()
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	schema := "t_" + hex.EncodeToString(b)

	admin, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
		admin.Close()
	})

	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool, slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return pool
}
