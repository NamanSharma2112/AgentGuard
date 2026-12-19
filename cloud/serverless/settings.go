package serverless

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// On a serverless host nobody has a shell to put secrets in place, so the
// settings that AgentGuard generates for itself (the encryption key, and the
// GitHub App credentials from the setup page) are kept in the database and
// exported to the environment before the configuration is read. A variable
// that is already set in the environment always wins.

const settingsTable = `CREATE TABLE IF NOT EXISTS serverless_settings (
	key        text PRIMARY KEY,
	value      text NOT NULL,
	updated_at timestamptz NOT NULL DEFAULT now()
)`

// githubKeys are the settings the setup page stores.
var githubKeys = []string{
	"GITHUB_APP_ID", "GITHUB_APP_SLUG", "GITHUB_CLIENT_ID",
	"GITHUB_CLIENT_SECRET", "GITHUB_WEBHOOK_SECRET", "GITHUB_APP_PRIVATE_KEY",
}

func databaseURL() string {
	// A direct connection first: migrations and job leases use session
	// features that a transaction-mode pooler does not support.
	for _, k := range []string{"DATABASE_URL_UNPOOLED", "POSTGRES_URL_NON_POOLING", "DATABASE_URL", "POSTGRES_URL"} {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return ""
}

func getSetting(ctx context.Context, pool *pgxpool.Pool, key string) (string, error) {
	var v string
	err := pool.QueryRow(ctx, `SELECT value FROM serverless_settings WHERE key = $1`, key).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return v, err
}

func putSettings(ctx context.Context, pool *pgxpool.Pool, kv map[string]string) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	for k, v := range kv {
		if _, err := tx.Exec(ctx, `INSERT INTO serverless_settings (key, value) VALUES ($1, $2)
			ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, k, v); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// exportSettings creates the settings table and the encryption key if
// needed, and sets every stored setting that the environment lacks.
func exportSettings(ctx context.Context, pool *pgxpool.Pool) error {
	if _, err := pool.Exec(ctx, settingsTable); err != nil {
		return err
	}
	if os.Getenv("ENCRYPTION_KEY") == "" {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return err
		}
		// The first instance to insert wins; everyone reads the same key.
		if _, err := pool.Exec(ctx, `INSERT INTO serverless_settings (key, value) VALUES ('ENCRYPTION_KEY', $1)
			ON CONFLICT (key) DO NOTHING`, base64.StdEncoding.EncodeToString(key)); err != nil {
			return err
		}
	}
	rows, err := pool.Query(ctx, `SELECT key, value FROM serverless_settings`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return err
		}
		if os.Getenv(k) == "" && (k == "ENCRYPTION_KEY" || contains(githubKeys, k)) {
			os.Setenv(k, v)
		}
	}
	return rows.Err()
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
