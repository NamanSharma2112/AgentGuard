// Package migrations holds the AgentGuard Cloud PostgreSQL schema as
// numbered SQL files, applied in order by internal/cloud/db.Migrate.
package migrations

import "embed"

// FS contains the migration files (NNNN_name.sql).
//
//go:embed *.sql
var FS embed.FS
