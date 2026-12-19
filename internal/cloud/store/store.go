// Package store is AgentGuard Cloud's data access layer. All SQL lives
// here, written by hand against pgx and always parameterized.
//
// Tenant isolation rule: every function that reads or changes an
// organization-owned resource takes the organization ID and filters on
// it, even when the resource ID alone would be unique. A request for
// another organization's resource therefore finds nothing (ErrNotFound)
// rather than relying on the caller to compare IDs afterwards. The
// schema's composite foreign keys back this up in the database.
package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrNotFound is returned when a row does not exist or belongs to another
// organization; the two cases are deliberately indistinguishable.
var ErrNotFound = errors.New("not found")

// ErrConflict is returned when a unique constraint is violated.
var ErrConflict = errors.New("conflict")

// DBTX is satisfied by the pool and by a transaction.
type DBTX interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Store wraps the connection pool.
type Store struct {
	Pool *pgxpool.Pool
	db   DBTX
}

// New returns a Store using pool.
func New(pool *pgxpool.Pool) *Store { return &Store{Pool: pool, db: pool} }

// InTx runs fn in a transaction, passing a Store bound to it. The
// transaction commits if fn returns nil and rolls back otherwise.
func (s *Store) InTx(ctx context.Context, fn func(tx *Store) error) error {
	if s.Pool == nil {
		// Already in a transaction.
		return fn(s)
	}
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		return fn(&Store{db: tx})
	})
}

func notFound(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func conflict(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" {
		return ErrConflict
	}
	return err
}

// Page is a keyset-free, offset-based page request. Limits are clamped.
type Page struct {
	Limit  int
	Offset int
}

func (p Page) clamp() Page {
	if p.Limit <= 0 || p.Limit > 100 {
		p.Limit = 50
	}
	if p.Offset < 0 {
		p.Offset = 0
	}
	if p.Offset > 100000 {
		p.Offset = 100000
	}
	return p
}
