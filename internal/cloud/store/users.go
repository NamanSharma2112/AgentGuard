package store

import (
	"context"
	"time"
)

// User is a person who signed in with GitHub.
type User struct {
	ID           string     `json:"id"`
	GitHubUserID int64      `json:"github_user_id"`
	Login        string     `json:"login"`
	Name         string     `json:"name"`
	AvatarURL    string     `json:"avatar_url"`
	CreatedAt    time.Time  `json:"created_at"`
	LastLoginAt  *time.Time `json:"last_login_at,omitempty"`
}

const userCols = `id, github_user_id, login, name, avatar_url, created_at, last_login_at`

func scanUser(row interface{ Scan(...any) error }) (*User, error) {
	var u User
	err := row.Scan(&u.ID, &u.GitHubUserID, &u.Login, &u.Name, &u.AvatarURL, &u.CreatedAt, &u.LastLoginAt)
	if err != nil {
		return nil, notFound(err)
	}
	return &u, nil
}

// UpsertUser creates or updates the user with this GitHub ID. Logins can
// change on GitHub, so the numeric ID is the identity.
func (s *Store) UpsertUser(ctx context.Context, githubID int64, login, name, avatar string) (*User, error) {
	return scanUser(s.db.QueryRow(ctx, `
		INSERT INTO users (github_user_id, login, name, avatar_url, last_login_at)
		VALUES ($1, $2, $3, $4, now())
		ON CONFLICT (github_user_id) DO UPDATE
		SET login = EXCLUDED.login, name = EXCLUDED.name, avatar_url = EXCLUDED.avatar_url,
		    last_login_at = now(), updated_at = now()
		RETURNING `+userCols, githubID, login, name, avatar))
}

// GetUser returns a user by ID.
func (s *Store) GetUser(ctx context.Context, id string) (*User, error) {
	return scanUser(s.db.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE id = $1`, id))
}

// Session is a server-side sign-in session.
type Session struct {
	ID                   string
	UserID               string
	GitHubTokenEnc       []byte
	GitHubTokenExpiresAt *time.Time
	CreatedAt            time.Time
	ExpiresAt            time.Time
}

// CreateSession stores a session whose browser token hashes to tokenHash.
func (s *Store) CreateSession(ctx context.Context, tokenHash []byte, userID string, expires time.Time, userAgent, ip string) (*Session, error) {
	var sess Session
	err := s.db.QueryRow(ctx, `
		INSERT INTO sessions (token_hash, user_id, expires_at, user_agent, ip)
		VALUES ($1, $2, $3, left($4, 300), left($5, 100))
		RETURNING id, user_id, created_at, expires_at`, tokenHash, userID, expires, userAgent, ip).
		Scan(&sess.ID, &sess.UserID, &sess.CreatedAt, &sess.ExpiresAt)
	return &sess, err
}

// SetSessionGitHubToken stores the encrypted GitHub user token.
func (s *Store) SetSessionGitHubToken(ctx context.Context, sessionID string, enc []byte, expires *time.Time) error {
	_, err := s.db.Exec(ctx, `UPDATE sessions SET github_token_enc = $2, github_token_expires_at = $3 WHERE id = $1`, sessionID, enc, expires)
	return err
}

// SessionByToken returns the live session for a token hash and extends
// its expiry (sliding expiration), or ErrNotFound if it expired.
func (s *Store) SessionByToken(ctx context.Context, tokenHash []byte, ttl time.Duration) (*Session, error) {
	var sess Session
	err := s.db.QueryRow(ctx, `
		UPDATE sessions
		SET last_seen_at = now(),
		    expires_at = CASE WHEN last_seen_at < now() - interval '5 minutes'
		                      THEN LEAST(now() + make_interval(secs => $2), created_at + interval '30 days')
		                      ELSE expires_at END
		WHERE token_hash = $1 AND expires_at > now()
		RETURNING id, user_id, github_token_enc, github_token_expires_at, created_at, expires_at`,
		tokenHash, ttl.Seconds()).
		Scan(&sess.ID, &sess.UserID, &sess.GitHubTokenEnc, &sess.GitHubTokenExpiresAt, &sess.CreatedAt, &sess.ExpiresAt)
	if err != nil {
		return nil, notFound(err)
	}
	return &sess, nil
}

// DeleteSession ends a session.
func (s *Store) DeleteSession(ctx context.Context, id string) error {
	_, err := s.db.Exec(ctx, `DELETE FROM sessions WHERE id = $1`, id)
	return err
}

// DeleteExpiredSessions removes sessions past their expiry.
func (s *Store) DeleteExpiredSessions(ctx context.Context) (int64, error) {
	tag, err := s.db.Exec(ctx, `DELETE FROM sessions WHERE expires_at < now()`)
	return tag.RowsAffected(), err
}
