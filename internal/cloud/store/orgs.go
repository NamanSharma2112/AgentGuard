package store

import (
	"context"
	"encoding/json"
	"time"
)

// Organization is a tenant.
type Organization struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Slug      string          `json:"slug"`
	CreatedBy *string         `json:"created_by,omitempty"`
	Settings  json.RawMessage `json:"settings"`
	CreatedAt time.Time       `json:"created_at"`
	// Role is the requesting user's role, when listed for a user.
	Role string `json:"role,omitempty"`
}

const orgCols = `o.id, o.name, o.slug, o.created_by, o.settings, o.created_at`

func scanOrg(row interface{ Scan(...any) error }, extra ...any) (*Organization, error) {
	var o Organization
	dest := append([]any{&o.ID, &o.Name, &o.Slug, &o.CreatedBy, &o.Settings, &o.CreatedAt}, extra...)
	if err := row.Scan(dest...); err != nil {
		return nil, notFound(err)
	}
	return &o, nil
}

// CreateOrganization creates an organization with ownerID as its first
// owner, the free plan and a default policy, in one transaction.
func (s *Store) CreateOrganization(ctx context.Context, name, slug, ownerID string) (*Organization, error) {
	var org *Organization
	err := s.InTx(ctx, func(tx *Store) error {
		var err error
		org, err = scanOrg(tx.db.QueryRow(ctx, `
			INSERT INTO organizations AS o (name, slug, created_by) VALUES ($1, $2, $3)
			RETURNING `+orgCols, name, slug, ownerID))
		if err != nil {
			return conflict(err)
		}
		if _, err := tx.db.Exec(ctx, `INSERT INTO organization_memberships (org_id, user_id, role) VALUES ($1, $2, 'owner')`, org.ID, ownerID); err != nil {
			return err
		}
		if _, err := tx.db.Exec(ctx, `INSERT INTO subscriptions (org_id, plan_id) VALUES ($1, 'free')`, org.ID); err != nil {
			return err
		}
		if _, err := tx.db.Exec(ctx, `INSERT INTO security_policies (org_id, min_severity, disabled_rules, custom_rules_yaml, scan_schedule, dismiss_min_role)
			VALUES ($1, 'info', '{}', '', 'off', 'member')`, org.ID); err != nil {
			return err
		}
		_, err = tx.db.Exec(ctx, `INSERT INTO notification_preferences (org_id) VALUES ($1)`, org.ID)
		return err
	})
	if err != nil {
		return nil, err
	}
	org.Role = "owner"
	return org, nil
}

// ListOrganizationsForUser lists the organizations userID belongs to.
func (s *Store) ListOrganizationsForUser(ctx context.Context, userID string) ([]Organization, error) {
	rows, err := s.db.Query(ctx, `
		SELECT `+orgCols+`, m.role FROM organizations o
		JOIN organization_memberships m ON m.org_id = o.id
		WHERE m.user_id = $1 ORDER BY o.name`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Organization{}
	for rows.Next() {
		var role string
		o, err := scanOrg(rows, &role)
		if err != nil {
			return nil, err
		}
		o.Role = role
		out = append(out, *o)
	}
	return out, rows.Err()
}

// OrganizationForMember returns the organization with this slug and the
// user's role in it, or ErrNotFound if it does not exist or the user is
// not a member. Callers never learn which.
func (s *Store) OrganizationForMember(ctx context.Context, slug, userID string) (*Organization, error) {
	var role string
	o, err := scanOrg(s.db.QueryRow(ctx, `
		SELECT `+orgCols+`, m.role FROM organizations o
		JOIN organization_memberships m ON m.org_id = o.id AND m.user_id = $2
		WHERE o.slug = $1`, slug, userID), &role)
	if err != nil {
		return nil, err
	}
	o.Role = role
	return o, nil
}

// GetOrganization returns an organization by ID (for the worker).
func (s *Store) GetOrganization(ctx context.Context, id string) (*Organization, error) {
	return scanOrg(s.db.QueryRow(ctx, `SELECT `+orgCols+` FROM organizations o WHERE o.id = $1`, id))
}

// UpdateOrganizationName renames an organization.
func (s *Store) UpdateOrganizationName(ctx context.Context, orgID, name string) error {
	tag, err := s.db.Exec(ctx, `UPDATE organizations SET name = $2, updated_at = now() WHERE id = $1`, orgID, name)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// DeleteOrganization permanently deletes an organization and, through
// cascades, every resource it owns, including its audit log.
func (s *Store) DeleteOrganization(ctx context.Context, orgID string) error {
	return s.InTx(ctx, func(tx *Store) error {
		if _, err := tx.db.Exec(ctx, `SELECT set_config('agentguard.allow_audit_delete', 'on', true)`); err != nil {
			return err
		}
		// Release the GitHub installations so they can be claimed again.
		if _, err := tx.db.Exec(ctx, `DELETE FROM repositories WHERE org_id = $1`, orgID); err != nil {
			return err
		}
		if _, err := tx.db.Exec(ctx, `UPDATE github_installations SET org_id = NULL, updated_at = now() WHERE org_id = $1`, orgID); err != nil {
			return err
		}
		tag, err := tx.db.Exec(ctx, `DELETE FROM organizations WHERE id = $1`, orgID)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return err
	})
}

// Member is a user's membership in an organization.
type Member struct {
	UserID    string    `json:"user_id"`
	Login     string    `json:"login"`
	Name      string    `json:"name"`
	AvatarURL string    `json:"avatar_url"`
	Role      string    `json:"role"`
	JoinedAt  time.Time `json:"joined_at"`
}

// ListMembers lists an organization's members.
func (s *Store) ListMembers(ctx context.Context, orgID string) ([]Member, error) {
	rows, err := s.db.Query(ctx, `
		SELECT u.id, u.login, u.name, u.avatar_url, m.role, m.created_at
		FROM organization_memberships m JOIN users u ON u.id = m.user_id
		WHERE m.org_id = $1
		ORDER BY CASE m.role WHEN 'owner' THEN 1 WHEN 'admin' THEN 2 WHEN 'member' THEN 3 ELSE 4 END, lower(u.login)`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Member{}
	for rows.Next() {
		var m Member
		if err := rows.Scan(&m.UserID, &m.Login, &m.Name, &m.AvatarURL, &m.Role, &m.JoinedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// MemberRole returns a user's role in an organization.
func (s *Store) MemberRole(ctx context.Context, orgID, userID string) (string, error) {
	var role string
	err := s.db.QueryRow(ctx, `SELECT role FROM organization_memberships WHERE org_id = $1 AND user_id = $2`, orgID, userID).Scan(&role)
	return role, notFound(err)
}

// CountMembers counts members (for plan limits).
func (s *Store) CountMembers(ctx context.Context, orgID string) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM organization_memberships WHERE org_id = $1`, orgID).Scan(&n)
	return n, err
}

// CountOwners counts owners, locking their rows so two concurrent
// demotions cannot leave an organization without an owner.
func (s *Store) CountOwners(ctx context.Context, orgID string) (int, error) {
	rows, err := s.db.Query(ctx, `SELECT user_id FROM organization_memberships WHERE org_id = $1 AND role = 'owner' FOR UPDATE`, orgID)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		n++
	}
	return n, rows.Err()
}

// SetMemberRole changes a member's role.
func (s *Store) SetMemberRole(ctx context.Context, orgID, userID, role string) error {
	tag, err := s.db.Exec(ctx, `UPDATE organization_memberships SET role = $3, updated_at = now() WHERE org_id = $1 AND user_id = $2`, orgID, userID, role)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// RemoveMember removes a member.
func (s *Store) RemoveMember(ctx context.Context, orgID, userID string) error {
	tag, err := s.db.Exec(ctx, `DELETE FROM organization_memberships WHERE org_id = $1 AND user_id = $2`, orgID, userID)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// Invitation invites a GitHub user to an organization.
type Invitation struct {
	ID          string     `json:"id"`
	OrgID       string     `json:"org_id"`
	OrgName     string     `json:"org_name,omitempty"`
	OrgSlug     string     `json:"org_slug,omitempty"`
	GitHubLogin string     `json:"github_login"`
	Role        string     `json:"role"`
	Status      string     `json:"status"`
	InvitedBy   *string    `json:"invited_by,omitempty"`
	ExpiresAt   time.Time  `json:"expires_at"`
	CreatedAt   time.Time  `json:"created_at"`
	RespondedAt *time.Time `json:"responded_at,omitempty"`
}

const inviteCols = `i.id, i.org_id, o.name, o.slug, i.github_login, i.role, i.status, i.invited_by, i.expires_at, i.created_at, i.responded_at`

func scanInvites(rows interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close()
}) ([]Invitation, error) {
	defer rows.Close()
	out := []Invitation{}
	for rows.Next() {
		var i Invitation
		if err := rows.Scan(&i.ID, &i.OrgID, &i.OrgName, &i.OrgSlug, &i.GitHubLogin, &i.Role, &i.Status, &i.InvitedBy, &i.ExpiresAt, &i.CreatedAt, &i.RespondedAt); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// CreateInvitation records a pending invitation. ErrConflict means one is
// already pending for this login.
func (s *Store) CreateInvitation(ctx context.Context, orgID, login, role, invitedBy string, ttl time.Duration) (*Invitation, error) {
	var id string
	err := s.db.QueryRow(ctx, `
		INSERT INTO invitations (org_id, github_login, role, invited_by, expires_at)
		VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5)) RETURNING id`,
		orgID, login, role, invitedBy, ttl.Seconds()).Scan(&id)
	if err != nil {
		return nil, conflict(err)
	}
	invs, err := scanInvites(s.queryInvites(ctx, `i.org_id = $1 AND i.id = $2`, orgID, id))
	if err != nil || len(invs) == 0 {
		return nil, notFound(err)
	}
	return &invs[0], nil
}

func (s *Store) queryInvites(ctx context.Context, where string, args ...any) rowsLike {
	rows, err := s.db.Query(ctx, `SELECT `+inviteCols+` FROM invitations i JOIN organizations o ON o.id = i.org_id WHERE `+where+` ORDER BY i.created_at DESC`, args...)
	if err != nil {
		return errRows{err}
	}
	return rows
}

// ListInvitations lists an organization's pending invitations.
func (s *Store) ListInvitations(ctx context.Context, orgID string) ([]Invitation, error) {
	return scanInvites(s.queryInvites(ctx, `i.org_id = $1 AND i.status = 'pending' AND i.expires_at > now()`, orgID))
}

// InvitationsForLogin lists pending invitations addressed to a login.
func (s *Store) InvitationsForLogin(ctx context.Context, login string) ([]Invitation, error) {
	return scanInvites(s.queryInvites(ctx, `lower(i.github_login) = lower($1) AND i.status = 'pending' AND i.expires_at > now()`, login))
}

// RevokeInvitation cancels a pending invitation.
func (s *Store) RevokeInvitation(ctx context.Context, orgID, id string) error {
	tag, err := s.db.Exec(ctx, `UPDATE invitations SET status = 'revoked', responded_at = now() WHERE org_id = $1 AND id = $2 AND status = 'pending'`, orgID, id)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// RespondToInvitation accepts or declines a pending invitation addressed
// to login. Accepting adds the membership in the same transaction. It
// returns the invitation, or ErrNotFound if there is no such pending
// invitation for this login.
func (s *Store) RespondToInvitation(ctx context.Context, id, login, userID string, accept bool) (*Invitation, error) {
	var inv *Invitation
	err := s.InTx(ctx, func(tx *Store) error {
		// Lock the row so a concurrent accept and revoke cannot both win.
		if _, err := tx.db.Exec(ctx, `SELECT 1 FROM invitations WHERE id = $1 FOR UPDATE`, id); err != nil {
			return err
		}
		invs, err := scanInvites(tx.queryInvites(ctx,
			`i.id = $1 AND lower(i.github_login) = lower($2) AND i.status = 'pending' AND i.expires_at > now()`, id, login))
		if err != nil {
			return err
		}
		if len(invs) == 0 {
			return ErrNotFound
		}
		inv = &invs[0]
		status := "declined"
		if accept {
			status = "accepted"
			if _, err := tx.db.Exec(ctx, `INSERT INTO organization_memberships (org_id, user_id, role) VALUES ($1, $2, $3)
				ON CONFLICT (org_id, user_id) DO NOTHING`, inv.OrgID, userID, inv.Role); err != nil {
				return err
			}
		}
		inv.Status = status
		_, err = tx.db.Exec(ctx, `UPDATE invitations SET status = $2, responded_by = $3, responded_at = now() WHERE id = $1`, id, status, userID)
		return err
	})
	return inv, err
}

type rowsLike interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close()
}

type errRows struct{ err error }

func (e errRows) Next() bool        { return false }
func (e errRows) Scan(...any) error { return e.err }
func (e errRows) Err() error        { return e.err }
func (e errRows) Close()            {}
