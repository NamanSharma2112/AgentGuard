package store

import (
	"context"
	"time"
)

// Installation is a GitHub App installation linked to an organization.
type Installation struct {
	ID                  string     `json:"id"`
	OrgID               *string    `json:"-"`
	InstallationID      int64      `json:"installation_id"`
	AccountLogin        string     `json:"account_login"`
	AccountType         string     `json:"account_type"`
	RepositorySelection string     `json:"repository_selection"`
	SuspendedAt         *time.Time `json:"suspended_at,omitempty"`
	RemovedAt           *time.Time `json:"removed_at,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
	RepositoryCount     int        `json:"repository_count"`
}

const installCols = `i.id, i.org_id, i.installation_id, i.account_login, i.account_type, i.repository_selection, i.suspended_at, i.removed_at, i.created_at`

func scanInstall(row interface{ Scan(...any) error }, extra ...any) (*Installation, error) {
	var i Installation
	dest := append([]any{&i.ID, &i.OrgID, &i.InstallationID, &i.AccountLogin, &i.AccountType, &i.RepositorySelection, &i.SuspendedAt, &i.RemovedAt, &i.CreatedAt}, extra...)
	if err := row.Scan(dest...); err != nil {
		return nil, notFound(err)
	}
	return &i, nil
}

// InstallationInfo is what GitHub reports about an installation.
type InstallationInfo struct {
	InstallationID      int64
	AccountLogin        string
	AccountType         string
	AccountID           int64
	RepositorySelection string
	Suspended           bool
}

// UpsertInstallation records an installation reported by a webhook,
// without assigning it to an organization.
func (s *Store) UpsertInstallation(ctx context.Context, info InstallationInfo) (*Installation, error) {
	return scanInstall(s.db.QueryRow(ctx, `
		INSERT INTO github_installations AS i (installation_id, account_login, account_type, account_id, repository_selection, suspended_at)
		VALUES ($1, $2, $3, $4, $5, CASE WHEN $6 THEN now() END)
		ON CONFLICT (installation_id) DO UPDATE SET
		  account_login = EXCLUDED.account_login, account_type = EXCLUDED.account_type, account_id = EXCLUDED.account_id,
		  repository_selection = EXCLUDED.repository_selection,
		  suspended_at = CASE WHEN $6 THEN coalesce(i.suspended_at, now()) END,
		  removed_at = NULL, updated_at = now()
		RETURNING `+installCols, info.InstallationID, info.AccountLogin, info.AccountType, info.AccountID, info.RepositorySelection, info.Suspended))
}

// ClaimInstallation links an installation to an organization. It fails
// with ErrConflict if another organization already holds it.
func (s *Store) ClaimInstallation(ctx context.Context, orgID string, info InstallationInfo) (*Installation, error) {
	inst, err := s.UpsertInstallation(ctx, info)
	if err != nil {
		return nil, err
	}
	tag, err := s.db.Exec(ctx, `UPDATE github_installations SET org_id = $2, updated_at = now()
		WHERE id = $1 AND (org_id IS NULL OR org_id = $2)`, inst.ID, orgID)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrConflict
	}
	inst.OrgID = &orgID
	return inst, nil
}

// InstallationByGitHubID returns an installation by GitHub's ID.
func (s *Store) InstallationByGitHubID(ctx context.Context, installationID int64) (*Installation, error) {
	return scanInstall(s.db.QueryRow(ctx, `SELECT `+installCols+` FROM github_installations i WHERE i.installation_id = $1`, installationID))
}

// ListInstallations lists an organization's installations.
func (s *Store) ListInstallations(ctx context.Context, orgID string) ([]Installation, error) {
	rows, err := s.db.Query(ctx, `
		SELECT `+installCols+`, (SELECT count(*) FROM repositories r WHERE r.installation_ref = i.id AND r.removed_at IS NULL)
		FROM github_installations i WHERE i.org_id = $1 AND i.removed_at IS NULL ORDER BY i.account_login`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Installation{}
	for rows.Next() {
		var n int
		inst, err := scanInstall(rows, &n)
		if err != nil {
			return nil, err
		}
		inst.RepositoryCount = n
		out = append(out, *inst)
	}
	return out, rows.Err()
}

// GetInstallation returns one of an organization's installations.
func (s *Store) GetInstallation(ctx context.Context, orgID, id string) (*Installation, error) {
	return scanInstall(s.db.QueryRow(ctx, `SELECT `+installCols+` FROM github_installations i WHERE i.org_id = $1 AND i.id = $2`, orgID, id))
}

// MarkInstallationRemoved records that the App was uninstalled (or the
// organization disconnected it): its repositories stop being monitored
// and are marked removed, so no further scans can use it. Findings
// history is kept until retention or organization deletion removes it.
// It returns the organization the installation belonged to, if any.
func (s *Store) MarkInstallationRemoved(ctx context.Context, installationID int64) (orgID *string, err error) {
	err = s.InTx(ctx, func(tx *Store) error {
		var id string
		if err := tx.db.QueryRow(ctx, `UPDATE github_installations SET removed_at = now(), updated_at = now()
			WHERE installation_id = $1 RETURNING id, org_id`, installationID).Scan(&id, &orgID); err != nil {
			return notFound(err)
		}
		_, err := tx.db.Exec(ctx, `UPDATE repositories SET monitoring_enabled = false, removed_at = coalesce(removed_at, now()), updated_at = now()
			WHERE installation_ref = $1`, id)
		return err
	})
	return orgID, err
}

// DisconnectInstallation detaches an installation from an organization
// (the App stays installed on GitHub until the user uninstalls it there).
func (s *Store) DisconnectInstallation(ctx context.Context, orgID, id string) error {
	return s.InTx(ctx, func(tx *Store) error {
		tag, err := tx.db.Exec(ctx, `UPDATE repositories SET monitoring_enabled = false, removed_at = coalesce(removed_at, now()), updated_at = now()
			WHERE org_id = $1 AND installation_ref = $2`, orgID, id)
		if err != nil {
			return err
		}
		_ = tag
		tag, err = tx.db.Exec(ctx, `UPDATE github_installations SET removed_at = now(), updated_at = now() WHERE org_id = $1 AND id = $2 AND removed_at IS NULL`, orgID, id)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return err
	})
}

// SetInstallationSuspended records a suspension or its end.
func (s *Store) SetInstallationSuspended(ctx context.Context, installationID int64, suspended bool) error {
	_, err := s.db.Exec(ctx, `UPDATE github_installations SET suspended_at = CASE WHEN $2 THEN now() END, updated_at = now() WHERE installation_id = $1`, installationID, suspended)
	return err
}

// Repository is a GitHub repository visible through an installation.
type Repository struct {
	ID                   string     `json:"id"`
	OrgID                string     `json:"org_id"`
	InstallationRef      string     `json:"installation_ref"`
	InstallationID       int64      `json:"github_installation_id"`
	GitHubRepoID         int64      `json:"github_repo_id"`
	Name                 string     `json:"name"`
	FullName             string     `json:"full_name"`
	DefaultBranch        string     `json:"default_branch"`
	Private              bool       `json:"private"`
	MonitoringEnabled    bool       `json:"monitoring_enabled"`
	RemovedAt            *time.Time `json:"removed_at,omitempty"`
	LastScanStatus       *string    `json:"last_scan_status"`
	LastScanAt           *time.Time `json:"last_scan_at"`
	LastSuccessfulScanAt *time.Time `json:"last_successful_scan_at"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
	OpenFindings         int        `json:"open_findings"`
	OpenCritical         int        `json:"open_critical"`
	OpenHigh             int        `json:"open_high"`
}

const repoCols = `r.id, r.org_id, r.installation_ref, i.installation_id, r.github_repo_id, r.name, r.full_name, r.default_branch, r.private,
	r.monitoring_enabled, r.removed_at, r.last_scan_status, r.last_scan_at, r.last_successful_scan_at, r.created_at, r.updated_at,
	(SELECT count(*) FROM findings f WHERE f.repository_id = r.id AND f.status = 'open'),
	(SELECT count(*) FROM findings f WHERE f.repository_id = r.id AND f.status = 'open' AND f.severity = 'critical'),
	(SELECT count(*) FROM findings f WHERE f.repository_id = r.id AND f.status = 'open' AND f.severity = 'high')`

const repoFrom = ` FROM repositories r JOIN github_installations i ON i.id = r.installation_ref `

func scanRepo(row interface{ Scan(...any) error }) (*Repository, error) {
	var r Repository
	err := row.Scan(&r.ID, &r.OrgID, &r.InstallationRef, &r.InstallationID, &r.GitHubRepoID, &r.Name, &r.FullName, &r.DefaultBranch, &r.Private,
		&r.MonitoringEnabled, &r.RemovedAt, &r.LastScanStatus, &r.LastScanAt, &r.LastSuccessfulScanAt, &r.CreatedAt, &r.UpdatedAt,
		&r.OpenFindings, &r.OpenCritical, &r.OpenHigh)
	if err != nil {
		return nil, notFound(err)
	}
	return &r, nil
}

// RepoInfo is what GitHub reports about a repository.
type RepoInfo struct {
	GitHubRepoID  int64
	Name          string
	FullName      string
	DefaultBranch string
	Private       bool
}

// UpsertRepository records a repository for an organization's
// installation. The GitHub repository ID is the identity, so a rename
// updates the existing row.
func (s *Store) UpsertRepository(ctx context.Context, orgID, installationRef string, info RepoInfo) error {
	_, err := s.db.Exec(ctx, `
		INSERT INTO repositories (org_id, installation_ref, github_repo_id, name, full_name, default_branch, private)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (org_id, github_repo_id) DO UPDATE SET
		  installation_ref = EXCLUDED.installation_ref, name = EXCLUDED.name, full_name = EXCLUDED.full_name,
		  default_branch = EXCLUDED.default_branch, private = EXCLUDED.private, removed_at = NULL, updated_at = now()`,
		orgID, installationRef, info.GitHubRepoID, info.Name, info.FullName, info.DefaultBranch, info.Private)
	return err
}

// MarkRepositoriesRemovedExcept marks an installation's repositories that
// are not in keep (GitHub repository IDs) as removed, after a full sync.
func (s *Store) MarkRepositoriesRemovedExcept(ctx context.Context, orgID, installationRef string, keep []int64) ([]string, error) {
	rows, err := s.db.Query(ctx, `UPDATE repositories SET removed_at = now(), monitoring_enabled = false, updated_at = now()
		WHERE org_id = $1 AND installation_ref = $2 AND removed_at IS NULL AND NOT (github_repo_id = ANY($3))
		RETURNING full_name`, orgID, installationRef, keep)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		names = append(names, n)
	}
	return names, rows.Err()
}

// MarkRepositoryRemoved marks repositories with this GitHub ID removed in
// whichever organization holds them, and returns those organizations.
func (s *Store) MarkRepositoryRemoved(ctx context.Context, githubRepoID int64) ([]string, error) {
	rows, err := s.db.Query(ctx, `UPDATE repositories SET removed_at = now(), monitoring_enabled = false, updated_at = now()
		WHERE github_repo_id = $1 AND removed_at IS NULL RETURNING org_id`, githubRepoID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var orgs []string
	for rows.Next() {
		var o string
		if err := rows.Scan(&o); err != nil {
			return nil, err
		}
		orgs = append(orgs, o)
	}
	return orgs, rows.Err()
}

// MarkInstallationRepoRemoved marks one repository of an installation as
// removed (the user deselected it on GitHub).
func (s *Store) MarkInstallationRepoRemoved(ctx context.Context, orgID, installationRef string, githubRepoID int64) (string, error) {
	var name string
	err := s.db.QueryRow(ctx, `UPDATE repositories SET removed_at = now(), monitoring_enabled = false, updated_at = now()
		WHERE org_id = $1 AND installation_ref = $2 AND github_repo_id = $3 AND removed_at IS NULL RETURNING full_name`,
		orgID, installationRef, githubRepoID).Scan(&name)
	return name, notFound(err)
}

// RenameRepository applies a rename or default-branch change reported by
// GitHub to every organization tracking the repository.
func (s *Store) RenameRepository(ctx context.Context, githubRepoID int64, name, fullName, defaultBranch string, private bool) error {
	_, err := s.db.Exec(ctx, `UPDATE repositories SET name = $2, full_name = $3, default_branch = $4, private = $5, updated_at = now()
		WHERE github_repo_id = $1`, githubRepoID, name, fullName, defaultBranch, private)
	return err
}

// RepoFilter filters ListRepositories.
type RepoFilter struct {
	Query          string
	Monitored      *bool
	IncludeRemoved bool
	Page           Page
}

// ListRepositories lists an organization's repositories.
func (s *Store) ListRepositories(ctx context.Context, orgID string, f RepoFilter) ([]Repository, int, error) {
	where := ` WHERE r.org_id = $1 AND ($2 = '' OR r.full_name ILIKE '%' || $2 || '%') AND ($3::boolean IS NULL OR r.monitoring_enabled = $3)
		AND ($4 OR r.removed_at IS NULL)`
	q := escapeLike(f.Query)
	var total int
	if err := s.db.QueryRow(ctx, `SELECT count(*)`+repoFrom+where, orgID, q, f.Monitored, f.IncludeRemoved).Scan(&total); err != nil {
		return nil, 0, err
	}
	p := f.Page.clamp()
	rows, err := s.db.Query(ctx, `SELECT `+repoCols+repoFrom+where+` ORDER BY r.monitoring_enabled DESC, lower(r.full_name) LIMIT $5 OFFSET $6`,
		orgID, q, f.Monitored, f.IncludeRemoved, p.Limit, p.Offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Repository{}
	for rows.Next() {
		r, err := scanRepo(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *r)
	}
	return out, total, rows.Err()
}

// GetRepository returns one of an organization's repositories.
func (s *Store) GetRepository(ctx context.Context, orgID, id string) (*Repository, error) {
	return scanRepo(s.db.QueryRow(ctx, `SELECT `+repoCols+repoFrom+` WHERE r.org_id = $1 AND r.id = $2`, orgID, id))
}

// RepositoriesByGitHubID returns the monitored repositories with this
// GitHub ID under this installation (push events).
func (s *Store) RepositoriesByGitHubID(ctx context.Context, installationID, githubRepoID int64) ([]Repository, error) {
	rows, err := s.db.Query(ctx, `SELECT `+repoCols+repoFrom+` WHERE i.installation_id = $1 AND r.github_repo_id = $2 AND r.removed_at IS NULL`, installationID, githubRepoID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Repository
	for rows.Next() {
		r, err := scanRepo(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

// SetMonitoring enables or disables monitoring of a repository.
func (s *Store) SetMonitoring(ctx context.Context, orgID, id string, enabled bool) error {
	tag, err := s.db.Exec(ctx, `UPDATE repositories SET monitoring_enabled = $3, updated_at = now() WHERE org_id = $1 AND id = $2 AND removed_at IS NULL`, orgID, id, enabled)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// CountMonitored counts monitored repositories (for plan limits),
// locking them so concurrent enables cannot both pass the limit check.
func (s *Store) CountMonitored(ctx context.Context, orgID string) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM (SELECT 1 FROM repositories WHERE org_id = $1 AND monitoring_enabled AND removed_at IS NULL FOR UPDATE) t`, orgID).Scan(&n)
	return n, err
}

// LockOrganization serializes limit checks for one organization within a
// transaction.
func (s *Store) LockOrganization(ctx context.Context, orgID string) error {
	_, err := s.db.Exec(ctx, `SELECT 1 FROM organizations WHERE id = $1 FOR UPDATE`, orgID)
	return err
}

func escapeLike(s string) string {
	if rs := []rune(s); len(rs) > 100 {
		s = string(rs[:100])
	}
	r := make([]rune, 0, len(s))
	for _, c := range s {
		if c == '%' || c == '_' || c == '\\' {
			r = append(r, '\\')
		}
		r = append(r, c)
	}
	return string(r)
}
