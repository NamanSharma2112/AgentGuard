package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/NamanSharma2112/AgentGuard/internal/cloud/authz"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/github"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/notifications"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/secretbox"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/store"
)

type installState struct {
	OrgID  string `json:"o"`
	UserID string `json:"u"`
	Nonce  string `json:"n"`
}

// POST /api/v1/orgs/{org}/github/install: returns the GitHub URL that
// installs the App, with a state value bound to this org and user.
func (s *Server) handleInstallURL(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	if !s.GitHub.Configured() {
		return github.ErrNotConfigured
	}
	state, err := s.Box.SealToken("install", installState{OrgID: o.Org.ID, UserID: o.User.ID, Nonce: secretbox.RandomToken(12)}, time.Hour)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"url": s.GitHub.InstallURL(state)})
	return nil
}

// GET /api/v1/github/setup: GitHub's "Setup URL" after installation.
// The installation is linked only if (1) the state was issued to this
// signed-in user for an organization where they may manage integrations,
// and (2) GitHub confirms, with the user's own token, that the user can
// access the installation. Query parameters alone prove nothing: anyone
// can craft ?installation_id=.
func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	back := func(slug, query string) error {
		dest := s.Cfg.PublicURL + "/orgs"
		if slug != "" {
			dest = s.Cfg.PublicURL + "/orgs/" + url.PathEscape(slug) + "/repositories"
		}
		http.Redirect(w, r, dest+"?"+query, http.StatusFound)
		return nil
	}
	a, err := s.loadAuth(r)
	if err != nil {
		http.Redirect(w, r, s.Cfg.PublicURL+"/login?error=signin_required", http.StatusFound)
		return nil
	}
	var st installState
	if err := s.Box.OpenToken("install", q.Get("state"), &st); err != nil || st.UserID != a.User.ID {
		return back("", "github_error=invalid_state")
	}
	org, err := s.Store.GetOrganization(r.Context(), st.OrgID)
	if err != nil {
		return back("", "github_error=invalid_state")
	}
	role, err := s.Store.MemberRole(r.Context(), org.ID, a.User.ID)
	if err != nil || !authz.Allowed(authz.Role(role), authz.ManageIntegrations) {
		return back("", "github_error=forbidden")
	}
	if q.Get("setup_action") == "request" {
		return back(org.Slug, "github_notice=requested")
	}
	installationID, err := strconv.ParseInt(q.Get("installation_id"), 10, 64)
	if err != nil || installationID <= 0 {
		return back(org.Slug, "github_error=missing_installation")
	}
	token, err := s.sessionGitHubToken(a)
	if err != nil {
		return back(org.Slug, "github_error=reauth_required")
	}
	ok, err := s.GitHub.UserCanAccessInstallation(r.Context(), token, installationID)
	if err != nil {
		s.Log.Warn("installation access check failed", "request_id", requestID(r), "error", err)
		return back(org.Slug, "github_error=github_unavailable")
	}
	if !ok {
		return back(org.Slug, "github_error=not_your_installation")
	}
	info, err := s.GitHub.GetInstallation(r.Context(), installationID)
	if err != nil {
		s.Log.Warn("get installation failed", "request_id", requestID(r), "error", err)
		return back(org.Slug, "github_error=github_unavailable")
	}
	inst, err := s.Store.ClaimInstallation(r.Context(), org.ID, *info)
	if errors.Is(err, store.ErrConflict) {
		return back(org.Slug, "github_error=installation_in_use")
	}
	if err != nil {
		return err
	}
	o := &OrgCtx{Auth: a, Org: org, Role: authz.Role(role)}
	_ = s.audit(r.Context(), s.Store, o, "github.installation_connected", "installation", inst.ID,
		map[string]any{"installation_id": installationID, "account": info.AccountLogin})
	if _, err := s.syncInstallation(r.Context(), org, inst); err != nil {
		s.Log.Warn("repository sync failed", "request_id", requestID(r), "error", err)
		return back(org.Slug, "github_error=sync_failed")
	}
	return back(org.Slug, "github_connected=1")
}

// syncInstallation refreshes the repositories an installation can access.
func (s *Server) syncInstallation(ctx context.Context, org *store.Organization, inst *store.Installation) (int, error) {
	repos, err := s.GitHub.ListInstallationRepos(ctx, inst.InstallationID)
	if err != nil {
		return 0, err
	}
	keep := make([]int64, 0, len(repos))
	err = s.Store.InTx(ctx, func(tx *store.Store) error {
		for _, ri := range repos {
			if err := tx.UpsertRepository(ctx, org.ID, inst.ID, ri); err != nil {
				return err
			}
			keep = append(keep, ri.GitHubRepoID)
		}
		removed, err := tx.MarkRepositoriesRemovedExcept(ctx, org.ID, inst.ID, keep)
		if err != nil {
			return err
		}
		for _, name := range removed {
			if err := tx.AppendAudit(ctx, org.ID, nil, "github", "repository.removed", "repository", name, map[string]any{"reason": "no longer accessible"}); err != nil {
				return err
			}
		}
		return nil
	})
	return len(repos), err
}

// GET /api/v1/orgs/{org}/installations
func (s *Server) handleListInstallations(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	items, err := s.Store.ListInstallations(r.Context(), o.Org.ID)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "github_configured": s.GitHub.Configured(), "app_slug": s.GitHub.AppSlug()})
	return nil
}

// POST /api/v1/orgs/{org}/installations/{id}/sync
func (s *Server) handleSyncInstallation(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	inst, err := s.Store.GetInstallation(r.Context(), o.Org.ID, id)
	if err != nil {
		return err
	}
	if inst.RemovedAt != nil {
		return errNotFound
	}
	n, err := s.syncInstallation(r.Context(), o.Org, inst)
	if err != nil {
		if errors.Is(err, github.ErrNotFound) {
			return errorf(http.StatusConflict, "installation_gone", "GitHub no longer recognizes this installation. Reconnect GitHub.")
		}
		var rl *github.RateLimitError
		if errors.As(err, &rl) {
			return errorf(http.StatusServiceUnavailable, "github_rate_limited", "%s", rl.Error())
		}
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"repositories": n})
	return nil
}

// DELETE /api/v1/orgs/{org}/installations/{id}: stop using an
// installation. Uninstalling the App on GitHub is the user's step.
func (s *Server) handleDisconnectInstallation(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	inst, err := s.Store.GetInstallation(r.Context(), o.Org.ID, id)
	if err != nil {
		return err
	}
	err = s.Store.InTx(r.Context(), func(tx *store.Store) error {
		if err := tx.DisconnectInstallation(r.Context(), o.Org.ID, id); err != nil {
			return err
		}
		return s.audit(r.Context(), tx, o, "github.installation_removed", "installation", id, map[string]any{"account": inst.AccountLogin})
	})
	if err != nil {
		return err
	}
	s.GitHub.ForgetInstallation(inst.InstallationID)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// POST /api/v1/webhooks/github
func (s *Server) handleGitHubWebhook(w http.ResponseWriter, r *http.Request) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, 25<<20+1))
	if err != nil {
		return err
	}
	if len(body) > 25<<20 {
		return errorf(http.StatusRequestEntityTooLarge, "too_large", "Payload too large.")
	}
	if !s.GitHub.Configured() {
		return github.ErrNotConfigured
	}
	if !github.VerifySignature(s.Cfg.GitHub.WebhookSecret, body, r.Header.Get("X-Hub-Signature-256")) {
		return errorf(http.StatusUnauthorized, "invalid_signature", "Invalid signature.")
	}
	delivery := r.Header.Get("X-GitHub-Delivery")
	event := r.Header.Get("X-GitHub-Event")
	if delivery == "" || len(delivery) > 100 || event == "" {
		return errorf(http.StatusBadRequest, "invalid_delivery", "Missing delivery headers.")
	}
	fresh, err := s.Store.RecordWebhookDelivery(r.Context(), "github", delivery, event)
	if err != nil {
		return err
	}
	if !fresh {
		writeJSON(w, http.StatusOK, map[string]any{"status": "duplicate"})
		return nil
	}
	if err := s.processGitHubEvent(r.Context(), event, body); err != nil {
		// Let a redelivery be processed.
		_ = s.Store.ForgetWebhookDelivery(r.Context(), "github", delivery)
		s.Log.Error("webhook processing failed", "request_id", requestID(r), "event", event, "error", err)
		return errorf(http.StatusInternalServerError, "processing_failed", "The event could not be processed; redeliver it later.")
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "processed"})
	return nil
}

func (s *Server) processGitHubEvent(ctx context.Context, event string, body []byte) error {
	switch event {
	case "ping":
		return nil
	case "installation":
		var ev github.InstallationEvent
		if err := json.Unmarshal(body, &ev); err != nil {
			return nil // malformed payloads are acknowledged and ignored
		}
		info := ev.Info()
		switch ev.Action {
		case "created", "new_permissions_accepted", "unsuspend", "suspend":
			_, err := s.Store.UpsertInstallation(ctx, info.Info)
			if err != nil {
				return err
			}
			return s.Store.SetInstallationSuspended(ctx, info.Info.InstallationID, ev.Action == "suspend")
		case "deleted":
			orgID, err := s.Store.MarkInstallationRemoved(ctx, info.Info.InstallationID)
			if errors.Is(err, store.ErrNotFound) {
				return nil
			}
			if err != nil {
				return err
			}
			s.GitHub.ForgetInstallation(info.Info.InstallationID)
			if orgID != nil {
				org, err := s.Store.GetOrganization(ctx, *orgID)
				if err != nil {
					return err
				}
				_ = s.Store.AppendAudit(ctx, org.ID, nil, "github", "github.installation_removed", "installation", strconv.FormatInt(info.Info.InstallationID, 10),
					map[string]any{"account": info.Info.AccountLogin, "reason": "uninstalled on GitHub"})
				return s.Store.EnqueueNotification(ctx, org.ID, notifications.KindRepositoryDisconnected, map[string]any{
					"org_slug": org.Slug, "repository": "all repositories of " + info.Info.AccountLogin,
				}, "")
			}
		}
		return nil
	case "installation_repositories":
		var ev github.InstallationReposEvent
		if err := json.Unmarshal(body, &ev); err != nil {
			return nil
		}
		inst, err := s.Store.InstallationByGitHubID(ctx, ev.Installation.ID)
		if errors.Is(err, store.ErrNotFound) || (err == nil && (inst.OrgID == nil || inst.RemovedAt != nil)) {
			return nil // not linked to an organization yet
		}
		if err != nil {
			return err
		}
		org, err := s.Store.GetOrganization(ctx, *inst.OrgID)
		if err != nil {
			return err
		}
		for _, ri := range github.RepoInfos(ev.RepositoriesAdded) {
			if err := s.Store.UpsertRepository(ctx, org.ID, inst.ID, ri); err != nil {
				return err
			}
		}
		for _, ri := range github.RepoInfos(ev.RepositoriesRemoved) {
			name, err := s.Store.MarkInstallationRepoRemoved(ctx, org.ID, inst.ID, ri.GitHubRepoID)
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			_ = s.Store.AppendAudit(ctx, org.ID, nil, "github", "repository.removed", "repository", name, map[string]any{"reason": "removed from the installation"})
			if err := s.Store.EnqueueNotification(ctx, org.ID, notifications.KindRepositoryDisconnected, map[string]any{"org_slug": org.Slug, "repository": name}, ""); err != nil {
				return err
			}
		}
		return nil
	case "repository":
		var ev github.RepositoryEvent
		if err := json.Unmarshal(body, &ev); err != nil {
			return nil
		}
		ri, ok := ev.RepoInfo()
		if !ok {
			return nil
		}
		switch ev.Action {
		case "deleted":
			_, err := s.Store.MarkRepositoryRemoved(ctx, ri.GitHubRepoID)
			return err
		case "renamed", "edited", "privatized", "publicized", "transferred":
			return s.Store.RenameRepository(ctx, ri.GitHubRepoID, ri.Name, ri.FullName, ri.DefaultBranch, ri.Private)
		}
		return nil
	case "push":
		var ev github.PushEvent
		if err := json.Unmarshal(body, &ev); err != nil {
			return nil
		}
		ri, ok := ev.RepoInfo()
		if !ok || ev.Deleted || !github.ValidSHA(ev.After) || ev.Ref != "refs/heads/"+ri.DefaultBranch {
			return nil // only pushes to the default branch are scanned
		}
		repos, err := s.Store.RepositoriesByGitHubID(ctx, ev.Installation.ID, ri.GitHubRepoID)
		if err != nil {
			return err
		}
		for i := range repos {
			repo := &repos[i]
			if !repo.MonitoringEnabled {
				continue
			}
			org, err := s.Store.GetOrganization(ctx, repo.OrgID)
			if err != nil {
				return err
			}
			if _, err := s.Scans.Enqueue(ctx, org, repo, "push", ev.After, nil); err != nil && !errors.Is(err, store.ErrScanActive) {
				// Plan limits and features are expected refusals.
				s.Log.Info("push scan not queued", "repository_id", repo.ID, "reason", strings.SplitN(err.Error(), ".", 2)[0])
			}
		}
		return nil
	}
	return nil
}
