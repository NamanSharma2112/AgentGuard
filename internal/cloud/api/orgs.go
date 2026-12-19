package api

import (
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/NamanSharma2112/AgentGuard/internal/cloud/authz"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/store"
)

var slugPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$`)

var reservedSlugs = map[string]bool{"new": true, "api": true, "login": true, "settings": true, "admin": true, "invitations": true}

func validName(name string) (string, *Error) {
	name = strings.TrimSpace(name)
	if name == "" || utf8.RuneCountInString(name) > 100 {
		return "", invalid("name", "The name must be 1 to 100 characters.")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return "", invalid("name", "The name cannot contain control characters.")
		}
	}
	return name, nil
}

// GET /api/v1/orgs
func (s *Server) handleListOrgs(w http.ResponseWriter, r *http.Request, a *Auth) error {
	orgs, err := s.Store.ListOrganizationsForUser(r.Context(), a.User.ID)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": orgs})
	return nil
}

// POST /api/v1/orgs
func (s *Server) handleCreateOrg(w http.ResponseWriter, r *http.Request, a *Auth) error {
	var body struct {
		Name string `json:"name"`
		Slug string `json:"slug"`
	}
	if err := decode(r, &body); err != nil {
		return err
	}
	name, verr := validName(body.Name)
	if verr != nil {
		return verr
	}
	slug := strings.ToLower(strings.TrimSpace(body.Slug))
	if !slugPattern.MatchString(slug) || reservedSlugs[slug] {
		return invalid("slug", "The URL name must be 1 to 40 lowercase letters, digits or hyphens, not starting or ending with a hyphen.")
	}
	existing, err := s.Store.ListOrganizationsForUser(r.Context(), a.User.ID)
	if err != nil {
		return err
	}
	if len(existing) >= 20 {
		return invalid("name", "You can belong to at most 20 organizations.")
	}
	org, err := s.Store.CreateOrganization(r.Context(), name, slug, a.User.ID)
	if err != nil {
		if err == store.ErrConflict {
			return &Error{Status: http.StatusConflict, Code: "slug_taken", Message: "That URL name is already taken.", Details: map[string]any{"field": "slug"}}
		}
		return err
	}
	_ = s.Store.AppendAudit(r.Context(), org.ID, &a.User.ID, a.User.Login, "org.created", "organization", org.ID, map[string]any{"name": org.Name, "slug": org.Slug})
	writeJSON(w, http.StatusCreated, org)
	return nil
}

// GET /api/v1/orgs/{org}
func (s *Server) handleGetOrg(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	plan, sub, err := s.Entitlements.Current(r.Context(), o.Org.ID)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"organization": o.Org,
		"role":         o.Role,
		"permissions":  authz.Permissions(o.Role),
		"plan":         plan,
		"subscription": sub,
	})
	return nil
}

// PATCH /api/v1/orgs/{org}
func (s *Server) handleUpdateOrg(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	var body struct {
		Name string `json:"name"`
	}
	if err := decode(r, &body); err != nil {
		return err
	}
	name, verr := validName(body.Name)
	if verr != nil {
		return verr
	}
	err := s.Store.InTx(r.Context(), func(tx *store.Store) error {
		if err := tx.UpdateOrganizationName(r.Context(), o.Org.ID, name); err != nil {
			return err
		}
		return s.audit(r.Context(), tx, o, "org.updated", "organization", o.Org.ID, map[string]any{"name": name, "previous_name": o.Org.Name})
	})
	if err != nil {
		return err
	}
	o.Org.Name = name
	writeJSON(w, http.StatusOK, o.Org)
	return nil
}

// DELETE /api/v1/orgs/{org}: permanently delete the organization and all
// of its data. The body must repeat the slug as confirmation.
func (s *Server) handleDeleteOrg(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	var body struct {
		ConfirmSlug string `json:"confirm_slug"`
	}
	if err := decode(r, &body); err != nil {
		return err
	}
	if body.ConfirmSlug != o.Org.Slug {
		return invalid("confirm_slug", "Type the organization's URL name to confirm deletion.")
	}
	if err := s.Store.DeleteOrganization(r.Context(), o.Org.ID); err != nil {
		return err
	}
	s.Log.Info("organization deleted", "org_id", o.Org.ID, "actor_id", o.User.ID)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// GET /api/v1/orgs/{org}/overview
func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	ctx := r.Context()
	ov, err := s.Store.GetOverview(ctx, o.Org.ID)
	if err != nil {
		return err
	}
	recent, _, err := s.Store.ListScans(ctx, o.Org.ID, store.ScanFilter{Page: store.Page{Limit: 8}})
	if err != nil {
		return err
	}
	activity := []store.AuditEntry{}
	if ok, _ := s.Entitlements.Has(ctx, o.Org.ID, "audit_log"); ok && authz.Allowed(o.Role, authz.ViewAudit) {
		activity, err = s.Store.RecentActivity(ctx, o.Org.ID, 8)
		if err != nil {
			return err
		}
	}
	trend, err := s.Store.Trend(ctx, o.Org.ID, "", 30)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"stats": ov, "recent_scans": recent, "recent_activity": activity, "trend": trend})
	return nil
}

// ---- team ----

// GET /api/v1/orgs/{org}/members
func (s *Server) handleListMembers(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	members, err := s.Store.ListMembers(r.Context(), o.Org.ID)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": members})
	return nil
}

// PATCH /api/v1/orgs/{org}/members/{user}
func (s *Server) handleSetRole(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	target, err := pathID(r, "user")
	if err != nil {
		return err
	}
	var body struct {
		Role string `json:"role"`
	}
	if err := decode(r, &body); err != nil {
		return err
	}
	newRole, err := authz.ParseRole(body.Role)
	if err != nil {
		return invalid("role", "%s", err.Error())
	}
	return s.Store.InTx(r.Context(), func(tx *store.Store) error {
		cur, err := tx.MemberRole(r.Context(), o.Org.ID, target)
		if err != nil {
			return err
		}
		curRole := authz.Role(cur)
		if !authz.CanAssign(o.Role, newRole) || !authz.CanAssign(o.Role, curRole) {
			return errForbidden
		}
		if curRole == authz.RoleOwner && newRole != authz.RoleOwner {
			n, err := tx.CountOwners(r.Context(), o.Org.ID)
			if err != nil {
				return err
			}
			if n <= 1 {
				return errorf(http.StatusConflict, "last_owner", "An organization needs at least one owner. Make someone else an owner first.")
			}
		}
		if err := tx.SetMemberRole(r.Context(), o.Org.ID, target, string(newRole)); err != nil {
			return err
		}
		if err := s.audit(r.Context(), tx, o, "member.role_changed", "user", target, map[string]any{"from": cur, "to": newRole}); err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, map[string]any{"user_id": target, "role": newRole})
		return nil
	})
}

// DELETE /api/v1/orgs/{org}/members/{user}. Members may remove
// themselves (leave); otherwise this needs members:manage.
func (s *Server) handleRemoveMember(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	target, err := pathID(r, "user")
	if err != nil {
		return err
	}
	self := target == o.User.ID
	if !self && !authz.Allowed(o.Role, authz.ManageMembers) {
		return errForbidden
	}
	return s.Store.InTx(r.Context(), func(tx *store.Store) error {
		cur, err := tx.MemberRole(r.Context(), o.Org.ID, target)
		if err != nil {
			return err
		}
		if !self && !authz.CanAssign(o.Role, authz.Role(cur)) {
			return errForbidden
		}
		if cur == string(authz.RoleOwner) {
			n, err := tx.CountOwners(r.Context(), o.Org.ID)
			if err != nil {
				return err
			}
			if n <= 1 {
				return errorf(http.StatusConflict, "last_owner", "An organization needs at least one owner. Make someone else an owner first, or delete the organization.")
			}
		}
		if err := tx.RemoveMember(r.Context(), o.Org.ID, target); err != nil {
			return err
		}
		if err := s.audit(r.Context(), tx, o, "member.removed", "user", target, map[string]any{"role": cur, "self": self}); err != nil {
			return err
		}
		w.WriteHeader(http.StatusNoContent)
		return nil
	})
}

var loginPattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$`)

// POST /api/v1/orgs/{org}/invitations
func (s *Server) handleInvite(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	var body struct {
		GitHubLogin string `json:"github_login"`
		Role        string `json:"role"`
	}
	if err := decode(r, &body); err != nil {
		return err
	}
	login := strings.TrimPrefix(strings.TrimSpace(body.GitHubLogin), "@")
	if !loginPattern.MatchString(login) {
		return invalid("github_login", "Enter a GitHub username.")
	}
	role, err := authz.ParseRole(body.Role)
	if err != nil || role == authz.RoleOwner {
		return invalid("role", "Invite as admin, member or viewer; promote to owner after they join.")
	}
	if !authz.CanAssign(o.Role, role) {
		return errForbidden
	}
	members, err := s.Store.ListMembers(r.Context(), o.Org.ID)
	if err != nil {
		return err
	}
	for _, m := range members {
		if strings.EqualFold(m.Login, login) {
			return &Error{Status: http.StatusConflict, Code: "already_member", Message: "That user is already a member.", Details: map[string]any{"field": "github_login"}}
		}
	}
	var inv *store.Invitation
	err = s.Store.InTx(r.Context(), func(tx *store.Store) error {
		if err := tx.LockOrganization(r.Context(), o.Org.ID); err != nil {
			return err
		}
		pending, err := tx.ListInvitations(r.Context(), o.Org.ID)
		if err != nil {
			return err
		}
		if err := s.Entitlements.CheckMembers(r.Context(), tx, o.Org.ID, len(pending)); err != nil {
			return err
		}
		inv, err = tx.CreateInvitation(r.Context(), o.Org.ID, login, string(role), o.User.ID, 14*24*time.Hour)
		if err != nil {
			return err
		}
		return s.audit(r.Context(), tx, o, "member.invited", "invitation", inv.ID, map[string]any{"github_login": login, "role": role})
	})
	if err == store.ErrConflict {
		return &Error{Status: http.StatusConflict, Code: "already_invited", Message: "That user already has a pending invitation.", Details: map[string]any{"field": "github_login"}}
	}
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, inv)
	return nil
}

// GET /api/v1/orgs/{org}/invitations
func (s *Server) handleListInvites(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	invs, err := s.Store.ListInvitations(r.Context(), o.Org.ID)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": invs})
	return nil
}

// DELETE /api/v1/orgs/{org}/invitations/{id}
func (s *Server) handleRevokeInvite(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	return s.Store.InTx(r.Context(), func(tx *store.Store) error {
		if err := tx.RevokeInvitation(r.Context(), o.Org.ID, id); err != nil {
			return err
		}
		if err := s.audit(r.Context(), tx, o, "invitation.revoked", "invitation", id, nil); err != nil {
			return err
		}
		w.WriteHeader(http.StatusNoContent)
		return nil
	})
}

// GET /api/v1/invitations: invitations for the signed-in user.
func (s *Server) handleMyInvites(w http.ResponseWriter, r *http.Request, a *Auth) error {
	invs, err := s.Store.InvitationsForLogin(r.Context(), a.User.Login)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": invs})
	return nil
}

// POST /api/v1/invitations/{id}/accept and /decline
func (s *Server) handleRespondInvite(accept bool) func(w http.ResponseWriter, r *http.Request, a *Auth) error {
	return func(w http.ResponseWriter, r *http.Request, a *Auth) error {
		id, err := pathID(r, "id")
		if err != nil {
			return err
		}
		inv, err := s.Store.RespondToInvitation(r.Context(), id, a.User.Login, a.User.ID, accept)
		if err != nil {
			return err
		}
		action := "invitation.declined"
		if accept {
			action = "invitation.accepted"
		}
		_ = s.Store.AppendAudit(r.Context(), inv.OrgID, &a.User.ID, a.User.Login, action, "invitation", inv.ID, map[string]any{"role": inv.Role})
		writeJSON(w, http.StatusOK, inv)
		return nil
	}
}
