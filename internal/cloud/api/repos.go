package api

import (
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/NamanSharma2112/AgentGuard/internal/cloud/authz"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/policies"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/store"
)

// GET /api/v1/orgs/{org}/repositories?q=&monitored=true|false
func (s *Server) handleListRepos(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	f := store.RepoFilter{Query: r.URL.Query().Get("q"), Page: page(r)}
	switch r.URL.Query().Get("monitored") {
	case "true":
		t := true
		f.Monitored = &t
	case "false":
		v := false
		f.Monitored = &v
	}
	repos, total, err := s.Store.ListRepositories(r.Context(), o.Org.ID, f)
	if err != nil {
		return err
	}
	list(w, repos, total, f.Page)
	return nil
}

// GET /api/v1/orgs/{org}/repositories/{id}
func (s *Server) handleGetRepo(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	repo, err := s.Store.GetRepository(r.Context(), o.Org.ID, id)
	if err != nil {
		return err
	}
	trend, err := s.Store.Trend(r.Context(), o.Org.ID, id, 30)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"repository": repo, "trend": trend})
	return nil
}

// PATCH /api/v1/orgs/{org}/repositories/{id} {"monitoring_enabled": bool}
func (s *Server) handleUpdateRepo(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var body struct {
		MonitoringEnabled *bool `json:"monitoring_enabled"`
	}
	if err := decode(r, &body); err != nil {
		return err
	}
	if body.MonitoringEnabled == nil {
		return invalid("monitoring_enabled", "monitoring_enabled is required.")
	}
	enable := *body.MonitoringEnabled
	err = s.Store.InTx(r.Context(), func(tx *store.Store) error {
		if err := tx.LockOrganization(r.Context(), o.Org.ID); err != nil {
			return err
		}
		repo, err := tx.GetRepository(r.Context(), o.Org.ID, id)
		if err != nil {
			return err
		}
		if repo.RemovedAt != nil {
			return errorf(http.StatusConflict, "repository_removed", "AgentGuard no longer has access to this repository.")
		}
		if enable && !repo.MonitoringEnabled {
			if err := s.Entitlements.CheckRepositories(r.Context(), tx, o.Org.ID); err != nil {
				return err
			}
		}
		if err := tx.SetMonitoring(r.Context(), o.Org.ID, id, enable); err != nil {
			return err
		}
		action := "repository.monitoring_disabled"
		if enable {
			action = "repository.monitoring_enabled"
		}
		return s.audit(r.Context(), tx, o, action, "repository", id, map[string]any{"repository": repo.FullName})
	})
	if err != nil {
		return err
	}
	repo, err := s.Store.GetRepository(r.Context(), o.Org.ID, id)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, repo)
	return nil
}

// POST /api/v1/orgs/{org}/repositories/{id}/scans and POST
// /api/v1/orgs/{org}/scans {"repository_id"}: queue a manual scan.
func (s *Server) handleTriggerScan(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	id := r.PathValue("id")
	if id == "" {
		var body struct {
			RepositoryID string `json:"repository_id"`
		}
		if err := decode(r, &body); err != nil {
			return err
		}
		id = body.RepositoryID
	}
	if !uuidLike(id) {
		return errNotFound
	}
	repo, err := s.Store.GetRepository(r.Context(), o.Org.ID, strings.ToLower(id))
	if err != nil {
		return err
	}
	scan, err := s.Scans.Enqueue(r.Context(), o.Org, repo, "manual", "", o.actorID())
	if errors.Is(err, store.ErrScanActive) {
		writeJSON(w, http.StatusOK, map[string]any{"scan": scan, "already_active": true})
		return nil
	}
	if err != nil {
		return err
	}
	_ = s.audit(r.Context(), s.Store, o, "scan.triggered", "scan", scan.ID, map[string]any{"repository": repo.FullName})
	writeJSON(w, http.StatusAccepted, map[string]any{"scan": scan, "already_active": false})
	return nil
}

var scanStatuses = []string{"queued", "running", "completed", "failed", "cancelled"}

// GET /api/v1/orgs/{org}/scans?repository_id=&status=
func (s *Server) handleListScans(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	f := store.ScanFilter{RepositoryID: r.URL.Query().Get("repository_id"), Status: r.URL.Query().Get("status"), Page: page(r)}
	if f.RepositoryID != "" && !uuidLike(f.RepositoryID) {
		return invalid("repository_id", "Invalid repository ID.")
	}
	if f.Status != "" {
		if _, err := csv(r, "status", scanStatuses...); err != nil {
			return err
		}
	}
	items, total, err := s.Store.ListScans(r.Context(), o.Org.ID, f)
	if err != nil {
		return err
	}
	list(w, items, total, f.Page)
	return nil
}

// GET /api/v1/orgs/{org}/scans/{id}
func (s *Server) handleGetScan(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	scan, err := s.Store.GetScan(r.Context(), o.Org.ID, id)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, scan)
	return nil
}

// POST /api/v1/orgs/{org}/scans/{id}/cancel
func (s *Server) handleCancelScan(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	err = s.Store.CancelScan(r.Context(), o.Org.ID, id)
	if errors.Is(err, store.ErrNotFound) {
		if _, gerr := s.Store.GetScan(r.Context(), o.Org.ID, id); gerr == nil {
			return errorf(http.StatusConflict, "not_cancellable", "Only queued or running scans can be cancelled.")
		}
	}
	if err != nil {
		return err
	}
	_ = s.audit(r.Context(), s.Store, o, "scan.cancelled", "scan", id, nil)
	scan, err := s.Store.GetScan(r.Context(), o.Org.ID, id)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, scan)
	return nil
}

var (
	severities  = []string{"critical", "high", "medium", "low", "info"}
	confidences = []string{"high", "medium", "low"}
	fstatuses   = []string{"open", "resolved", "dismissed", "accepted_risk"}
)

// GET /api/v1/orgs/{org}/findings?q=&severity=&confidence=&status=&repository_id=&rule_id=&scan_id=
func (s *Server) handleListFindings(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	q := r.URL.Query()
	f := store.FindingFilter{Query: q.Get("q"), RepositoryID: q.Get("repository_id"), RuleID: q.Get("rule_id"), ScanID: q.Get("scan_id"), Page: page(r)}
	var err error
	if f.Severities, err = csv(r, "severity", severities...); err != nil {
		return err
	}
	if f.Confidences, err = csv(r, "confidence", confidences...); err != nil {
		return err
	}
	if f.Statuses, err = csv(r, "status", fstatuses...); err != nil {
		return err
	}
	if (f.RepositoryID != "" && !uuidLike(f.RepositoryID)) || (f.ScanID != "" && !uuidLike(f.ScanID)) || len(f.RuleID) > 50 {
		return invalid("filter", "Invalid filter value.")
	}
	items, total, err := s.Store.ListFindings(r.Context(), o.Org.ID, f)
	if err != nil {
		return err
	}
	list(w, items, total, f.Page)
	return nil
}

// GET /api/v1/orgs/{org}/findings/rules
func (s *Server) handleFindingRules(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	items, err := s.Store.FindingRules(r.Context(), o.Org.ID)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
	return nil
}

// GET /api/v1/orgs/{org}/findings/{id}
func (s *Server) handleGetFinding(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	f, err := s.Store.GetFinding(r.Context(), o.Org.ID, id)
	if err != nil {
		return err
	}
	events, err := s.Store.FindingEvents(r.Context(), o.Org.ID, id)
	if err != nil {
		return err
	}
	canTriage, err := s.canTriage(r, o)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"finding": f, "events": events, "can_triage": canTriage})
	return nil
}

// canTriage applies the policy's dismiss_min_role on top of the role.
func (s *Server) canTriage(r *http.Request, o *OrgCtx) (bool, error) {
	if !authz.Allowed(o.Role, authz.TriageFindings) {
		return false, nil
	}
	p, err := s.Store.OrgPolicy(r.Context(), o.Org.ID)
	if err != nil {
		return false, err
	}
	min := authz.RoleMember
	if p.DismissMinRole != nil {
		min = authz.Role(*p.DismissMinRole)
	}
	return o.Role.AtLeast(min), nil
}

// POST /api/v1/orgs/{org}/findings/{id}/status {"status", "reason"}
func (s *Server) handleSetFindingStatus(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var body struct {
		Status string `json:"status"`
		Reason string `json:"reason"`
	}
	if err := decode(r, &body); err != nil {
		return err
	}
	switch body.Status {
	case store.FindingDismissed, store.FindingAcceptedRisk, store.FindingOpen:
	default:
		return invalid("status", "status must be dismissed, accepted_risk or open.")
	}
	reason := strings.TrimSpace(body.Reason)
	if body.Status != store.FindingOpen && reason == "" {
		return invalid("reason", "Explain why, so the decision can be reviewed later.")
	}
	if utf8.RuneCountInString(reason) > 1000 {
		return invalid("reason", "The reason is limited to 1000 characters.")
	}
	ok, err := s.canTriage(r, o)
	if err != nil {
		return err
	}
	if !ok {
		return errorf(http.StatusForbidden, "forbidden", "This organization's policy does not allow your role to change finding status.")
	}
	var f *store.Finding
	err = s.Store.InTx(r.Context(), func(tx *store.Store) error {
		before, err := tx.GetFinding(r.Context(), o.Org.ID, id)
		if err != nil {
			return err
		}
		f, err = tx.SetFindingStatus(r.Context(), o.Org.ID, id, body.Status, reason, o.User.ID)
		if err != nil {
			return err
		}
		action := map[string]string{store.FindingDismissed: "finding.dismissed", store.FindingAcceptedRisk: "finding.accepted_risk", store.FindingOpen: "finding.reopened"}[body.Status]
		return s.audit(r.Context(), tx, o, action, "finding", id, map[string]any{
			"rule_id": f.RuleID, "repository": f.RepositoryName, "file": f.FilePath, "from": before.Status, "reason": reason,
		})
	})
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, f)
	return nil
}

// ---- policies ----

type policyResponse struct {
	Policy      *store.Policy   `json:"policy"`
	Effective   any             `json:"effective"`
	Description []string        `json:"description"`
	KnownRules  []string        `json:"known_rules"`
	CanEdit     bool            `json:"can_edit"`
	PlanAllows  map[string]bool `json:"plan_allows"`
}

func (s *Server) policyResponse(r *http.Request, o *OrgCtx, p *store.Policy, repoPolicy *store.Policy) (*policyResponse, error) {
	orgPolicy := p
	if repoPolicy != nil || p.RepositoryID != nil {
		var err error
		orgPolicy, err = s.Store.OrgPolicy(r.Context(), o.Org.ID)
		if err != nil {
			return nil, err
		}
	}
	eff := policies.Merge(orgPolicy, repoPolicy)
	pol, _ := s.Entitlements.Has(r.Context(), o.Org.ID, "policies")
	cr, _ := s.Entitlements.Has(r.Context(), o.Org.ID, "custom_rules")
	return &policyResponse{
		Policy: p,
		Effective: map[string]any{
			"min_severity": strings.ToLower(eff.MinSeverity.String()), "disabled_rules": eff.DisabledRules,
			"custom_rules_yaml": eff.CustomRulesYAML, "scan_schedule": eff.ScanSchedule, "dismiss_min_role": eff.DismissMinRole,
		},
		Description: eff.Describe(),
		KnownRules:  policies.KnownRuleIDs(),
		CanEdit:     authz.Allowed(o.Role, authz.ManagePolicies) && pol,
		PlanAllows:  map[string]bool{"policies": pol, "custom_rules": cr},
	}, nil
}

// GET /api/v1/orgs/{org}/policy
func (s *Server) handleGetPolicy(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	p, err := s.Store.OrgPolicy(r.Context(), o.Org.ID)
	if err != nil {
		return err
	}
	resp, err := s.policyResponse(r, o, p, nil)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, resp)
	return nil
}

type policyBody struct {
	MinSeverity     *string  `json:"min_severity"`
	DisabledRules   []string `json:"disabled_rules"`
	CustomRulesYAML *string  `json:"custom_rules_yaml"`
	ScanSchedule    *string  `json:"scan_schedule"`
	DismissMinRole  *string  `json:"dismiss_min_role"`
}

func (b policyBody) policy() store.Policy {
	return store.Policy{MinSeverity: b.MinSeverity, DisabledRules: b.DisabledRules, CustomRulesYAML: b.CustomRulesYAML, ScanSchedule: b.ScanSchedule, DismissMinRole: b.DismissMinRole}
}

func (s *Server) validatePolicy(r *http.Request, o *OrgCtx, p store.Policy, override bool) error {
	if err := s.Entitlements.Require(r.Context(), o.Org.ID, "policies"); err != nil {
		return err
	}
	cr, err := s.Entitlements.Has(r.Context(), o.Org.ID, "custom_rules")
	if err != nil {
		return err
	}
	if err := policies.Validate(p, override, cr); err != nil {
		if errors.Is(err, policies.ErrCustomRulesNotInPlan) {
			return &Error{Status: http.StatusPaymentRequired, Code: "plan_feature", Message: err.Error(), Details: map[string]any{"feature": "custom_rules"}}
		}
		return invalid("policy", "%s", err.Error())
	}
	return nil
}

// PUT /api/v1/orgs/{org}/policy
func (s *Server) handlePutPolicy(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	var body policyBody
	if err := decode(r, &body); err != nil {
		return err
	}
	if body.MinSeverity == nil || body.ScanSchedule == nil || body.DismissMinRole == nil {
		return invalid("policy", "min_severity, scan_schedule and dismiss_min_role are required.")
	}
	if body.CustomRulesYAML == nil {
		empty := ""
		body.CustomRulesYAML = &empty
	}
	p := body.policy()
	if err := s.validatePolicy(r, o, p, false); err != nil {
		return err
	}
	if *body.ScanSchedule != "off" {
		if err := s.Entitlements.Require(r.Context(), o.Org.ID, "automatic_scans"); err != nil {
			return err
		}
	}
	var saved *store.Policy
	err := s.Store.InTx(r.Context(), func(tx *store.Store) error {
		before, err := tx.OrgPolicy(r.Context(), o.Org.ID)
		if err != nil {
			return err
		}
		saved, err = tx.SavePolicy(r.Context(), o.Org.ID, nil, p, o.User.ID)
		if err != nil {
			return err
		}
		meta := map[string]any{"min_severity": *p.MinSeverity, "disabled_rules": p.DisabledRules, "scan_schedule": *p.ScanSchedule, "dismiss_min_role": *p.DismissMinRole}
		if err := s.audit(r.Context(), tx, o, "policy.updated", "policy", saved.ID, meta); err != nil {
			return err
		}
		if deref(before.CustomRulesYAML) != deref(p.CustomRulesYAML) {
			rs, _ := policies.ParseCustomRules(deref(p.CustomRulesYAML))
			ids := []string{}
			for _, cr := range rs {
				ids = append(ids, cr.ID)
			}
			return s.audit(r.Context(), tx, o, "policy.custom_rules_changed", "policy", saved.ID, map[string]any{"rule_ids": ids})
		}
		return nil
	})
	if err != nil {
		return err
	}
	resp, err := s.policyResponse(r, o, saved, nil)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, resp)
	return nil
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// POST /api/v1/orgs/{org}/policy/validate {"custom_rules_yaml"}
func (s *Server) handleValidateRules(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	var body struct {
		CustomRulesYAML string `json:"custom_rules_yaml"`
	}
	if err := decode(r, &body); err != nil {
		return err
	}
	rs, err := policies.ParseCustomRules(body.CustomRulesYAML)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"valid": false, "errors": strings.Split(err.Error(), "\n")})
		return nil
	}
	out := []map[string]any{}
	for _, cr := range rs {
		out = append(out, map[string]any{"id": cr.ID, "title": cr.Title, "severity": strings.ToLower(cr.Severity.String()), "confidence": strings.ToLower(cr.Confidence.String())})
	}
	writeJSON(w, http.StatusOK, map[string]any{"valid": true, "rules": out})
	return nil
}

// GET /api/v1/orgs/{org}/repositories/{id}/policy
func (s *Server) handleGetRepoPolicy(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	if _, err := s.Store.GetRepository(r.Context(), o.Org.ID, id); err != nil {
		return err
	}
	orgPolicy, err := s.Store.OrgPolicy(r.Context(), o.Org.ID)
	if err != nil {
		return err
	}
	rp, err := s.Store.RepoPolicy(r.Context(), o.Org.ID, id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	resp, err := s.policyResponse(r, o, orgPolicy, rp)
	if err != nil {
		return err
	}
	resp.Policy = rp
	writeJSON(w, http.StatusOK, resp)
	return nil
}

// PUT /api/v1/orgs/{org}/repositories/{id}/policy: null fields inherit.
func (s *Server) handlePutRepoPolicy(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var body policyBody
	if err := decode(r, &body); err != nil {
		return err
	}
	p := body.policy()
	if err := s.validatePolicy(r, o, p, true); err != nil {
		return err
	}
	repo, err := s.Store.GetRepository(r.Context(), o.Org.ID, id)
	if err != nil {
		return err
	}
	err = s.Store.InTx(r.Context(), func(tx *store.Store) error {
		saved, err := tx.SavePolicy(r.Context(), o.Org.ID, &id, p, o.User.ID)
		if err != nil {
			return err
		}
		return s.audit(r.Context(), tx, o, "policy.repository_override_updated", "policy", saved.ID, map[string]any{"repository": repo.FullName})
	})
	if err != nil {
		return err
	}
	return s.handleGetRepoPolicy(w, r, o)
}

// DELETE /api/v1/orgs/{org}/repositories/{id}/policy
func (s *Server) handleDeleteRepoPolicy(w http.ResponseWriter, r *http.Request, o *OrgCtx) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	err = s.Store.InTx(r.Context(), func(tx *store.Store) error {
		if err := tx.DeleteRepoPolicy(r.Context(), o.Org.ID, id); err != nil {
			return err
		}
		return s.audit(r.Context(), tx, o, "policy.repository_override_removed", "repository", id, nil)
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
