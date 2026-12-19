package api

import (
	"net/http"

	"github.com/NamanSharma2112/AgentGuard/internal/cloud/authz"
)

// Routes lists every route as "METHOD /path", for the OpenAPI contract
// test. Keep it in step with routes().
func (s *Server) Routes() []string {
	mux := http.NewServeMux()
	var out []string
	s.register(func(pattern string, h http.Handler) {
		out = append(out, pattern)
		mux.Handle(pattern, h)
	})
	return out
}

func (s *Server) routes(mux *http.ServeMux) {
	s.register(mux.Handle)
}

func (s *Server) register(handle func(string, http.Handler)) {
	h := func(pattern string, f http.HandlerFunc) { handle(pattern, f) }

	h("GET /healthz", s.public(s.handleHealth))
	h("GET /readyz", s.public(s.handleReady))

	h("GET /api/v1/meta", s.public(s.handleMeta))
	h("GET /api/v1/rules", s.public(s.handleRules))
	h("GET /api/v1/plans", s.public(s.handlePlans))

	// Authentication
	h("GET /api/v1/auth/github/login", s.public(s.handleLogin))
	h("GET /api/v1/auth/github/callback", s.public(s.handleCallback))
	h("POST /api/v1/auth/dev-login", s.public(s.handleDevLogin))
	h("GET /api/v1/auth/session", s.user(s.handleSession))
	h("POST /api/v1/auth/logout", s.user(s.handleLogout))

	// GitHub App
	h("GET /api/v1/github/setup", s.public(s.handleSetup))
	h("POST /api/v1/webhooks/github", s.public(s.handleGitHubWebhook))

	// Billing (provider callbacks)
	h("POST /api/v1/webhooks/billing/{provider}", s.public(s.handleBillingWebhook))
	h("GET /api/v1/billing/mock/checkout", s.public(s.handleMockCheckout))
	h("POST /api/v1/billing/mock/checkout", s.public(s.handleMockCheckout))

	// The signed-in user
	h("GET /api/v1/invitations", s.user(s.handleMyInvites))
	h("POST /api/v1/invitations/{id}/accept", s.user(s.handleRespondInvite(true)))
	h("POST /api/v1/invitations/{id}/decline", s.user(s.handleRespondInvite(false)))
	h("GET /api/v1/orgs", s.user(s.handleListOrgs))
	h("POST /api/v1/orgs", s.user(s.handleCreateOrg))

	// Organizations
	h("GET /api/v1/orgs/{org}", s.org(authz.ViewOrg, s.handleGetOrg))
	h("PATCH /api/v1/orgs/{org}", s.org(authz.UpdateOrg, s.handleUpdateOrg))
	h("DELETE /api/v1/orgs/{org}", s.org(authz.DeleteOrg, s.handleDeleteOrg))
	h("GET /api/v1/orgs/{org}/overview", s.org(authz.ViewOrg, s.handleOverview))

	// Team
	h("GET /api/v1/orgs/{org}/members", s.org(authz.ViewOrg, s.handleListMembers))
	h("PATCH /api/v1/orgs/{org}/members/{user}", s.org(authz.ManageMembers, s.handleSetRole))
	h("DELETE /api/v1/orgs/{org}/members/{user}", s.org(authz.ViewOrg, s.handleRemoveMember))
	h("GET /api/v1/orgs/{org}/invitations", s.org(authz.ViewOrg, s.handleListInvites))
	h("POST /api/v1/orgs/{org}/invitations", s.org(authz.ManageMembers, s.handleInvite))
	h("DELETE /api/v1/orgs/{org}/invitations/{id}", s.org(authz.ManageMembers, s.handleRevokeInvite))

	// GitHub installations
	h("POST /api/v1/orgs/{org}/github/install", s.org(authz.ManageIntegrations, s.handleInstallURL))
	h("GET /api/v1/orgs/{org}/installations", s.org(authz.ViewOrg, s.handleListInstallations))
	h("POST /api/v1/orgs/{org}/installations/{id}/sync", s.org(authz.ManageIntegrations, s.handleSyncInstallation))
	h("DELETE /api/v1/orgs/{org}/installations/{id}", s.org(authz.ManageIntegrations, s.handleDisconnectInstallation))

	// Repositories
	h("GET /api/v1/orgs/{org}/repositories", s.org(authz.ViewOrg, s.handleListRepos))
	h("GET /api/v1/orgs/{org}/repositories/{id}", s.org(authz.ViewOrg, s.handleGetRepo))
	h("PATCH /api/v1/orgs/{org}/repositories/{id}", s.org(authz.ManageRepositories, s.handleUpdateRepo))
	h("POST /api/v1/orgs/{org}/repositories/{id}/scans", s.org(authz.TriggerScan, s.handleTriggerScan))
	h("GET /api/v1/orgs/{org}/repositories/{id}/policy", s.org(authz.ViewOrg, s.handleGetRepoPolicy))
	h("PUT /api/v1/orgs/{org}/repositories/{id}/policy", s.org(authz.ManagePolicies, s.handlePutRepoPolicy))
	h("DELETE /api/v1/orgs/{org}/repositories/{id}/policy", s.org(authz.ManagePolicies, s.handleDeleteRepoPolicy))

	// Scans
	h("GET /api/v1/orgs/{org}/scans", s.org(authz.ViewOrg, s.handleListScans))
	h("POST /api/v1/orgs/{org}/scans", s.org(authz.TriggerScan, s.handleTriggerScan))
	h("GET /api/v1/orgs/{org}/scans/{id}", s.org(authz.ViewOrg, s.handleGetScan))
	h("POST /api/v1/orgs/{org}/scans/{id}/cancel", s.org(authz.CancelScan, s.handleCancelScan))

	// Findings
	h("GET /api/v1/orgs/{org}/findings", s.org(authz.ViewOrg, s.handleListFindings))
	h("GET /api/v1/orgs/{org}/findings/rules", s.org(authz.ViewOrg, s.handleFindingRules))
	h("GET /api/v1/orgs/{org}/findings/{id}", s.org(authz.ViewOrg, s.handleGetFinding))
	h("POST /api/v1/orgs/{org}/findings/{id}/status", s.org(authz.TriageFindings, s.handleSetFindingStatus))

	// Policies
	h("GET /api/v1/orgs/{org}/policy", s.org(authz.ViewOrg, s.handleGetPolicy))
	h("PUT /api/v1/orgs/{org}/policy", s.org(authz.ManagePolicies, s.handlePutPolicy))
	h("POST /api/v1/orgs/{org}/policy/validate", s.org(authz.ViewOrg, s.handleValidateRules))

	// Audit and notifications
	h("GET /api/v1/orgs/{org}/audit-log", s.org(authz.ViewAudit, s.handleAudit))
	h("GET /api/v1/orgs/{org}/notifications", s.org(authz.ViewOrg, s.handleNotifications))
	h("POST /api/v1/orgs/{org}/notifications/read", s.org(authz.ViewOrg, s.handleMarkRead))
	h("GET /api/v1/orgs/{org}/notification-preferences", s.org(authz.ViewOrg, s.handleGetPrefs))
	h("PUT /api/v1/orgs/{org}/notification-preferences", s.org(authz.ManageNotifications, s.handlePutPrefs))

	// Billing
	h("GET /api/v1/orgs/{org}/billing", s.org(authz.ViewOrg, s.handleBilling))
	h("POST /api/v1/orgs/{org}/billing/checkout", s.org(authz.ManageBilling, s.handleCheckout))
	h("POST /api/v1/orgs/{org}/billing/portal", s.org(authz.ManageBilling, s.handlePortal))

	// Unknown API paths get a JSON 404.
	h("/api/", s.public(func(w http.ResponseWriter, r *http.Request) error { return errNotFound }))
}
