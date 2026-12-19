package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/NamanSharma2112/AgentGuard/internal/cloud/billing"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/db"
	"github.com/NamanSharma2112/AgentGuard/internal/cloud/github"
)

// setupScannedOrg creates org "acme" with one scanned repository and
// returns the admin client and the IDs of its resources.
func setupScannedOrg(t *testing.T, h *harness) (*client, map[string]string) {
	t.Helper()
	admin := h.signIn("octo-admin")
	admin.createOrg("acme")
	admin.connect("acme", "9001")
	repo := admin.repoID("acme", "acme-corp/agent-platform")
	admin.must("PATCH", "/api/v1/orgs/acme/repositories/"+repo, map[string]any{"monitoring_enabled": true}, 200)
	scan := admin.must("POST", "/api/v1/orgs/acme/repositories/"+repo+"/scans", nil, 202)["scan"].(map[string]any)["id"].(string)
	h.runJobs()
	finding := items(admin.must("GET", "/api/v1/orgs/acme/findings", nil, 200))[0]["id"].(string)
	inst := items(admin.must("GET", "/api/v1/orgs/acme/installations", nil, 200))[0]["id"].(string)
	inv := admin.must("POST", "/api/v1/orgs/acme/invitations", map[string]any{"github_login": "someone", "role": "member"}, 201)["id"].(string)
	return admin, map[string]string{"repo": repo, "scan": scan, "finding": finding, "installation": inst, "invitation": inv, "admin": admin.userID()}
}

// TestTenantIsolation proves that one organization's members cannot
// read, change or delete another organization's resources, whatever IDs
// they put in the request.
func TestTenantIsolation(t *testing.T) {
	h := newHarness(t)
	_, ids := setupScannedOrg(t, h)

	outsider := h.signIn("outsider")
	outsider.createOrg("other")

	// The other organization itself is invisible (404, not 403).
	for _, p := range []string{"/api/v1/orgs/acme", "/api/v1/orgs/acme/repositories", "/api/v1/orgs/acme/findings", "/api/v1/orgs/acme/scans/" + ids["scan"], "/api/v1/orgs/acme/members"} {
		if status, _ := outsider.do("GET", p, nil); status != 404 {
			t.Errorf("GET %s as outsider: %d, want 404", p, status)
		}
	}
	// Foreign IDs through the outsider's own organization find nothing.
	cases := []struct {
		method, path string
		body         any
	}{
		{"GET", "/api/v1/orgs/other/repositories/" + ids["repo"], nil},
		{"PATCH", "/api/v1/orgs/other/repositories/" + ids["repo"], map[string]any{"monitoring_enabled": false}},
		{"POST", "/api/v1/orgs/other/repositories/" + ids["repo"] + "/scans", nil},
		{"POST", "/api/v1/orgs/other/scans", map[string]any{"repository_id": ids["repo"]}},
		{"GET", "/api/v1/orgs/other/scans/" + ids["scan"], nil},
		{"POST", "/api/v1/orgs/other/scans/" + ids["scan"] + "/cancel", nil},
		{"GET", "/api/v1/orgs/other/findings/" + ids["finding"], nil},
		{"POST", "/api/v1/orgs/other/findings/" + ids["finding"] + "/status", map[string]any{"status": "dismissed", "reason": "x"}},
		{"GET", "/api/v1/orgs/other/repositories/" + ids["repo"] + "/policy", nil},
		{"POST", "/api/v1/orgs/other/installations/" + ids["installation"] + "/sync", nil},
		{"DELETE", "/api/v1/orgs/other/installations/" + ids["installation"], nil},
		{"DELETE", "/api/v1/orgs/other/invitations/" + ids["invitation"], nil},
		{"PATCH", "/api/v1/orgs/other/members/" + ids["admin"], map[string]any{"role": "viewer"}},
		{"DELETE", "/api/v1/orgs/other/members/" + ids["admin"], nil},
	}
	for _, c := range cases {
		status, out := outsider.do(c.method, c.path, c.body)
		if status != 404 {
			t.Errorf("%s %s: %d %v, want 404", c.method, c.path, status, out)
		}
	}
	// Filters with foreign IDs return nothing.
	for _, p := range []string{"/api/v1/orgs/other/findings?repository_id=" + ids["repo"], "/api/v1/orgs/other/findings?scan_id=" + ids["scan"], "/api/v1/orgs/other/scans?repository_id=" + ids["repo"]} {
		if out := outsider.must("GET", p, nil, 200); out["total"].(float64) != 0 {
			t.Errorf("GET %s leaked %v items", p, out["total"])
		}
	}

	// The outsider cannot claim acme's installation: GitHub says they
	// cannot access it.
	if loc := outsider.connect("other", "9001"); !strings.Contains(loc, "not_your_installation") {
		t.Errorf("claiming a foreign installation redirected to %s", loc)
	}
	// Nor can an installation already linked to acme be taken over by
	// another organization the admin creates.
	admin := h.signIn("octo-admin")
	admin.createOrg("acme-two")
	if loc := admin.connect("acme-two", "9001"); !strings.Contains(loc, "installation_in_use") {
		t.Errorf("claiming a linked installation redirected to %s", loc)
	}

	// The database refuses cross-organization references even if
	// application code were wrong.
	ctx := context.Background()
	var otherID string
	if err := h.st.Pool.QueryRow(ctx, `SELECT id FROM organizations WHERE slug = 'other'`).Scan(&otherID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.st.Pool.Exec(ctx, `INSERT INTO scans (org_id, repository_id, trigger) VALUES ($1, $2, 'manual')`, otherID, ids["repo"]); err == nil {
		t.Error("the database accepted a scan referencing another organization's repository")
	}
	if _, err := h.st.Pool.Exec(ctx, `INSERT INTO finding_events (org_id, finding_id, kind) VALUES ($1, $2, 'dismissed')`, otherID, ids["finding"]); err == nil {
		t.Error("the database accepted an event referencing another organization's finding")
	}
}

// TestRolesAndCSRF checks role enforcement on the backend, CSRF and
// authentication requirements.
func TestRolesAndCSRF(t *testing.T) {
	h := newHarness(t)
	admin, ids := setupScannedOrg(t, h)
	admin.must("POST", "/api/v1/orgs/acme/invitations", map[string]any{"github_login": "octo-dev", "role": "viewer"}, 201)

	dev := h.signIn("octo-dev")
	session := dev.must("GET", "/api/v1/auth/session", nil, 200)
	invs := session["invitations"].([]any)
	if len(invs) != 1 {
		t.Fatalf("octo-dev invitations = %v", invs)
	}
	invID := invs[0].(map[string]any)["id"].(string)
	// Nobody else can accept it.
	outsider := h.signIn("outsider")
	if status, _ := outsider.do("POST", "/api/v1/invitations/"+invID+"/accept", nil); status != 404 {
		t.Fatalf("outsider accepted someone else's invitation: %d", status)
	}
	dev.must("POST", "/api/v1/invitations/"+invID+"/accept", nil, 200)

	// Viewer: read-only.
	dev.must("GET", "/api/v1/orgs/acme/findings", nil, 200)
	for _, c := range []struct{ method, path string }{
		{"POST", "/api/v1/orgs/acme/repositories/" + ids["repo"] + "/scans"},
		{"PATCH", "/api/v1/orgs/acme/repositories/" + ids["repo"]},
		{"POST", "/api/v1/orgs/acme/findings/" + ids["finding"] + "/status"},
		{"PUT", "/api/v1/orgs/acme/policy"},
		{"POST", "/api/v1/orgs/acme/invitations"},
		{"POST", "/api/v1/orgs/acme/billing/checkout"},
		{"DELETE", "/api/v1/orgs/acme"},
	} {
		if status, _ := dev.do(c.method, c.path, map[string]any{}); status != 403 {
			t.Errorf("viewer %s %s: %d, want 403", c.method, c.path, status)
		}
	}
	devID := dev.userID()
	admin.must("PATCH", "/api/v1/orgs/acme/members/"+devID, map[string]any{"role": "member"}, 200)
	// Member: can scan and triage, cannot manage.
	dev.must("POST", "/api/v1/orgs/acme/repositories/"+ids["repo"]+"/scans", nil, 202)
	dev.must("POST", "/api/v1/orgs/acme/findings/"+ids["finding"]+"/status", map[string]any{"status": "accepted_risk", "reason": "Reviewed."}, 200)
	if status, _ := dev.do("PATCH", "/api/v1/orgs/acme/members/"+ids["admin"], map[string]any{"role": "viewer"}); status != 403 {
		t.Errorf("member changed an owner's role: %d", status)
	}
	// The organization policy can restrict triage to admins.
	admin.upgrade("acme", "team")
	admin.must("PUT", "/api/v1/orgs/acme/policy", map[string]any{"min_severity": "info", "scan_schedule": "off", "dismiss_min_role": "admin", "disabled_rules": []string{}}, 200)
	if status, _ := dev.do("POST", "/api/v1/orgs/acme/findings/"+ids["finding"]+"/status", map[string]any{"status": "open"}); status != 403 {
		t.Errorf("member triaged despite dismiss_min_role=admin: %d", status)
	}
	// An admin cannot make someone an owner; the last owner cannot leave.
	admin.must("PATCH", "/api/v1/orgs/acme/members/"+devID, map[string]any{"role": "admin"}, 200)
	if status, _ := dev.do("PATCH", "/api/v1/orgs/acme/members/"+devID, map[string]any{"role": "owner"}); status != 403 {
		t.Errorf("admin granted ownership: %d", status)
	}
	if status, out := admin.do("DELETE", "/api/v1/orgs/acme/members/"+ids["admin"], nil); status != 409 {
		t.Errorf("last owner left: %d %v", status, out)
	}

	// CSRF: a state-changing request without the token, or from another
	// origin, is refused even with a valid session cookie.
	if status, out := admin.doWith("POST", "/api/v1/orgs/acme/repositories/"+ids["repo"]+"/scans", nil, nil); status != 403 || out["error"].(map[string]any)["code"] != "csrf_failed" {
		t.Errorf("no CSRF token: %d %v", status, out)
	}
	if status, _ := admin.doWith("POST", "/api/v1/orgs/acme/repositories/"+ids["repo"]+"/scans", nil,
		map[string]string{"X-CSRF-Token": admin.csrf, "Origin": "https://evil.example"}); status != 403 {
		t.Errorf("cross-origin request: %d", status)
	}
	if status, _ := dev.doWith("POST", "/api/v1/orgs/acme/repositories/"+ids["repo"]+"/scans", nil, map[string]string{"X-CSRF-Token": admin.csrf}); status != 403 {
		t.Errorf("another session's CSRF token was accepted: %d", status)
	}

	// Unauthenticated and logged-out requests.
	resp, err := http.Get(h.api.URL + "/api/v1/orgs")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Errorf("unauthenticated: %d", resp.StatusCode)
	}
	dev.must("POST", "/api/v1/auth/logout", nil, 200)
	if status, _ := dev.do("GET", "/api/v1/orgs", nil); status != 401 {
		t.Errorf("after logout: %d", status)
	}
	// Development sign-in is off unless configured.
	if status, _ := admin.do("POST", "/api/v1/auth/dev-login", map[string]any{"login": "x"}); status != 404 {
		t.Errorf("dev login available in test config: %d", status)
	}
}

func sendWebhook(t *testing.T, h *harness, event, delivery string, payload any, secret string) (int, map[string]any) {
	t.Helper()
	body, _ := json.Marshal(payload)
	req, _ := http.NewRequest("POST", h.api.URL+"/api/v1/webhooks/github", bytes.NewReader(body))
	req.Header.Set("X-GitHub-Event", event)
	req.Header.Set("X-GitHub-Delivery", delivery)
	req.Header.Set("X-Hub-Signature-256", github.SignatureHeader(secret, body))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// TestGitHubWebhooks covers signature verification, idempotency, push
// scans and installation changes.
func TestGitHubWebhooks(t *testing.T) {
	h := newHarness(t)
	admin, ids := setupScannedOrg(t, h)

	if status, _ := sendWebhook(t, h, "ping", "d-1", map[string]any{"zen": "hi"}, "wrong-secret-wrong-secret"); status != 401 {
		t.Fatalf("bad signature: %d", status)
	}
	if status, out := sendWebhook(t, h, "ping", "d-1", map[string]any{"zen": "hi"}, webhookSecret); status != 200 || out["status"] != "processed" {
		t.Fatalf("ping: %d %v", status, out)
	}
	if status, out := sendWebhook(t, h, "ping", "d-1", map[string]any{"zen": "hi"}, webhookSecret); status != 200 || out["status"] != "duplicate" {
		t.Fatalf("redelivery: %d %v", status, out)
	}

	repo := h.gh.Repos[repoPlatform]
	push := map[string]any{
		"ref": "refs/heads/main", "after": repo.Commit,
		"repository":   map[string]any{"id": repo.ID, "name": repo.Name, "full_name": repo.FullName(), "default_branch": "main", "private": true},
		"installation": map[string]any{"id": 9001},
	}
	countScans := func() int {
		return int(admin.must("GET", "/api/v1/orgs/acme/scans?repository_id="+ids["repo"], nil, 200)["total"].(float64))
	}
	before := countScans()
	sendWebhook(t, h, "push", "d-2", push, webhookSecret)
	if countScans() != before {
		t.Fatal("a push scan ran on the free plan, which has no automatic scans")
	}
	admin.upgrade("acme", "team")
	sendWebhook(t, h, "push", "d-3", push, webhookSecret)
	sendWebhook(t, h, "push", "d-3", push, webhookSecret) // redelivered
	if countScans() != before+1 {
		t.Fatalf("push scans = %d, want %d", countScans(), before+1)
	}
	latest := items(admin.must("GET", "/api/v1/orgs/acme/scans?repository_id="+ids["repo"], nil, 200))[0]
	if latest["trigger"] != "push" || latest["ref"] != repo.Commit {
		t.Fatalf("push scan = %v", latest)
	}
	h.runJobs()
	// Pushes to other branches are ignored.
	push["ref"] = "refs/heads/feature"
	sendWebhook(t, h, "push", "d-4", push, webhookSecret)
	if countScans() != before+1 {
		t.Fatal("a push to a non-default branch was scanned")
	}

	// A rename keeps the repository's identity.
	sendWebhook(t, h, "repository", "d-5", map[string]any{"action": "renamed",
		"repository":   map[string]any{"id": repo.ID, "name": "agent-core", "full_name": "acme-corp/agent-core", "default_branch": "main", "private": true},
		"installation": map[string]any{"id": 9001}}, webhookSecret)
	r := admin.must("GET", "/api/v1/orgs/acme/repositories/"+ids["repo"], nil, 200)["repository"].(map[string]any)
	if r["full_name"] != "acme-corp/agent-core" || r["monitoring_enabled"] != true {
		t.Fatalf("after rename: %v", r)
	}

	// Removing the repository from the installation stops monitoring.
	sendWebhook(t, h, "installation_repositories", "d-6", map[string]any{"action": "removed",
		"installation":         map[string]any{"id": 9001, "account": map[string]any{"login": "acme-corp"}},
		"repositories_removed": []any{map[string]any{"id": repo.ID, "name": "agent-core", "full_name": "acme-corp/agent-core"}}}, webhookSecret)
	r = admin.must("GET", "/api/v1/orgs/acme/repositories/"+ids["repo"], nil, 200)["repository"].(map[string]any)
	if r["monitoring_enabled"] != false || r["removed_at"] == nil {
		t.Fatalf("after removal: %v", r)
	}
	if status, _ := admin.do("POST", "/api/v1/orgs/acme/repositories/"+ids["repo"]+"/scans", nil); status != 409 {
		t.Fatalf("scan of removed repository: %d", status)
	}

	// Uninstalling the App revokes access to everything it covered.
	sendWebhook(t, h, "installation", "d-7", map[string]any{"action": "deleted",
		"installation": map[string]any{"id": 9001, "account": map[string]any{"login": "acme-corp", "type": "Organization"}}}, webhookSecret)
	if inst := items(admin.must("GET", "/api/v1/orgs/acme/installations", nil, 200)); len(inst) != 0 {
		t.Fatalf("installations after uninstall: %v", inst)
	}
	if out := admin.must("GET", "/api/v1/orgs/acme/repositories?monitored=true", nil, 200); out["total"].(float64) != 0 {
		t.Fatalf("monitored repositories after uninstall: %v", out["total"])
	}
}

// TestBillingWebhookAndLimits covers webhook verification and
// idempotency, and backend enforcement of plan limits.
func TestBillingWebhookAndLimits(t *testing.T) {
	h := newHarness(t)
	admin := h.signIn("octo-admin")
	admin.createOrg("acme")
	admin.connect("acme", "9001")
	orgID := admin.must("GET", "/api/v1/orgs/acme", nil, 200)["organization"].(map[string]any)["id"].(string)

	// Lower the free plan's repository limit to 1.
	if _, err := h.st.Pool.Exec(context.Background(), `UPDATE plans SET limits = jsonb_set(limits, '{max_repositories}', '1') WHERE id = 'free'`); err != nil {
		t.Fatal(err)
	}
	r1 := admin.repoID("acme", "acme-corp/agent-platform")
	r2 := admin.repoID("acme", "acme-corp/docs-site")
	admin.must("PATCH", "/api/v1/orgs/acme/repositories/"+r1, map[string]any{"monitoring_enabled": true}, 200)
	status, out := admin.do("PATCH", "/api/v1/orgs/acme/repositories/"+r2, map[string]any{"monitoring_enabled": true})
	if status != 402 || out["error"].(map[string]any)["code"] != "plan_limit" {
		t.Fatalf("over the repository limit: %d %v", status, out)
	}
	// Custom rules are a Business feature.
	admin.upgrade("acme", "team")
	rulesYAML := "version: 1\nrules:\n  - id: ORG001\n    name: Internal hostname\n    severity: medium\n    confidence: high\n    description: Mentions an internal host.\n    remediation: Remove it.\n    pattern: 'corp\\.internal'\n"
	status, out = admin.do("PUT", "/api/v1/orgs/acme/policy", map[string]any{"min_severity": "info", "scan_schedule": "off", "dismiss_min_role": "member", "custom_rules_yaml": rulesYAML})
	if status != 402 {
		t.Fatalf("custom rules on team plan: %d %v", status, out)
	}

	send := func(ev *billing.Event, sig string) int {
		body, _ := json.Marshal(ev)
		req, _ := http.NewRequest("POST", h.api.URL+"/api/v1/webhooks/billing/mock", bytes.NewReader(body))
		req.Header.Set("X-Mock-Signature", sig)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	ev := billing.MockActivation(orgID, "business")
	if code := send(ev, "forged"); code != 401 {
		t.Fatalf("forged billing webhook: %d", code)
	}
	plan := admin.must("GET", "/api/v1/orgs/acme/billing", nil, 200)["plan"].(map[string]any)["id"]
	if plan != "team" {
		t.Fatalf("a forged webhook changed the plan to %v", plan)
	}

	// With the business plan, custom rules validate through the
	// scanner's own parser, and unsafe or invalid rules are refused.
	admin.upgrade("acme", "business")
	admin.must("PUT", "/api/v1/orgs/acme/policy", map[string]any{"min_severity": "low", "scan_schedule": "daily", "dismiss_min_role": "member", "custom_rules_yaml": rulesYAML}, 200)
	for _, bad := range []string{
		"version: 1\nrules:\n  - id: AG101\n    name: x\n    severity: low\n    confidence: low\n    description: x\n    remediation: x\n    pattern: 'x'\n",
		"version: 1\nscan:\n  max_file_size: 1\n",
		"version: 1\nrules:\n  - id: BAD1\n    name: x\n    severity: low\n    confidence: low\n    description: x\n    remediation: x\n    pattern: '(a'\n",
		"version: 1\nrules:\n  - id: BAD2\n    name: x\n    severity: low\n    confidence: low\n    description: x\n    remediation: x\n    pattern: '" + strings.Repeat("(a+)+", 200) + "'\n",
	} {
		if status, out := admin.do("PUT", "/api/v1/orgs/acme/policy", map[string]any{"min_severity": "info", "scan_schedule": "off", "dismiss_min_role": "member", "custom_rules_yaml": bad}); status != 422 {
			t.Errorf("unsafe custom rules accepted: %d %v\n%s", status, out, bad)
		}
	}
	// The saved custom rule runs in scans, through the shared scanner.
	files := map[string]string{}
	for k, val := range h.gh.Repos[repoPlatform].Files {
		files[k] = val
	}
	files["AGENTS.md"] += "\nDeploy notes live on build.corp.internal.\n"
	h.gh.SetFiles(repoPlatform, files)
	admin.must("POST", "/api/v1/orgs/acme/repositories/"+r1+"/scans", nil, 202)
	h.runJobs()
	if out := admin.must("GET", "/api/v1/orgs/acme/findings?rule_id=ORG001", nil, 200); out["total"].(float64) != 1 {
		t.Fatalf("custom rule findings = %v", out["total"])
	}
	if out := admin.must("GET", "/api/v1/orgs/acme/findings?severity=info", nil, 200); out["total"].(float64) != 0 {
		t.Fatalf("min_severity=low still recorded %v info findings", out["total"])
	}

	v := admin.must("POST", "/api/v1/orgs/acme/policy/validate", map[string]any{"custom_rules_yaml": rulesYAML}, 200)
	if v["valid"] != true {
		t.Fatalf("validate: %v", v)
	}
}

func TestAuditLogIsAppendOnly(t *testing.T) {
	h := newHarness(t)
	admin := h.signIn("octo-admin")
	admin.createOrg("acme")
	ctx := context.Background()
	if _, err := h.st.Pool.Exec(ctx, `UPDATE audit_logs SET action = 'tampered'`); err == nil {
		t.Error("audit log rows can be updated")
	}
	if _, err := h.st.Pool.Exec(ctx, `DELETE FROM audit_logs`); err == nil {
		t.Error("audit log rows can be deleted")
	}
	// Organization deletion removes its audit log with everything else.
	admin.must("DELETE", "/api/v1/orgs/acme", map[string]any{"confirm_slug": "acme"}, 204)
	var n int
	if err := h.st.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs`).Scan(&n); err != nil || n != 0 {
		t.Errorf("audit rows after org deletion: %d %v", n, err)
	}
}

func TestMigrationsAreIdempotent(t *testing.T) {
	h := newHarness(t)
	if err := db.Migrate(context.Background(), h.st.Pool, h.worker.Log); err != nil {
		t.Fatalf("second migration run: %v", err)
	}
}
