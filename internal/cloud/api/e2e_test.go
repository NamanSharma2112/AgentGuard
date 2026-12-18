package api_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/NamanSharma2112/AgentGuard/internal/cloud/scans"
	"github.com/NamanSharma2112/AgentGuard/internal/scanner"
)

// TestEndToEnd walks the main workflow: sign in, create an organization,
// connect a GitHub installation, enable a repository, scan it, see the
// findings, dismiss one, and find the dismissal in the audit log.
func TestEndToEnd(t *testing.T) {
	h := newHarness(t)
	admin := h.signIn("octo-admin")
	admin.createOrg("acme")

	if loc := admin.connect("acme", "9001"); !strings.Contains(loc, "github_connected=1") {
		t.Fatalf("setup redirected to %s", loc)
	}
	inst := items(admin.must("GET", "/api/v1/orgs/acme/installations", nil, 200))
	if len(inst) != 1 || inst[0]["account_login"] != "acme-corp" || inst[0]["repository_count"].(float64) != 2 {
		t.Fatalf("installations = %v", inst)
	}
	repo := admin.repoID("acme", "acme-corp/agent-platform")

	// Not monitored yet: scanning is refused.
	if status, out := admin.do("POST", "/api/v1/orgs/acme/repositories/"+repo+"/scans", nil); status != 409 {
		t.Fatalf("scan of unmonitored repo: %d %v", status, out)
	}
	admin.must("PATCH", "/api/v1/orgs/acme/repositories/"+repo, map[string]any{"monitoring_enabled": true}, 200)
	out := admin.must("POST", "/api/v1/orgs/acme/repositories/"+repo+"/scans", nil, 202)
	scanID := out["scan"].(map[string]any)["id"].(string)
	if out["scan"].(map[string]any)["status"] != "queued" {
		t.Fatalf("new scan = %v", out["scan"])
	}
	// A second request joins the queued scan instead of duplicating it.
	again := admin.must("POST", "/api/v1/orgs/acme/scans", map[string]any{"repository_id": repo}, 200)
	if again["already_active"] != true || again["scan"].(map[string]any)["id"] != scanID {
		t.Fatalf("duplicate scan request = %v", again)
	}

	// The status filter takes a comma-separated list.
	if active := admin.must("GET", "/api/v1/orgs/acme/scans?status=queued,running", nil, 200); active["total"].(float64) != 1 {
		t.Fatalf("active scans = %v, want 1", active["total"])
	}
	if n := h.runJobs(); n != 1 {
		t.Fatalf("worker ran %d jobs, want 1", n)
	}
	if active := admin.must("GET", "/api/v1/orgs/acme/scans?status=queued,running", nil, 200); active["total"].(float64) != 0 {
		t.Fatalf("active scans after run = %v, want 0", active["total"])
	}
	admin.must("GET", "/api/v1/orgs/acme/scans?status=bogus", nil, 422)
	scan := admin.must("GET", "/api/v1/orgs/acme/scans/"+scanID, nil, 200)
	if scan["status"] != "completed" || scan["commit_sha"] != h.gh.Repos[repoPlatform].Commit || scan["trigger"] != "manual" {
		t.Fatalf("scan = %v", scan)
	}

	// Cloud reports exactly what the open-source scanner reports.
	local, err := scanner.Scan("../../../examples/sample-repo", scanner.Options{})
	if err != nil {
		t.Fatal(err)
	}
	findings := admin.must("GET", "/api/v1/orgs/acme/findings?limit=100", nil, 200)
	if int(findings["total"].(float64)) != len(local.Findings) {
		t.Fatalf("cloud has %v findings, CLI scanner has %d", findings["total"], len(local.Findings))
	}
	got := map[string]bool{}
	for _, f := range items(findings) {
		got[fmt.Sprintf("%s %s:%v", f["rule_id"], f["file_path"], f["line"])] = true
	}
	for _, f := range local.Findings {
		if key := fmt.Sprintf("%s %s:%d", f.RuleID, f.File, f.Line); !got[key] {
			t.Errorf("finding %s missing from Cloud", key)
		}
	}

	// Filters.
	high := admin.must("GET", "/api/v1/orgs/acme/findings?severity=high&status=open", nil, 200)
	for _, f := range items(high) {
		if f["severity"] != "high" {
			t.Fatalf("severity filter returned %v", f["severity"])
		}
	}
	if status, _ := admin.do("GET", "/api/v1/orgs/acme/findings?severity=urgent", nil); status != 422 {
		t.Fatalf("invalid filter: %d", status)
	}

	// Dismiss a finding: a reason is required.
	target := items(high)[0]
	fid := target["id"].(string)
	if status, _ := admin.do("POST", "/api/v1/orgs/acme/findings/"+fid+"/status", map[string]any{"status": "dismissed"}); status != 422 {
		t.Fatalf("dismiss without reason: %d", status)
	}
	admin.must("POST", "/api/v1/orgs/acme/findings/"+fid+"/status", map[string]any{"status": "dismissed", "reason": "Test fixture, intentionally malicious."}, 200)
	detail := admin.must("GET", "/api/v1/orgs/acme/findings/"+fid, nil, 200)
	if detail["finding"].(map[string]any)["status"] != "dismissed" {
		t.Fatalf("finding = %v", detail["finding"])
	}
	events := detail["events"].([]any)
	if last := events[len(events)-1].(map[string]any); last["kind"] != "dismissed" || last["actor_login"] != "octo-admin" {
		t.Fatalf("events = %v", events)
	}

	// The audit log needs a plan that includes it.
	if status, out := admin.do("GET", "/api/v1/orgs/acme/audit-log", nil); status != 402 || out["error"].(map[string]any)["code"] != "plan_feature" {
		t.Fatalf("audit log on free plan: %d %v", status, out)
	}
	admin.upgrade("acme", "team")
	audit := items(admin.must("GET", "/api/v1/orgs/acme/audit-log?limit=100", nil, 200))
	actions := map[string]bool{}
	for _, a := range audit {
		actions[a["action"].(string)] = true
	}
	for _, want := range []string{"org.created", "github.installation_connected", "repository.monitoring_enabled", "scan.triggered", "finding.dismissed", "billing.subscription_changed"} {
		if !actions[want] {
			t.Errorf("audit log lacks %s (has %v)", want, actions)
		}
	}
	for _, a := range audit {
		if a["action"] == "finding.dismissed" && a["metadata"].(map[string]any)["reason"] != "Test fixture, intentionally malicious." {
			t.Errorf("dismissal audit metadata = %v", a["metadata"])
		}
	}

	// Overview reflects the state.
	ov := admin.must("GET", "/api/v1/orgs/acme/overview", nil, 200)["stats"].(map[string]any)
	if ov["repositories_monitored"].(float64) != 1 || ov["dismissed"].(float64) != 1 {
		t.Fatalf("overview = %v", ov)
	}
}

// TestFindingLifecycle checks deduplication across scans: unchanged
// findings are not duplicated, moved findings keep their identity,
// removed ones are resolved, and restored ones are reintroduced.
func TestFindingLifecycle(t *testing.T) {
	h := newHarness(t)
	admin := h.signIn("octo-admin")
	admin.createOrg("acme")
	admin.connect("acme", "9001")
	repo := admin.repoID("acme", "acme-corp/agent-platform")
	admin.must("PATCH", "/api/v1/orgs/acme/repositories/"+repo, map[string]any{"monitoring_enabled": true}, 200)

	scanOnce := func() map[string]any {
		t.Helper()
		out := admin.must("POST", "/api/v1/orgs/acme/repositories/"+repo+"/scans", nil, 202)
		h.runJobs()
		return admin.must("GET", "/api/v1/orgs/acme/scans/"+out["scan"].(map[string]any)["id"].(string), nil, 200)
	}
	first := scanOnce()
	total := int(admin.must("GET", "/api/v1/orgs/acme/findings", nil, 200)["total"].(float64))
	if int(first["new_findings"].(float64)) != total || total == 0 {
		t.Fatalf("first scan new=%v total=%d", first["new_findings"], total)
	}

	second := scanOnce()
	if second["new_findings"].(float64) != 0 || second["resolved_findings"].(float64) != 0 {
		t.Fatalf("unchanged rescan: %v", second)
	}
	if n := int(admin.must("GET", "/api/v1/orgs/acme/findings", nil, 200)["total"].(float64)); n != total {
		t.Fatalf("findings after rescan = %d, want %d (no duplicates)", n, total)
	}

	// Shift every line of AGENTS.md down and delete a skill file.
	files := map[string]string{}
	for k, v := range h.gh.Repos[repoPlatform].Files {
		files[k] = v
	}
	const removed = ".claude/skills/deploy/SKILL.md"
	original := files[removed]
	files["AGENTS.md"] = "# Added heading\n\nSome new text.\n\n" + files["AGENTS.md"]
	delete(files, removed)
	h.gh.SetFiles(repoPlatform, files)
	third := scanOnce()
	if third["new_findings"].(float64) != 0 {
		t.Fatalf("moving lines created %v new findings; fingerprints must not depend on line numbers", third["new_findings"])
	}
	if third["resolved_findings"].(float64) == 0 {
		t.Fatalf("deleting a file resolved nothing: %v", third)
	}
	resolved := admin.must("GET", "/api/v1/orgs/acme/findings?status=resolved", nil, 200)
	for _, f := range items(resolved) {
		if f["file_path"] != removed || f["present"] != false {
			t.Fatalf("unexpected resolved finding %v", f)
		}
	}

	files[removed] = original
	h.gh.SetFiles(repoPlatform, files)
	fourth := scanOnce()
	if fourth["new_findings"].(float64) != third["resolved_findings"].(float64) {
		t.Fatalf("restoring the file: new=%v, want %v reintroduced", fourth["new_findings"], third["resolved_findings"])
	}
	f := items(admin.must("GET", "/api/v1/orgs/acme/findings?q=SKILL.md&status=open", nil, 200))[0]
	if f["times_reintroduced"].(float64) != 1 {
		t.Fatalf("reintroduced finding = %v", f)
	}
}

// TestFailedScanRetry checks that a transient GitHub failure is retried
// with backoff and that persistent failures end as a visible failed scan.
func TestFailedScanRetry(t *testing.T) {
	h := newHarness(t)
	admin := h.signIn("octo-admin")
	admin.createOrg("acme")
	admin.connect("acme", "9001")
	repo := admin.repoID("acme", "acme-corp/docs-site")
	admin.must("PATCH", "/api/v1/orgs/acme/repositories/"+repo, map[string]any{"monitoring_enabled": true}, 200)

	h.gh.FailTarball[repoDocs] = 1
	out := admin.must("POST", "/api/v1/orgs/acme/repositories/"+repo+"/scans", nil, 202)
	id := out["scan"].(map[string]any)["id"].(string)
	h.runJobs()
	scan := admin.must("GET", "/api/v1/orgs/acme/scans/"+id, nil, 200)
	if scan["status"] != "queued" || scan["attempts"].(float64) != 1 || !strings.Contains(scan["error_message"].(string), "retried") || scan["next_attempt_at"] == nil {
		t.Fatalf("after a failed attempt: %v", scan)
	}
	if err := h.st.MakeJobRunnable(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	h.runJobs()
	if scan := admin.must("GET", "/api/v1/orgs/acme/scans/"+id, nil, 200); scan["status"] != "completed" {
		t.Fatalf("retry: %v", scan)
	}

	// Persistent failure: every attempt fails, the scan ends failed.
	h.gh.FailTarball[repoDocs] = 10
	out = admin.must("POST", "/api/v1/orgs/acme/repositories/"+repo+"/scans", nil, 202)
	id = out["scan"].(map[string]any)["id"].(string)
	for i := 0; i < scans.MaxAttempts; i++ {
		_ = h.st.MakeJobRunnable(context.Background(), id)
		h.runJobs()
	}
	scan = admin.must("GET", "/api/v1/orgs/acme/scans/"+id, nil, 200)
	if scan["status"] != "failed" || scan["attempts"].(float64) != scans.MaxAttempts || scan["error_message"] == "" {
		t.Fatalf("after %d failures: %v", scans.MaxAttempts, scan)
	}
	r := admin.must("GET", "/api/v1/orgs/acme/repositories/"+repo, nil, 200)["repository"].(map[string]any)
	if r["last_scan_status"] != "failed" || r["last_successful_scan_at"] == nil {
		t.Fatalf("repository after failure: %v", r)
	}

	// The failure is delivered as an in-app notification.
	if _, err := h.notify.RunOnce(context.Background(), 50); err != nil {
		t.Fatal(err)
	}
	notes := admin.must("GET", "/api/v1/orgs/acme/notifications", nil, 200)
	found := false
	for _, n := range items(notes) {
		if n["kind"] == "scan_failed" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no scan_failed notification: %v", notes)
	}

	// Cancelling a queued scan.
	out = admin.must("POST", "/api/v1/orgs/acme/repositories/"+repo+"/scans", nil, 202)
	id = out["scan"].(map[string]any)["id"].(string)
	admin.must("POST", "/api/v1/orgs/acme/scans/"+id+"/cancel", nil, 200)
	if n := h.runJobs(); n != 0 {
		t.Fatalf("worker ran a cancelled job")
	}
	if status, _ := admin.do("POST", "/api/v1/orgs/acme/scans/"+id+"/cancel", nil); status != 409 {
		t.Fatalf("cancelling twice: %d", status)
	}
}
