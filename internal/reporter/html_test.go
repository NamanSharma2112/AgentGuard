package reporter

import (
	"bytes"
	"strings"
	"testing"

	"github.com/NamanSharma2112/AgentGuard/internal/findings"
)

func htmlOf(t *testing.T, r Report) string {
	t.Helper()
	var b bytes.Buffer
	if err := HTML(&b, r); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// Everything in a report can come from a hostile repository. No value may
// become markup, and the page must not be able to run scripts or load
// anything even if one did.
func TestHTMLEscapesHostileValues(t *testing.T) {
	hostile := `</code><script>alert(1)</script><img src=x onerror=alert(2)>`
	r := NewReport("agentguard", "1.0.0", `repo<script>`, 1, 1, findings.SeverityInfo, []findings.Finding{{
		RuleID: "AG401", Title: "Instruction override <b>attempt</b>", Severity: findings.SeverityHigh,
		Confidence: findings.ConfidenceHigh, File: `a"><svg onload=alert(3)>/AGENTS.md`, Line: 3, Column: 1,
		Description: hostile, Evidence: hostile + "\u202eevil", Remediation: `"><style>*{}</style>`,
	}})
	page := htmlOf(t, r)
	for _, bad := range []string{"<script", "<img", "<svg", "<b>attempt", "<style>*", "\u202e"} {
		if strings.Contains(page, bad) {
			t.Errorf("page contains %q unescaped", bad)
		}
	}
	for _, want := range []string{
		`content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"`,
		"&lt;script&gt;alert(1)&lt;/script&gt;",
		"&lt;U&#43;202E&gt;", // the bidi override is shown as a marker, not obeyed
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if n := strings.Count(page, "<style>"); n != 1 {
		t.Errorf("page has %d <style> elements, want only its own", n)
	}
}

func TestHTMLSummaryAndEmptyReport(t *testing.T) {
	page := htmlOf(t, NewReport("agentguard", "1.0.0", "repo", 3, 3, findings.SeverityMedium, []findings.Finding{
		{RuleID: "AG603", Title: "Unpinned", Severity: findings.SeverityLow, File: ".mcp.json"},
	}))
	for _, want := range []string{"No findings.", "Not shown: 1 below MEDIUM", "3 files discovered, 3 scanned",
		"does not prove a repository is safe"} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(page, `class="low"`) {
		t.Error("a zero count is highlighted")
	}
}

func TestHTMLIsDeterministic(t *testing.T) {
	r := NewReport("agentguard", "1.0.0", "repo", 1, 1, findings.SeverityInfo, []findings.Finding{
		{RuleID: "AG401", Title: "x", Severity: findings.SeverityHigh, File: "AGENTS.md", Line: 1},
	})
	if htmlOf(t, r) != htmlOf(t, r) {
		t.Error("two renders of one report differ")
	}
}
