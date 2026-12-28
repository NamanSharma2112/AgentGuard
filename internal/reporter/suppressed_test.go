package reporter

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/NamanSharma2112/AgentGuard/internal/findings"
)

// suppressedReport has one finding that counts and three that were
// accepted: by an ignore comment (with a hostile reason), the
// configuration and a baseline.
func suppressedReport() Report {
	base := findings.Finding{Title: "Instruction override attempt", Severity: findings.SeverityHigh, Confidence: findings.ConfidenceHigh, File: "AGENTS.md", Line: 4, Column: 1}
	all := []findings.Finding{base, base, base, base}
	all[0].RuleID, all[0].Fingerprint = "AG401", strings.Repeat("a", 64)
	all[1].RuleID, all[1].Line, all[1].Fingerprint = "AG402", 7, strings.Repeat("b", 64)
	all[1].Suppression = &findings.Suppression{Kind: findings.SuppressedByComment, Reason: "quoted <script>alert(1)</script> \u202e example", Line: 6}
	all[2].RuleID, all[2].File, all[2].Fingerprint = "AG301", "docs/x.md", strings.Repeat("c", 64)
	all[2].Suppression = &findings.Suppression{Kind: findings.SuppressedByConfig, Reason: "fixtures"}
	all[3].RuleID, all[3].Line, all[3].Fingerprint = "AG503", 9, strings.Repeat("d", 64)
	all[3].Suppression = &findings.Suppression{Kind: findings.SuppressedByBaseline, Reason: "accepted in the baseline"}
	return NewReport("agentguard", "1.2.0", "repo", 2, 2, findings.SeverityInfo, all)
}

func TestNewReportSeparatesSuppressed(t *testing.T) {
	r := suppressedReport()
	if len(r.Findings) != 1 || len(r.Suppressed) != 3 || r.counts()[findings.SeverityHigh] != 1 {
		t.Errorf("findings %d, suppressed %d, high %d", len(r.Findings), len(r.Suppressed), r.counts()[findings.SeverityHigh])
	}
}

func TestTerminalListsSuppressed(t *testing.T) {
	var out bytes.Buffer
	if err := Terminal(&out, suppressedReport()); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{
		"Suppressed (reported, not counted):",
		"HIGH     AG402  AGENTS.md:7:1  ignore comment on line 6: quoted <script>alert(1)</script> <U+202E> example",
		"HIGH     AG301  docs/x.md:4:1  configuration: fixtures",
		"1 finding in the baseline",
		"Total findings: 1",
		"Suppressed: 3 findings (not counted)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "\u202e") {
		t.Error("a bidirectional control character reached the terminal")
	}
}

func TestJSONIncludesSuppressed(t *testing.T) {
	var out bytes.Buffer
	if err := JSON(&out, suppressedReport()); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Summary struct {
			Total      int `json:"total_findings"`
			Suppressed int `json:"suppressed_findings"`
		} `json:"summary"`
		Findings   []jsonFinding `json:"findings"`
		Suppressed []jsonFinding `json:"suppressed"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Summary.Total != 1 || doc.Summary.Suppressed != 3 || len(doc.Suppressed) != 3 {
		t.Fatalf("summary %+v, %d suppressed", doc.Summary, len(doc.Suppressed))
	}
	if doc.Findings[0].Fingerprint != strings.Repeat("a", 64) || doc.Findings[0].Suppression != nil {
		t.Errorf("finding = %+v", doc.Findings[0])
	}
	s := doc.Suppressed[0].Suppression
	if s == nil || s.Kind != "comment" || s.Line != 6 || !strings.HasPrefix(s.Reason, "quoted <script>") {
		t.Errorf("suppression = %+v", s)
	}
}

func TestSARIFMarksSuppressed(t *testing.T) {
	var out bytes.Buffer
	if err := SARIF(&out, suppressedReport()); err != nil {
		t.Fatal(err)
	}
	var log sarifLog
	if err := json.Unmarshal(out.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	results := log.Runs[0].Results
	if len(results) != 4 {
		t.Fatalf("got %d results, want 4", len(results))
	}
	kinds := map[string]string{}
	for _, res := range results {
		if res.PartialFingerprints["agentguard/v1"] == "" {
			t.Errorf("%s has no fingerprint", res.RuleID)
		}
		if len(res.Suppressions) == 1 {
			kinds[res.RuleID] = res.Suppressions[0].Kind + "/" + res.Suppressions[0].Status
		}
	}
	want := map[string]string{"AG402": "inSource/accepted", "AG301": "external/accepted", "AG503": "external/accepted"}
	for id, k := range want {
		if kinds[id] != k {
			t.Errorf("%s suppression = %q, want %q", id, kinds[id], k)
		}
	}
	if _, ok := kinds["AG401"]; ok {
		t.Error("the finding that counts is marked suppressed")
	}
}

func TestHTMLListsSuppressedSafely(t *testing.T) {
	var out bytes.Buffer
	if err := HTML(&out, suppressedReport()); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{"<h2>Suppressed (3)</h2>", "ignore comment on line 6: quoted &lt;script&gt;alert(1)&lt;/script&gt; &lt;U&#43;202E&gt; example", "<h2>Findings (1)</h2>"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(got, "<script>alert") {
		t.Error("a reason was not escaped")
	}
}
