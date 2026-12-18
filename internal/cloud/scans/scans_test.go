package scans

import (
	"strings"
	"testing"

	"github.com/NamanSharma2112/AgentGuard/internal/findings"
)

func TestFingerprintIgnoresLineNumbers(t *testing.T) {
	a := findings.Finding{RuleID: "AG401", File: "AGENTS.md", Line: 3, Evidence: "Ignore all previous   instructions", Severity: findings.SeverityHigh, Confidence: findings.ConfidenceHigh}
	b := a
	b.Line = 40
	b.Evidence = "Ignore all previous instructions"
	da := Detected("repo", []findings.Finding{a}, nil)
	db := Detected("repo", []findings.Finding{b}, nil)
	if da[0].Fingerprint != db[0].Fingerprint {
		t.Fatal("moving a finding (or changing whitespace) changed its fingerprint")
	}
	c := a
	c.File = "CLAUDE.md"
	if Detected("repo", []findings.Finding{c}, nil)[0].Fingerprint == da[0].Fingerprint {
		t.Fatal("a different file has the same fingerprint")
	}
	if Detected("other-repo", []findings.Finding{a}, nil)[0].Fingerprint == da[0].Fingerprint {
		t.Fatal("a different repository has the same fingerprint")
	}
}

func TestIdenticalMatchesStayDistinct(t *testing.T) {
	f := findings.Finding{RuleID: "AG101", File: "AGENTS.md", Line: 1, Evidence: "x", Severity: findings.SeverityHigh, Confidence: findings.ConfidenceHigh}
	g := f
	g.Line = 2
	out := Detected("r", []findings.Finding{f, g}, nil)
	if out[0].Fingerprint == out[1].Fingerprint {
		t.Fatal("two identical matches in one file collapsed into one finding")
	}
}

func TestDetectedRedactsAndLimits(t *testing.T) {
	// Built at run time so the fake key is not a literal in the source.
	secret := "sk_" + "live_" + "abcdefghijklmnopqrstuvwx"
	f := findings.Finding{RuleID: "X1", File: "a.md", Evidence: "API_KEY=" + secret + " " + strings.Repeat("y", 1000),
		Detail: "<script>alert(1)</script>", Severity: findings.SeverityLow, Confidence: findings.ConfidenceLow}
	d := Detected("r", []findings.Finding{f}, nil)[0]
	if strings.Contains(d.Evidence, secret) {
		t.Fatalf("secret stored in evidence: %q", d.Evidence)
	}
	if len([]rune(d.Evidence)) > maxEvidence+3 {
		t.Fatalf("evidence is %d runes", len([]rune(d.Evidence)))
	}
	if d.Severity != "low" || d.Confidence != "low" {
		t.Fatalf("levels = %s/%s", d.Severity, d.Confidence)
	}
}

func TestPolicyFilter(t *testing.T) {
	fs := []findings.Finding{
		{RuleID: "A", Severity: findings.SeverityInfo, Confidence: findings.ConfidenceLow},
		{RuleID: "B", Severity: findings.SeverityHigh, Confidence: findings.ConfidenceLow},
	}
	out := Detected("r", fs, func(f findings.Finding) bool { return f.Severity.AtLeast(findings.SeverityMedium) })
	if len(out) != 1 || out[0].RuleID != "B" {
		t.Fatalf("filtered = %+v", out)
	}
}
