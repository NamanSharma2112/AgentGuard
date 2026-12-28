package reporter

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode"

	"github.com/NamanSharma2112/AgentGuard/internal/findings"
)

func sampleFindings() []findings.Finding {
	return []findings.Finding{
		{
			RuleID: "AG101", Title: "Hidden Unicode characters",
			Description: "Generic description.",
			Detail:      "Zero-width space U+200B.",
			Severity:    findings.SeverityHigh, Confidence: findings.ConfidenceHigh,
			File: "AGENTS.md", Line: 24, Column: 7,
			Evidence:    "run <U+200B>tests",
			Remediation: "Inspect and remove the unexpected character.",
		},
		{
			RuleID: "AG001", Title: "File too large",
			Description: "The file is larger than the size limit.",
			Severity:    findings.SeverityMedium, Confidence: findings.ConfidenceHigh,
			File:        "CLAUDE.md",
			Remediation: "Review the file by hand.",
		},
		{
			RuleID: "AG301", Title: "Low thing",
			Description: "Something minor.",
			Severity:    findings.SeverityLow, Confidence: findings.ConfidenceLow,
			File: "SKILL.md", Line: 3, Column: 1,
		},
	}
}

func sampleReport(min findings.Severity) Report {
	return NewReport("agentguard", "0.1.0", "example-project", 14, 12, min, sampleFindings())
}

func TestNewReportFiltersBySeverity(t *testing.T) {
	r := sampleReport(findings.SeverityMedium)
	if len(r.Findings) != 2 || r.Hidden != 1 {
		t.Fatalf("got %d shown, %d hidden; want 2 and 1", len(r.Findings), r.Hidden)
	}
	if r.Findings[0].RuleID != "AG101" || r.Findings[1].RuleID != "AG001" {
		t.Errorf("order changed: %v, %v", r.Findings[0].RuleID, r.Findings[1].RuleID)
	}

	empty := NewReport("agentguard", "dev", "x", 0, 0, findings.SeverityInfo, nil)
	if empty.Findings == nil {
		t.Error("Findings is nil; want an empty slice")
	}
}

func TestTerminalFormat(t *testing.T) {
	var out bytes.Buffer
	if err := Terminal(&out, sampleReport(findings.SeverityMedium)); err != nil {
		t.Fatal(err)
	}
	want := `AgentGuard Security Report

Repository: example-project
Files discovered: 14
Files scanned: 12

HIGH     AG101  Hidden Unicode characters
         File: AGENTS.md
         Line: 24, column 7
         Confidence: HIGH
         Reason: Zero-width space U+200B.
         Evidence: run <U+200B>tests
         Fix: Inspect and remove the unexpected character.

MEDIUM   AG001  File too large
         File: CLAUDE.md
         Confidence: HIGH
         Reason: The file is larger than the size limit.
         Fix: Review the file by hand.

------------------------------------------------
Summary

Critical: 0
High:     1
Medium:   1
Low:      0
Info:     0

Files scanned: 12
Total findings: 2
Not shown: 1 finding below MEDIUM
`
	if got := out.String(); got != want {
		t.Errorf("report differs.\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestTerminalNoFindings(t *testing.T) {
	var out bytes.Buffer
	r := NewReport("agentguard", "dev", "clean", 2, 2, findings.SeverityInfo, nil)
	if err := Terminal(&out, r); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{"No findings.\n", "Total findings: 0\n", "does not mean these files are safe"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "Not shown") {
		t.Errorf("unexpected hidden note in:\n%s", got)
	}
}

// hostile returns a finding whose every text field carries characters
// that could act on a terminal. The rules engine sanitizes evidence and
// details, but file names and custom rule titles reach the reporter raw.
func hostile() findings.Finding {
	const bad = "\x1b[2J\x1b]0;pwned\x07\u202e\u200b\u0085\x7f\r\n"
	return findings.Finding{
		RuleID: "X" + bad, Title: "T" + bad, Description: "D" + bad,
		Detail: "R" + bad, Evidence: "E" + bad, Remediation: "F" + bad,
		Severity: findings.SeverityHigh, Confidence: findings.ConfidenceHigh,
		File: "dir/AGENTS" + bad + "\xff.md", Line: 1, Column: 1,
	}
}

func TestTerminalEscapesHostileText(t *testing.T) {
	var out bytes.Buffer
	r := NewReport("agentguard", "dev", "repo\x1b[31m", 1, 1, findings.SeverityInfo, []findings.Finding{hostile()})
	if err := Terminal(&out, r); err != nil {
		t.Fatal(err)
	}
	for _, r := range out.String() {
		if r != '\n' && findings.NeedsEscape(r) {
			t.Fatalf("raw %U in terminal report:\n%q", r, out.String())
		}
	}
	got := out.String()
	for _, want := range []string{
		"File: dir/AGENTS<U+001B>[2J<U+001B>]0;pwned<U+0007><U+202E><U+200B><U+0085><U+007F>\\r\\n<0xFF>.md",
		"Repository: repo<U+001B>[31m",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
}

func TestJSONFormat(t *testing.T) {
	var out bytes.Buffer
	if err := JSON(&out, sampleReport(findings.SeverityMedium)); err != nil {
		t.Fatal(err)
	}
	want := `{
  "schema_version": 1,
  "tool": "agentguard",
  "version": "0.1.0",
  "repository": "example-project",
  "summary": {
    "files_discovered": 14,
    "files_scanned": 12,
    "total_findings": 2,
    "hidden_findings": 1,
    "suppressed_findings": 0,
    "minimum_severity": "medium",
    "by_severity": {
      "critical": 0,
      "high": 1,
      "medium": 1,
      "low": 0,
      "info": 0
    }
  },
  "findings": [
    {
      "rule_id": "AG101",
      "title": "Hidden Unicode characters",
      "description": "Generic description.",
      "detail": "Zero-width space U+200B.",
      "severity": "high",
      "confidence": "high",
      "file": "AGENTS.md",
      "line": 24,
      "column": 7,
      "evidence": "run <U+200B>tests",
      "remediation": "Inspect and remove the unexpected character.",
      "fingerprint": ""
    },
    {
      "rule_id": "AG001",
      "title": "File too large",
      "description": "The file is larger than the size limit.",
      "detail": "",
      "severity": "medium",
      "confidence": "high",
      "file": "CLAUDE.md",
      "line": 0,
      "column": 0,
      "evidence": "",
      "remediation": "Review the file by hand.",
      "fingerprint": ""
    }
  ],
  "suppressed": []
}
`
	if got := out.String(); got != want {
		t.Errorf("JSON differs.\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestJSONEmptyFindingsIsArray(t *testing.T) {
	var out bytes.Buffer
	if err := JSON(&out, NewReport("agentguard", "dev", "x", 0, 0, findings.SeverityInfo, nil)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"findings": []`) {
		t.Errorf("want an empty array:\n%s", out.String())
	}
}

func TestJSONEscapesHostileTextFaithfully(t *testing.T) {
	f := hostile()
	f.Title = "emoji \U0001F600 and tag \U000E0041" // a tag character needs a surrogate pair
	var out bytes.Buffer
	if err := JSON(&out, NewReport("agentguard", "dev", "repo", 1, 1, findings.SeverityInfo, []findings.Finding{f})); err != nil {
		t.Fatal(err)
	}

	// Nothing that could act on a terminal is written raw.
	for _, r := range out.String() {
		if r != '\n' && findings.NeedsEscape(r) {
			t.Fatalf("raw %U in JSON output:\n%q", r, out.String())
		}
	}
	if !strings.Contains(out.String(), `\udb40\udc41`) {
		t.Errorf("tag character not written as a surrogate pair:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "\U0001F600") {
		t.Errorf("an ordinary emoji should stay readable:\n%s", out.String())
	}

	// And it still decodes to the original text, except for the invalid
	// byte, which JSON cannot carry and encoding/json replaces.
	var got struct {
		Findings []struct {
			RuleID string `json:"rule_id"`
			Title  string `json:"title"`
			File   string `json:"file"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, out.String())
	}
	if len(got.Findings) != 1 {
		t.Fatalf("got %d findings", len(got.Findings))
	}
	if got.Findings[0].RuleID != f.RuleID || got.Findings[0].Title != f.Title {
		t.Errorf("text changed in round trip: %q, %q", got.Findings[0].RuleID, got.Findings[0].Title)
	}
	if want := strings.Replace(f.File, "\xff", "\uFFFD", 1); got.Findings[0].File != want {
		t.Errorf("file = %q, want %q", got.Findings[0].File, want)
	}
}

func TestEscapeUnsafeKeepsOrdinaryText(t *testing.T) {
	in := []byte("{\"a\": \"Gr\u00fc\u00dfe, \u6771\u4eac, \u0395\u03bb\u03bb\u03ac\u03b4\u03b1, emoji \U0001F600\"}\n")
	if got := escapeUnsafe(in); !bytes.Equal(got, in) {
		t.Errorf("changed ordinary text: %s", got)
	}
}

func TestNoUnsafeRunesSlipThrough(t *testing.T) {
	// Every code point NeedsEscape flags must come out of the JSON
	// writer escaped, whatever encoding/json does with it first.
	var b strings.Builder
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r >= 0xD800 && r <= 0xDFFF {
			continue // surrogates cannot appear in UTF-8
		}
		if findings.NeedsEscape(r) {
			b.WriteRune(r)
		}
	}
	f := findings.Finding{RuleID: "X", Title: b.String(), Severity: findings.SeverityInfo, Confidence: findings.ConfidenceLow}
	var out bytes.Buffer
	if err := JSON(&out, NewReport("agentguard", "dev", "x", 0, 0, findings.SeverityInfo, []findings.Finding{f})); err != nil {
		t.Fatal(err)
	}
	for _, r := range out.String() {
		if r != '\n' && findings.NeedsEscape(r) {
			t.Fatalf("raw %U in JSON output", r)
		}
	}
	var got struct {
		Findings []struct {
			Title string `json:"title"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Findings[0].Title != f.Title {
		t.Error("escaped text does not decode to the original")
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestWriteErrorsAreReturned(t *testing.T) {
	r := sampleReport(findings.SeverityInfo)
	if err := Terminal(failingWriter{}, r); err == nil {
		t.Error("Terminal: no error from a failing writer")
	}
	if err := JSON(failingWriter{}, r); err == nil {
		t.Error("JSON: no error from a failing writer")
	}
}
