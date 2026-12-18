package reporter

import (
	"bytes"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/NamanSharma2112/AgentGuard/internal/findings"
)

// decodedSARIF is the subset of a SARIF log the tests inspect.
type decodedSARIF struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []struct {
		Tool struct {
			Driver struct {
				Name    string `json:"name"`
				Version string `json:"version"`
				Rules   []struct {
					ID               string `json:"id"`
					ShortDescription struct {
						Text string `json:"text"`
					} `json:"shortDescription"`
					Help struct {
						Text string `json:"text"`
					} `json:"help"`
					DefaultConfiguration struct {
						Level string `json:"level"`
					} `json:"defaultConfiguration"`
					Properties map[string]any `json:"properties"`
				} `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		ColumnKind string `json:"columnKind"`
		Results    []struct {
			RuleID    string `json:"ruleId"`
			RuleIndex int    `json:"ruleIndex"`
			Level     string `json:"level"`
			Message   struct {
				Text string `json:"text"`
			} `json:"message"`
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation struct {
						URI       string `json:"uri"`
						URIBaseID string `json:"uriBaseId"`
					} `json:"artifactLocation"`
					Region *struct {
						StartLine   int `json:"startLine"`
						StartColumn int `json:"startColumn"`
					} `json:"region"`
				} `json:"physicalLocation"`
			} `json:"locations"`
		} `json:"results"`
	} `json:"runs"`
}

func writeSARIF(t *testing.T, r Report) (string, decodedSARIF) {
	t.Helper()
	var out bytes.Buffer
	if err := SARIF(&out, r); err != nil {
		t.Fatal(err)
	}
	var log decodedSARIF
	if err := json.Unmarshal(out.Bytes(), &log); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out.String())
	}
	if len(log.Runs) != 1 {
		t.Fatalf("got %d runs, want 1", len(log.Runs))
	}
	return out.String(), log
}

func sampleRules() []RuleInfo {
	return []RuleInfo{
		{ID: "AG301", Title: "Low thing", Category: "encoded-payload", Severity: findings.SeverityLow, Confidence: findings.ConfidenceLow},
		{ID: "AG101", Title: "Hidden Unicode characters", Category: "unicode", Description: "Rule description.",
			Remediation: "Remove it.", Severity: findings.SeverityHigh, Confidence: findings.ConfidenceHigh},
		{ID: "AG999", Title: "Never matched", Category: "custom", Severity: findings.SeverityCritical, Confidence: findings.ConfidenceMedium},
		{ID: "AG000", Title: "Informational", Severity: findings.SeverityInfo, Confidence: findings.ConfidenceMedium},
	}
}

func TestSARIFStructure(t *testing.T) {
	r := sampleReport(findings.SeverityInfo)
	r.Rules = sampleRules()
	_, log := writeSARIF(t, r)

	if log.Version != "2.1.0" || !strings.Contains(log.Schema, "sarif-2.1.0") {
		t.Errorf("version %q, schema %q", log.Version, log.Schema)
	}
	run := log.Runs[0]
	if d := run.Tool.Driver; d.Name != "AgentGuard" || d.Version != "0.1.0" {
		t.Errorf("driver %q %q", d.Name, d.Version)
	}
	if run.ColumnKind != "unicodeCodePoints" {
		t.Errorf("columnKind %q", run.ColumnKind)
	}

	// Every listed rule, plus AG001, which only a finding names, sorted.
	var ids []string
	for _, rule := range run.Tool.Driver.Rules {
		ids = append(ids, rule.ID)
	}
	if want := []string{"AG000", "AG001", "AG101", "AG301", "AG999"}; !slices.Equal(ids, want) {
		t.Errorf("rules %v, want %v", ids, want)
	}

	if len(run.Results) != 3 {
		t.Fatalf("got %d results, want 3", len(run.Results))
	}
	for _, res := range run.Results {
		if rule := run.Tool.Driver.Rules[res.RuleIndex]; rule.ID != res.RuleID {
			t.Errorf("result %s points at rule %s", res.RuleID, rule.ID)
		}
		if loc := res.Locations[0].PhysicalLocation.ArtifactLocation; loc.URIBaseID != "%SRCROOT%" {
			t.Errorf("uriBaseId %q", loc.URIBaseID)
		}
	}

	first := run.Results[0]
	if first.RuleID != "AG101" || first.Level != "error" ||
		first.Message.Text != "Hidden Unicode characters: Zero-width space U+200B." {
		t.Errorf("first result: %+v", first)
	}
	reg := first.Locations[0].PhysicalLocation.Region
	if reg == nil || reg.StartLine != 24 || reg.StartColumn != 7 {
		t.Errorf("region %+v, want line 24 column 7", reg)
	}

	// A finding about a whole file (line 0) has no region: SARIF lines
	// start at 1, and line 1 would point at text that is not the problem.
	whole := run.Results[1]
	if whole.RuleID != "AG001" || whole.Locations[0].PhysicalLocation.Region != nil {
		t.Errorf("whole-file result: %+v", whole)
	}
	if whole.Level != "warning" || run.Results[2].Level != "note" {
		t.Errorf("levels %q %q, want warning and note", whole.Level, run.Results[2].Level)
	}
}

func TestSARIFRuleProperties(t *testing.T) {
	r := sampleReport(findings.SeverityInfo)
	r.Rules = sampleRules()
	_, log := writeSARIF(t, r)

	want := map[string]struct {
		level, severity, precision string
		tags                       []any
	}{
		"AG999": {"error", "9.5", "medium", []any{"security", "custom"}},
		"AG101": {"error", "8.0", "high", []any{"security", "unicode"}},
		"AG001": {"warning", "5.5", "high", []any{"security"}},
		"AG301": {"note", "2.0", "low", []any{"security", "encoded-payload"}},
		"AG000": {"note", "", "medium", []any{"security"}},
	}
	for _, rule := range log.Runs[0].Tool.Driver.Rules {
		w := want[rule.ID]
		sev, _ := rule.Properties["security-severity"].(string)
		if rule.DefaultConfiguration.Level != w.level || sev != w.severity ||
			rule.Properties["precision"] != w.precision ||
			!slices.Equal(rule.Properties["tags"].([]any), w.tags) {
			t.Errorf("%s: level %q, properties %v", rule.ID, rule.DefaultConfiguration.Level, rule.Properties)
		}
		if rule.ShortDescription.Text == "" || rule.Help.Text == "" {
			t.Errorf("%s: empty description or help", rule.ID)
		}
	}
}

func TestSARIFEmptyResultsIsArray(t *testing.T) {
	out, log := writeSARIF(t, NewReport("agentguard", "dev", "x", 0, 0, findings.SeverityInfo, nil))
	if !strings.Contains(out, `"results": []`) || log.Runs[0].Results == nil {
		t.Errorf("results is not an empty array:\n%s", out)
	}
}

func TestSARIFIsDeterministic(t *testing.T) {
	r := sampleReport(findings.SeverityInfo)
	r.Rules = sampleRules()
	first, _ := writeSARIF(t, r)
	slices.Reverse(r.Rules) // rule order in the input must not matter
	second, _ := writeSARIF(t, r)
	if first != second {
		t.Error("two writes of the same report differ")
	}
}

func TestSARIFRespectsMinimumSeverity(t *testing.T) {
	_, log := writeSARIF(t, sampleReport(findings.SeverityMedium))
	if n := len(log.Runs[0].Results); n != 2 {
		t.Errorf("got %d results, want the 2 at or above medium", n)
	}
}

// File names come from the scanned repository. In a URI, '#', '?', '%'
// and ':' have meanings, so a crafted name could otherwise point a result
// at a different file, a fragment or a scheme.
func TestSARIFURIsAreEscaped(t *testing.T) {
	names := []string{
		"AGENTS.md",
		"docs/my rules/AGENTS.md",
		"a#b/CLAUDE.md",
		"q?x=1/CLAUDE.md",
		"100%/SKILL.md",
		"c:/AGENTS.md",
		"c:AGENTS.md",
		"日本/AGENTS.md",
		"new\nline/AGENTS.md",
		"back\\slash/AGENTS.md",
		"../outside/AGENTS.md",
	}
	for _, name := range names {
		for _, prefix := range []string{"", "sub dir"} {
			uri := sarifURI(prefix, name)
			for _, bad := range []string{" ", "#", "?", "\n", "\\"} {
				if strings.Contains(uri, bad) {
					t.Errorf("sarifURI(%q, %q) = %q contains %q", prefix, name, uri, bad)
				}
			}
			u, err := url.Parse(uri)
			if err != nil || u.Scheme != "" || u.Host != "" || u.Fragment != "" || u.RawQuery != "" {
				t.Errorf("sarifURI(%q, %q) = %q parses as %+v, %v", prefix, name, uri, u, err)
				continue
			}
			want := name
			if prefix != "" {
				want = prefix + "/" + name
			}
			if got := strings.TrimPrefix(u.Path, "./"); got != want && !strings.Contains(name, "..") {
				t.Errorf("sarifURI(%q, %q) decodes to %q", prefix, name, got)
			}
		}
	}
	if got := sarifURI("sub/dir", "AGENTS.md"); got != "sub/dir/AGENTS.md" {
		t.Errorf("prefix: got %q", got)
	}
}

func TestSARIFEscapesHostileText(t *testing.T) {
	h := hostile()
	r := NewReport("agentguard", "dev\u202e", "repo", 1, 1, findings.SeverityInfo, []findings.Finding{h})
	r.Rules = []RuleInfo{{ID: h.RuleID, Title: h.Title, Description: h.Description, Remediation: h.Remediation,
		Severity: h.Severity, Confidence: h.Confidence}}
	out, log := writeSARIF(t, r)
	for _, c := range out {
		if c != '\n' && findings.NeedsEscape(c) {
			t.Fatalf("raw %U in SARIF output", c)
		}
	}
	// Escaped, not lost: a JSON parser gets the original text back.
	if got := log.Runs[0].Tool.Driver.Rules[0].ShortDescription.Text; got != h.Title {
		t.Errorf("title %q, want %q", got, h.Title)
	}
	if strings.Contains(out, "E\u001b") || strings.Contains(out, `"E\u001b`) {
		t.Error("evidence was written to SARIF")
	}
}

func TestSARIFWriteErrorIsReturned(t *testing.T) {
	if err := SARIF(failingWriter{}, sampleReport(findings.SeverityInfo)); err == nil {
		t.Error("no error from a failing writer")
	}
}
