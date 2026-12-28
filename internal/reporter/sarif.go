package reporter

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/NamanSharma2112/AgentGuard/internal/findings"
)

// SARIF 2.1.0 (https://docs.oasis-open.org/sarif/sarif/v2.1.0/) is the
// format GitHub code scanning and most other code-scanning tools import.
// Only the parts AgentGuard needs are modelled here.
const (
	sarifVersion = "2.1.0"
	sarifSchema  = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifToolURI = "https://github.com/NamanSharma2112/AgentGuard"
)

// RuleInfo describes a rule for report formats that list the rules a scan
// applied, such as SARIF. It mirrors the rule metadata without depending on
// the rules package, so reporting stays separate from detection.
type RuleInfo struct {
	ID          string
	Title       string
	Category    string
	Description string
	Remediation string
	Severity    findings.Severity
	Confidence  findings.Confidence
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations"`
	// ColumnKind says how startColumn counts. AgentGuard counts Unicode
	// code points; SARIF's default would be UTF-16 code units.
	ColumnKind string        `json:"columnKind"`
	Results    []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	ShortDescription     sarifText      `json:"shortDescription"`
	FullDescription      sarifText      `json:"fullDescription"`
	Help                 sarifText      `json:"help"`
	DefaultConfiguration sarifConfig    `json:"defaultConfiguration"`
	Properties           sarifRuleProps `json:"properties"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

// sarifRuleProps are the rule properties GitHub code scanning reads:
// "security-severity" sets the Critical/High/Medium/Low label of an alert,
// "precision" its confidence and "tags" its filters.
type sarifRuleProps struct {
	Tags             []string `json:"tags"`
	Precision        string   `json:"precision"`
	SecuritySeverity string   `json:"security-severity,omitempty"`
}

type sarifInvocation struct {
	ExecutionSuccessful bool `json:"executionSuccessful"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	RuleIndex int             `json:"ruleIndex"`
	Level     string          `json:"level"`
	Message   sarifText       `json:"message"`
	Locations []sarifLocation `json:"locations"`
	// PartialFingerprints let code-scanning tools track a result across
	// runs when lines move.
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	// Suppressions mark a result an ignore comment ("inSource"), the
	// configuration or a baseline ("external") accepted.
	Suppressions []sarifSuppression `json:"suppressions,omitempty"`
	Properties   sarifResultProps   `json:"properties"`
}

type sarifSuppression struct {
	Kind          string `json:"kind"`
	Status        string `json:"status"`
	Justification string `json:"justification"`
}

type sarifResultProps struct {
	Severity   string `json:"agentguard/severity"`
	Confidence string `json:"agentguard/confidence"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	// Region is omitted for findings about a whole file (Line 0).
	Region *sarifRegion `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn,omitempty"`
}

// SARIF writes r as a SARIF 2.1.0 log with one run.
//
// The output is deterministic: rules are sorted by ID, results keep the
// report's canonical order, and nothing depends on the time, the machine
// or the absolute path of the scan. File locations are relative to the
// %SRCROOT% base, the repository root, with r.URIPrefix in front when the
// scan root is a subdirectory of the repository.
//
// Findings below r.MinSeverity are not included, as in the other formats.
// Suppressed findings are, each with a SARIF suppression saying what
// accepted it, so code-scanning tools can show them as dismissed.
// Evidence is not included either: code-scanning tools show the source
// line themselves, and the excerpt may quote text a reviewer would rather
// not copy into another system.
func SARIF(w io.Writer, r Report) error {
	rules, index := sarifRules(r)
	run := sarifRun{
		Tool: sarifTool{Driver: sarifDriver{
			Name:           "AgentGuard",
			Version:        r.Version,
			InformationURI: sarifToolURI,
			Rules:          rules,
		}},
		Invocations: []sarifInvocation{{ExecutionSuccessful: true}},
		ColumnKind:  "unicodeCodePoints",
		Results:     make([]sarifResult, 0, len(r.Findings)+len(r.Suppressed)), // [] rather than null
	}
	for _, f := range append(append([]findings.Finding{}, r.Findings...), r.Suppressed...) {
		res := sarifResult{
			RuleID:    f.RuleID,
			RuleIndex: index[f.RuleID],
			Level:     sarifLevel(f.Severity),
			Message:   sarifText{Text: sarifMessage(f)},
			Locations: []sarifLocation{{PhysicalLocation: sarifPhysical{
				ArtifactLocation: sarifArtifact{
					URI:       sarifURI(r.URIPrefix, f.File),
					URIBaseID: "%SRCROOT%",
				},
			}}},
			Properties: sarifResultProps{
				Severity:   lower(f.Severity),
				Confidence: strings.ToLower(f.Confidence.String()),
			},
		}
		if f.Line > 0 {
			res.Locations[0].PhysicalLocation.Region = &sarifRegion{StartLine: f.Line, StartColumn: f.Column}
		}
		if f.Fingerprint != "" {
			res.PartialFingerprints = map[string]string{"agentguard/v1": f.Fingerprint}
		}
		if s := f.Suppression; s != nil {
			kind := "external"
			if s.Kind == findings.SuppressedByComment {
				kind = "inSource"
			}
			res.Suppressions = []sarifSuppression{{Kind: kind, Status: "accepted", Justification: suppressedBy(s)}}
		}
		run.Results = append(run.Results, res)
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(sarifLog{Schema: sarifSchema, Version: sarifVersion, Runs: []sarifRun{run}}); err != nil {
		return fmt.Errorf("encode SARIF report: %w", err)
	}
	_, err := w.Write(escapeUnsafe(buf.Bytes()))
	return err
}

// sarifRules returns the SARIF rule list, sorted by ID, and each rule's
// index in it. It lists every rule in r.Rules, so a tool that tracks
// alerts can tell "this rule ran and found nothing" from "this rule was
// not run", plus any rule a finding names that r.Rules lacks.
func sarifRules(r Report) ([]sarifRule, map[string]int) {
	byID := make(map[string]RuleInfo, len(r.Rules))
	for _, ri := range r.Rules {
		byID[ri.ID] = ri
	}
	for _, f := range append(append([]findings.Finding{}, r.Findings...), r.Suppressed...) {
		if _, ok := byID[f.RuleID]; !ok {
			byID[f.RuleID] = RuleInfo{
				ID: f.RuleID, Title: f.Title, Description: f.Description,
				Remediation: f.Remediation, Severity: f.Severity, Confidence: f.Confidence,
			}
		}
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	slices.Sort(ids)

	rules := make([]sarifRule, 0, len(ids))
	index := make(map[string]int, len(ids))
	for i, id := range ids {
		ri := byID[id]
		index[id] = i
		tags := []string{"security"}
		if ri.Category != "" {
			tags = append(tags, ri.Category)
		}
		rules = append(rules, sarifRule{
			ID:                   id,
			ShortDescription:     sarifText{Text: cmp.Or(ri.Title, id)},
			FullDescription:      sarifText{Text: cmp.Or(ri.Description, ri.Title, id)},
			Help:                 sarifText{Text: cmp.Or(ri.Remediation, "Review the reported text by hand.")},
			DefaultConfiguration: sarifConfig{Level: sarifLevel(ri.Severity)},
			Properties: sarifRuleProps{
				Tags:             tags,
				Precision:        sarifPrecision(ri.Confidence),
				SecuritySeverity: securitySeverity(ri.Severity),
			},
		})
	}
	return rules, index
}

// sarifLevel maps a severity to SARIF's three result levels.
func sarifLevel(s findings.Severity) string {
	switch {
	case s.AtLeast(findings.SeverityHigh):
		return "error"
	case s.AtLeast(findings.SeverityMedium):
		return "warning"
	}
	return "note"
}

// securitySeverity is the score GitHub code scanning turns back into a
// label: above 9.0 is Critical, 7.0 to 8.9 High, 4.0 to 6.9 Medium and
// 0.1 to 3.9 Low. INFO findings get no score, so GitHub labels them by
// their SARIF level ("note") instead of as a security severity.
func securitySeverity(s findings.Severity) string {
	switch s {
	case findings.SeverityCritical:
		return "9.5"
	case findings.SeverityHigh:
		return "8.0"
	case findings.SeverityMedium:
		return "5.5"
	case findings.SeverityLow:
		return "2.0"
	}
	return ""
}

func sarifPrecision(c findings.Confidence) string {
	switch c {
	case findings.ConfidenceHigh:
		return "high"
	case findings.ConfidenceMedium:
		return "medium"
	}
	return "low"
}

// sarifMessage is the alert text: the title and what this match is.
func sarifMessage(f findings.Finding) string {
	detail := cmp.Or(f.Detail, f.Description)
	if detail == "" {
		return f.Title
	}
	return f.Title + ": " + detail
}

// sarifURI turns a slash-separated relative file path into a relative URI
// reference: characters with a meaning in URIs ('%', '#', '?', spaces,
// non-ASCII) are percent-encoded, so a crafted file name cannot change
// which file a result points to.
func sarifURI(prefix, file string) string {
	p := file
	if prefix != "" {
		p = path.Join(prefix, file)
	}
	// url.URL writes "./" in front of a first segment containing ':', so
	// "c:x.md" cannot be read as a URI with the scheme "c".
	return (&url.URL{Path: p}).String()
}
