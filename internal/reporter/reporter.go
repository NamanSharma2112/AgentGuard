// Package reporter writes scan results for people (Terminal) and for
// programs (JSON, and SARIF for code-scanning tools). It knows nothing
// about how a scan is run: it formats a Report, so the same scan can feed
// any format.
//
// Everything in a Report may come from an attacker-controlled repository
// (file names, evidence) or from a user's configuration (custom rule
// names), so every format escapes characters that could act on a terminal.
package reporter

import (
	"github.com/NamanSharma2112/AgentGuard/internal/findings"
)

// Report is everything a reporter prints.
type Report struct {
	Tool       string // "agentguard"
	Version    string
	Repository string // a display name, not a full path

	FilesDiscovered int
	FilesScanned    int

	// MinSeverity is the lowest severity shown. Findings below it are
	// counted in Hidden rather than listed.
	MinSeverity findings.Severity
	Findings    []findings.Finding
	Hidden      int

	// Rules are the rules the scan applied. Only formats that list rules
	// (SARIF) use them; the others describe findings alone.
	Rules []RuleInfo
	// URIPrefix is the scan root's slash-separated path relative to the
	// repository root, or empty when the scan root is the repository
	// root. Formats that link findings to repository files (SARIF) put it
	// in front of each file path.
	URIPrefix string
}

// NewReport builds a Report from a scan's findings, keeping those at or
// above minSeverity. all must already be in canonical order.
func NewReport(tool, version, repository string, discovered, scanned int, minSeverity findings.Severity, all []findings.Finding) Report {
	r := Report{
		Tool: tool, Version: version, Repository: repository,
		FilesDiscovered: discovered, FilesScanned: scanned,
		MinSeverity: minSeverity,
		Findings:    []findings.Finding{}, // never nil: JSON shows [] rather than null
	}
	for _, f := range all {
		if f.Severity.AtLeast(minSeverity) {
			r.Findings = append(r.Findings, f)
		} else {
			r.Hidden++
		}
	}
	return r
}

// severities lists the levels from most to least severe, for summaries.
var severities = []findings.Severity{
	findings.SeverityCritical,
	findings.SeverityHigh,
	findings.SeverityMedium,
	findings.SeverityLow,
	findings.SeverityInfo,
}

// counts returns how many listed findings have each severity.
func (r Report) counts() map[findings.Severity]int {
	c := make(map[findings.Severity]int, len(severities))
	for _, f := range r.Findings {
		c[f.Severity]++
	}
	return c
}
