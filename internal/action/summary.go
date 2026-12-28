package action

import (
	"fmt"
	"strings"

	"github.com/NamanSharma2112/AgentGuard/internal/findings"
	"github.com/NamanSharma2112/AgentGuard/internal/reporter"
)

// maxSummaryRows caps the findings listed in the job summary. GitHub
// limits a step's summary to 1 MiB; the SARIF report has every finding.
const maxSummaryRows = 100

// summary renders the job summary in Markdown.
//
// File names, titles and details may come from the scanned repository or
// a configuration. Rendered as Markdown they could add links, images (a
// tracking pixel in a maintainer's browser) or HTML, so every piece of
// text goes through md, which escapes all ASCII punctuation.
func summary(o *Outcome) string {
	var b strings.Builder
	b.WriteString("## AgentGuard scan\n\n")
	if o.Result == nil {
		b.WriteString("The scan did not run")
		if o.Err != nil {
			fmt.Fprintf(&b, ": %s", md(firstLine(o.Err.Error())))
		}
		b.WriteString(".\n")
		return b.String()
	}

	r := o.Report
	counts := map[findings.Severity]int{}
	for _, f := range r.Findings {
		counts[f.Severity]++
	}
	fmt.Fprintf(&b, "**Result: %s.** ", resultText(o))
	switch o.Mode {
	case ModeChanged:
		fmt.Fprintf(&b, "Scanned the agent files changed since %s", md(shortID(o.Changes.Base)))
		if n := len(o.Changes.Deleted); n > 0 {
			fmt.Fprintf(&b, " (%d deleted file(s) not scanned)", n)
		}
		b.WriteString(".\n\n")
	default:
		b.WriteString("Scanned every agent file in the repository.\n\n")
	}
	if o.Fallback != "" {
		fmt.Fprintf(&b, "> **Note:** a changed-files scan was requested, but %s. Every agent file was scanned instead.\n\n", md(o.Fallback))
	}

	b.WriteString("| Files discovered | Files scanned | Critical | High | Medium | Low | Info |\n")
	b.WriteString("|---:|---:|---:|---:|---:|---:|---:|\n")
	fmt.Fprintf(&b, "| %d | %d | %d | %d | %d | %d | %d |\n\n",
		r.FilesDiscovered, r.FilesScanned,
		counts[findings.SeverityCritical], counts[findings.SeverityHigh], counts[findings.SeverityMedium],
		counts[findings.SeverityLow], counts[findings.SeverityInfo])

	suppressed := suppressedSummary(r)
	if len(r.Findings) == 0 {
		b.WriteString("No findings. This does not prove the files are safe: AgentGuard looks for known risky patterns and cannot recognize every attack.\n")
		b.WriteString(suppressed)
		return b.String()
	}

	ordered := append([]findings.Finding(nil), r.Findings...)
	sortBySeverity(ordered)
	b.WriteString("| Severity | Rule | Location | Finding |\n|---|---|---|---|\n")
	for i, f := range ordered {
		if i == maxSummaryRows {
			fmt.Fprintf(&b, "\n%d more finding(s) are in the SARIF report.\n", len(ordered)-maxSummaryRows)
			break
		}
		path := f.File
		if o.Report.URIPrefix != "" {
			path = o.Report.URIPrefix + "/" + path
		}
		loc := md(findings.Sanitize(path, 200))
		if f.Line > 0 {
			loc += fmt.Sprintf("\\:%d", f.Line)
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s: %s |\n", f.Severity, md(findings.Sanitize(f.RuleID, 50)), loc,
			md(findings.Sanitize(f.Title, 200)), md(findings.Sanitize(cmpOr(f.Detail, f.Description), 300)))
	}
	b.WriteString(suppressed)
	return b.String()
}

// suppressedSummary lists the findings accepted by ignore comments or the
// configuration, and counts those in the baseline, so that a suppression
// is never invisible in the pull request.
func suppressedSummary(r reporter.Report) string {
	if len(r.Suppressed) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n**%d suppressed finding(s)** (reported, not counted)", len(r.Suppressed))
	baseline := 0
	var rows []string
	for _, f := range r.Suppressed {
		if f.Suppression.Kind == findings.SuppressedByBaseline {
			baseline++
			continue
		}
		if len(rows) == maxSummaryRows {
			continue
		}
		path := f.File
		if r.URIPrefix != "" {
			path = r.URIPrefix + "/" + path
		}
		loc := md(findings.Sanitize(path, 200))
		if f.Line > 0 {
			loc += fmt.Sprintf("\\:%d", f.Line)
		}
		by := "configuration"
		if f.Suppression.Kind == findings.SuppressedByComment {
			by = fmt.Sprintf("ignore comment, line %d", f.Suppression.Line)
		}
		rows = append(rows, fmt.Sprintf("| %s | %s | %s | %s: %s |\n", f.Severity, md(findings.Sanitize(f.RuleID, 50)), loc, md(by), md(findings.Sanitize(f.Suppression.Reason, 200))))
	}
	if baseline > 0 {
		fmt.Fprintf(&b, "; %d in the baseline", baseline)
	}
	b.WriteString(".\n")
	if len(rows) > 0 {
		b.WriteString("\n| Severity | Rule | Location | Accepted by |\n|---|---|---|---|\n")
		b.WriteString(strings.Join(rows, ""))
	}
	return b.String()
}

// md escapes text for Markdown: every ASCII punctuation character gets a
// backslash, which GitHub-flavoured Markdown allows for all of them, so no
// link, image, emphasis, table cell or HTML tag can be formed, and
// autolinks such as "www.example.com" are broken up. Line breaks become
// spaces, so text cannot leave its table cell.
func md(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r':
			b.WriteByte(' ')
		case r < 0x80 && strings.ContainsRune("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~", r):
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func resultText(o *Outcome) string {
	switch o.Status {
	case ExitOK:
		if o.Inputs.FailOn == 0 {
			return "passed (fail-on: none)"
		}
		return "passed: no finding at or above " + strings.ToLower(o.Inputs.FailOn.String())
	case ExitFindings:
		return "failed: findings at or above " + strings.ToLower(o.Inputs.FailOn.String())
	}
	return "error"
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
