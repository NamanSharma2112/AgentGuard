package reporter

import (
	"bufio"
	"cmp"
	"fmt"
	"io"
	"strings"

	"github.com/NamanSharma2112/AgentGuard/internal/findings"
)

// Limits on how much of each field the terminal report prints. Evidence
// and details are already cut by the rules engine; these bound the fields
// that are not, such as file names, and are generous enough never to cut
// what the engine produced.
const (
	maxNameLength = 300 // file names, repository, rule IDs and titles
	maxTextLength = 600 // reasons, evidence and fixes
)

const separator = "------------------------------------------------"

// indent lines up a finding's fields under its title, past the severity
// column ("CRITICAL" plus a space).
const indent = "         "

// Terminal writes r as a plain-text report for a person to read. It uses
// no colors or other escape sequences, so the output is safe in any
// terminal, log file or CI console, and every field is sanitized again
// here: file names come from the scanned repository and rule titles from
// the user's configuration, and neither has been through the engine.
func Terminal(w io.Writer, r Report) error {
	b := bufio.NewWriter(w)

	fmt.Fprintln(b, "AgentGuard Security Report")
	fmt.Fprintln(b)
	fmt.Fprintf(b, "Repository: %s\n", name(r.Repository))
	fmt.Fprintf(b, "Files discovered: %d\n", r.FilesDiscovered)
	fmt.Fprintf(b, "Files scanned: %d\n", r.FilesScanned)
	fmt.Fprintln(b)

	for _, f := range r.Findings {
		writeFinding(b, f)
		fmt.Fprintln(b)
	}
	switch {
	case len(r.Findings) == 0 && r.Hidden > 0:
		fmt.Fprintf(b, "No findings at or above %s.\n\n", r.MinSeverity)
	case len(r.Findings) == 0:
		fmt.Fprintln(b, "No findings.")
		fmt.Fprintln(b)
	}
	writeSuppressed(b, r.Suppressed)

	fmt.Fprintln(b, separator)
	fmt.Fprintln(b, "Summary")
	fmt.Fprintln(b)
	counts := r.counts()
	for _, s := range severities {
		label := s.String()[:1] + strings.ToLower(s.String()[1:]) + ":"
		fmt.Fprintf(b, "%-10s%d\n", label, counts[s])
	}
	fmt.Fprintln(b)
	fmt.Fprintf(b, "Files scanned: %d\n", r.FilesScanned)
	fmt.Fprintf(b, "Total findings: %d\n", len(r.Findings))
	if r.Hidden > 0 {
		fmt.Fprintf(b, "Not shown: %d %s below %s\n",
			r.Hidden, plural(r.Hidden, "finding", "findings"), r.MinSeverity)
	}
	if n := len(r.Suppressed); n > 0 {
		fmt.Fprintf(b, "Suppressed: %d %s (not counted)\n", n, plural(n, "finding", "findings"))
	}
	if len(r.Findings) == 0 && r.Hidden == 0 {
		fmt.Fprintln(b)
		fmt.Fprintln(b, "No findings does not mean these files are safe: AgentGuard looks for")
		fmt.Fprintln(b, "known risky patterns and cannot recognize every attack.")
	}

	// bufio.Writer remembers the first write error, so checking Flush
	// is enough to catch a failure anywhere above.
	return b.Flush()
}

func writeFinding(b *bufio.Writer, f findings.Finding) {
	fmt.Fprintf(b, "%-8s %s  %s\n", f.Severity, name(f.RuleID), name(f.Title))
	field(b, "File", name(f.File))
	if f.Line > 0 {
		location := fmt.Sprint(f.Line)
		if f.Column > 0 {
			location += fmt.Sprintf(", column %d", f.Column)
		}
		field(b, "Line", location)
	}
	field(b, "Confidence", f.Confidence.String())
	field(b, "Reason", text(cmp.Or(f.Detail, f.Description)))
	if f.Evidence != "" {
		field(b, "Evidence", text(f.Evidence))
	}
	if f.Remediation != "" {
		field(b, "Fix", text(f.Remediation))
	}
}

// maxSuppressedListed bounds the suppressed findings listed one per line.
const maxSuppressedListed = 50

// writeSuppressed lists findings accepted by ignore comments or the
// configuration, one line each, so an ignore comment someone added cannot
// make a finding disappear without a trace. Findings accepted by a
// baseline are counted: a baseline can hold hundreds, and it was chosen
// explicitly by whoever ran the scan.
func writeSuppressed(b *bufio.Writer, fs []findings.Finding) {
	if len(fs) == 0 {
		return
	}
	fmt.Fprintln(b, "Suppressed (reported, not counted):")
	listed, baseline := 0, 0
	for _, f := range fs {
		if f.Suppression.Kind == findings.SuppressedByBaseline {
			baseline++
			continue
		}
		if listed++; listed <= maxSuppressedListed {
			fmt.Fprintf(b, "  %-8s %s  %s  %s\n", f.Severity, name(f.RuleID), location(f), suppressedBy(f.Suppression))
		}
	}
	if listed > maxSuppressedListed {
		fmt.Fprintf(b, "  ... and %d more\n", listed-maxSuppressedListed)
	}
	if baseline > 0 {
		fmt.Fprintf(b, "  %d %s in the baseline\n", baseline, plural(baseline, "finding", "findings"))
	}
	fmt.Fprintln(b)
}

func field(b *bufio.Writer, label, value string) {
	fmt.Fprintf(b, "%s%s: %s\n", indent, label, value)
}

func name(s string) string { return findings.Sanitize(s, maxNameLength) }
func text(s string) string { return findings.Sanitize(s, maxTextLength) }

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
