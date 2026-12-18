package action

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/NamanSharma2112/AgentGuard/internal/findings"
)

// GitHub runners treat some lines of a step's output as workflow commands
// (https://docs.github.com/actions/reference/workflow-commands-for-github-actions):
// "::error file=x,line=3::text" creates an annotation, and other commands
// can mask text, set outputs or stop the log. Text from the scanned
// repository must never become such a command. AgentGuard therefore:
//
//   - prints all other output, the report included, between
//     "::stop-commands::TOKEN" and "::TOKEN::", with an unpredictable
//     TOKEN, so the runner ignores commands in it;
//   - writes its own commands outside that block, with every value
//     escaped so it cannot end the command or start a new line.

// Annotation limits. GitHub shows at most 10 annotations of each level for
// a step and 50 for a job; beyond that they are dropped silently. The
// Action stays below the per-step limit and says how many it left out.
const maxAnnotationsPerLevel = 10

// newToken returns a random token for stop-commands. A variable so tests
// can fix it.
var newToken = func() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("agentguard: no randomness for a stop-commands token: " + err.Error())
	}
	return "agentguard-" + hex.EncodeToString(b)
}

// escapeData escapes the message of a workflow command, as GitHub's own
// toolkit does: '%' first, then carriage return and line feed.
func escapeData(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(s)
}

// escapeProperty escapes a property value (file=..., title=...), where
// ':' and ',' also have a meaning.
func escapeProperty(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ":", "%3A", ",", "%2C").Replace(s)
}

// command writes one workflow command line. Values must be plain text:
// they are sanitized (control and invisible characters shown as <U+XXXX>)
// and escaped here.
func command(w io.Writer, name string, props [][2]string, message string) {
	var b strings.Builder
	b.WriteString("::")
	b.WriteString(name)
	for i, p := range props {
		if i == 0 {
			b.WriteByte(' ')
		} else {
			b.WriteByte(',')
		}
		b.WriteString(p[0])
		b.WriteByte('=')
		b.WriteString(escapeProperty(p[1]))
	}
	b.WriteString("::")
	b.WriteString(escapeData(message))
	b.WriteByte('\n')
	io.WriteString(w, b.String())
}

// sanitizeKeepNewlines sanitizes each line of s for display, keeping the
// line breaks, which escapeData encodes.
func sanitizeKeepNewlines(s string, max int) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = findings.Sanitize(l, max)
	}
	return strings.Join(lines, "\n")
}

// annotationLevel maps a severity to an annotation command.
func annotationLevel(s findings.Severity) string {
	switch {
	case s.AtLeast(findings.SeverityHigh):
		return "error"
	case s.AtLeast(findings.SeverityMedium):
		return "warning"
	}
	return "notice"
}

// writeAnnotations writes one annotation per finding, up to the per-level
// limit, most severe first, and a notice for any left out. It returns how
// many were written.
//
// A file name with characters that cannot appear in an annotation's file
// property unchanged (control, invisible or bidirectional characters) is
// not linked: GitHub could not match the sanitized name to the file. The
// finding is still annotated, with the sanitized name in its text.
func writeAnnotations(w io.Writer, fs []findings.Finding, uriPrefix string) int {
	ordered := make([]findings.Finding, len(fs))
	copy(ordered, fs)
	// Stable: within a severity, keep the canonical file order.
	sortBySeverity(ordered)

	written := map[string]int{}
	left := 0
	for _, f := range ordered {
		level := annotationLevel(f.Severity)
		if written[level] >= maxAnnotationsPerLevel {
			left++
			continue
		}
		written[level]++

		path := f.File
		if uriPrefix != "" {
			path = uriPrefix + "/" + path
		}
		var props [][2]string
		linkable := path == findings.Sanitize(path, len(path)+1)
		if linkable {
			props = append(props, [2]string{"file", path})
			if f.Line > 0 {
				props = append(props, [2]string{"line", strconv.Itoa(f.Line)})
				if f.Column > 0 {
					props = append(props, [2]string{"col", strconv.Itoa(f.Column)})
				}
			}
		}
		props = append(props, [2]string{"title",
			findings.Sanitize(fmt.Sprintf("%s [%s] %s", f.RuleID, f.Severity, f.Title), 200)})

		// Each piece is sanitized on its own, so a line break inside one
		// shows as \n; only the break before the remediation is real.
		msg := findings.Sanitize(cmpOr(f.Detail, f.Description), 600)
		if !linkable {
			msg = "In " + findings.Sanitize(path, 300) + location(f) + ": " + msg
		}
		if f.Remediation != "" {
			msg += "\n\nRemediation: " + findings.Sanitize(f.Remediation, 600)
		}
		command(w, level, props, msg)
	}
	if left > 0 {
		command(w, "notice", [][2]string{{"title", "AgentGuard"}},
			fmt.Sprintf("%d more finding(s) are not shown as annotations, because GitHub limits annotations per step. "+
				"See the job summary or the SARIF report for every finding.", left))
	}
	return len(fs) - left
}

func location(f findings.Finding) string {
	if f.Line == 0 {
		return ""
	}
	return fmt.Sprintf(" line %d", f.Line)
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// sortBySeverity orders findings from most to least severe, keeping the
// existing (canonical) order within a severity.
func sortBySeverity(fs []findings.Finding) {
	slices.SortStableFunc(fs, func(a, b findings.Finding) int { return cmp.Compare(b.Severity, a.Severity) })
}

// writeOutputs appends the step outputs to the file GitHub names in
// GITHUB_OUTPUT. Each value is written in the multi-line form
//
//	name<<DELIMITER
//	value
//	DELIMITER
//
// with a random delimiter, so no value, a file path included, can end
// early and set another output.
func writeOutputs(path string, outputs [][2]string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		return fmt.Errorf("write step outputs: %w", err)
	}
	var b strings.Builder
	for _, o := range outputs {
		delim := "ghadelimiter_" + newToken()
		if strings.Contains(o[1], delim) {
			return fmt.Errorf("write step outputs: value of %s contains the delimiter", o[0])
		}
		fmt.Fprintf(&b, "%s<<%s\n%s\n%s\n", o[0], delim, o[1], delim)
	}
	_, werr := f.WriteString(b.String())
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return fmt.Errorf("write step outputs: %w", werr)
	}
	return nil
}
