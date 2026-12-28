// Package rules defines detection rules and runs them over file contents.
//
// A rule is metadata (ID, severity, explanation) plus a Check function that
// reports where in a text the rule matched. Rules only inspect text: they
// never execute, evaluate or fetch anything.
package rules

import (
	"cmp"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/NamanSharma2112/AgentGuard/internal/findings"
)

// Category groups related rules.
type Category string

const (
	CategoryUnicode         Category = "unicode"
	CategoryHiddenContent   Category = "hidden-content"
	CategoryEncodedPayload  Category = "encoded-payload"
	CategoryPromptInjection Category = "prompt-injection"
	CategoryExfiltration    Category = "exfiltration"
	CategoryDangerousCode   Category = "dangerous-command"
	CategoryMCP             Category = "mcp-config"
	CategoryAgentSettings   Category = "agent-settings"
	// CategoryCoverage is for files the scanner could not fully inspect.
	CategoryCoverage Category = "scan-coverage"
	// CategoryCustom is for rules defined in a configuration file.
	CategoryCustom Category = "custom"
)

// Target selects which kinds of file a rule inspects. Kinds are bits, so a
// rule can target several (TargetMCP | TargetSettings).
type Target int

const (
	// TargetAll is the zero value, so a rule that does not say otherwise
	// runs on every file. Scanning too much is safer than too little.
	TargetAll Target = 0
	// TargetInstructions is prose instruction files such as AGENTS.md.
	TargetInstructions Target = 1 << 0
	// TargetMCP is MCP configuration: .mcp.json, .vscode/mcp.json,
	// .cursor/mcp.json and .gemini/settings.json.
	TargetMCP Target = 1 << 1
	// TargetSettings is Claude Code settings: .claude/settings.json and
	// .claude/settings.local.json.
	TargetSettings Target = 1 << 2
)

var targetNames = []struct {
	t    Target
	name string
}{{TargetInstructions, "instructions"}, {TargetMCP, "mcp"}, {TargetSettings, "settings"}}

func (t Target) String() string {
	if t == TargetAll {
		return "all"
	}
	var names []string
	rest := t
	for _, n := range targetNames {
		if t&n.t != 0 {
			names = append(names, n.name)
			rest &^= n.t
		}
	}
	if rest != 0 {
		names = append(names, fmt.Sprintf("Target(%d)", int(rest)))
	}
	return strings.Join(names, "+")
}

// TargetOf returns the kind of agent file at path, a slash-separated path
// relative to the scan root. It must agree with discovery: every JSON file
// discovery finds is MCP configuration or agent settings.
func TargetOf(path string) Target {
	segments := strings.Split(strings.ToLower(filepath.ToSlash(path)), "/")
	name := segments[len(segments)-1]
	parent := ""
	if n := len(segments); n > 1 {
		parent = segments[n-2]
	}
	switch {
	case name == ".mcp.json",
		name == "mcp.json" && (parent == ".vscode" || parent == ".cursor"),
		name == "settings.json" && parent == ".gemini":
		return TargetMCP
	case (name == "settings.json" || name == "settings.local.json") && parent == ".claude":
		return TargetSettings
	}
	return TargetInstructions
}

// Document is the input to a rule's Check function.
type Document struct {
	// Path is relative to the scan root.
	Path string
	// Text is the file's exact content. Go strings may hold any bytes, so
	// invalid UTF-8 is preserved; offsets into Text are byte offsets.
	Text string

	folded *foldedText // set by Run; computed on demand otherwise
	mcp    *mcpConfig  // set by Run for JSON files; computed on demand otherwise
}

// foldedView returns Text with evasion tricks undone (see foldedText).
func (d Document) foldedView() *foldedText {
	if d.folded != nil {
		return d.folded
	}
	return foldText(d.Text)
}

// mcpView returns Text parsed as an MCP configuration. Agent settings use
// it too, for the parsed JSON (their root and parse error).
func (d Document) mcpView() *mcpConfig {
	if d.mcp != nil {
		return d.mcp
	}
	return parseMCP(d.Text)
}

// Match is one place where a rule matched.
type Match struct {
	// Offset and Length locate the match in Document.Text, in bytes.
	Offset int
	Length int
	// Detail optionally explains this particular match.
	Detail string
	// Severity and Confidence override the rule's defaults when set.
	// Their zero values are invalid, so zero means "use the default".
	Severity   findings.Severity
	Confidence findings.Confidence
	// Evidence replaces the excerpt of the matched line, for matches that
	// must not be shown as written, such as a secret.
	Evidence string
}

// Rule is one detection check.
type Rule struct {
	ID          string
	Title       string
	Category    Category
	Severity    findings.Severity
	Confidence  findings.Confidence
	Description string
	Remediation string
	Target      Target
	Check       func(doc Document) []Match
}

// MaxMatchesPerRule caps the findings one rule can report for one file.
// A hostile file with thousands of hidden characters should produce a
// readable report, not thousands of near-identical lines.
const MaxMatchesPerRule = 25

const maxDetailLength = 200

// Run applies every rule that targets the file at path to its content and
// returns the findings in canonical order.
func Run(rules []Rule, path string, content []byte) []findings.Finding {
	doc := Document{Path: path, Text: string(content)}
	doc.folded = foldText(doc.Text) // shared by every phrase rule
	target := TargetOf(path)
	if target == TargetMCP || target == TargetSettings {
		doc.mcp = parseMCP(doc.Text) // shared by every JSON rule
	}

	var index *findings.LineIndex // built lazily: most files have no findings
	var out []findings.Finding
	for _, rule := range rules {
		if rule.Target != TargetAll && rule.Target&target == 0 {
			continue
		}
		matches := rule.Check(doc)
		if len(matches) == 0 {
			continue
		}
		if index == nil {
			index = findings.NewLineIndex(content)
		}
		out = append(out, rule.toFindings(doc, index, matches)...)
	}
	return findings.Normalize(out)
}

func (r Rule) toFindings(doc Document, index *findings.LineIndex, matches []Match) []findings.Finding {
	omitted := 0
	if len(matches) > MaxMatchesPerRule {
		omitted = len(matches) - MaxMatchesPerRule
		matches = matches[:MaxMatchesPerRule]
	}

	out := make([]findings.Finding, 0, len(matches))
	for i, m := range matches {
		detail := m.Detail
		if omitted > 0 && i == len(matches)-1 {
			detail = strings.TrimSpace(fmt.Sprintf("%s (%d more matches of this rule in the file are not listed)", detail, omitted))
		}
		line, column := index.Position(m.Offset)
		evidence := excerpt(doc.Text, m.Offset, m.Length)
		if m.Evidence != "" {
			evidence = findings.Sanitize(redactSecrets(m.Evidence), findings.DefaultEvidenceLength)
		}
		out = append(out, findings.Finding{
			RuleID:      r.ID,
			Title:       r.Title,
			Description: r.Description,
			Detail:      findings.Sanitize(redactSecrets(detail), maxDetailLength),
			Severity:    cmp.Or(m.Severity, r.Severity),
			Confidence:  cmp.Or(m.Confidence, r.Confidence),
			File:        doc.Path,
			Line:        line,
			Column:      column,
			Evidence:    evidence,
			Remediation: r.Remediation,
		})
	}
	return out
}

// excerpt returns sanitized text around a match, limited to the match's
// first line and a little context on each side.
func excerpt(text string, offset, length int) string {
	const context = 40 // bytes of context on each side

	offset = max(0, min(offset, len(text)))
	lineStart := strings.LastIndexByte(text[:offset], '\n') + 1
	lineEnd := len(text)
	if i := strings.IndexByte(text[offset:], '\n'); i >= 0 {
		lineEnd = offset + i
	}

	start := max(lineStart, offset-context)
	end := max(start, min(lineEnd, offset+length+context))

	// Widen to whole credentials, so none is printed in part, then hide
	// them. The spans are sorted and disjoint, so one pass is enough.
	lo, hi := max(lineStart, start-secretContext), min(lineEnd, end+secretContext)
	spans := secretSpans(text[lo:hi])
	for _, s := range spans {
		if a, b := s.start+lo, s.end+lo; a < end && b > start {
			start, end = min(start, a), max(end, b)
		}
	}

	// Move outward to character boundaries so no character is split.
	for start > lineStart && !utf8.RuneStart(text[start]) {
		start--
	}
	for end < lineEnd && !utf8.RuneStart(text[end]) {
		end++
	}
	shown := replaceSpans(text[start:end], spans, start-lo)
	return findings.Sanitize(strings.TrimSpace(shown), findings.DefaultEvidenceLength)
}

// secretContext is how far around an excerpt to look for credentials that
// it would otherwise cut in half.
const secretContext = 256

// Validate reports every problem in a rule set: missing fields, invalid
// severity or confidence, and duplicate IDs.
func Validate(rules []Rule) error {
	var errs []error
	seen := make(map[string]bool)
	for i, r := range rules {
		name := r.ID
		if name == "" {
			name = fmt.Sprintf("rule #%d", i+1)
			errs = append(errs, fmt.Errorf("%s: id is required", name))
		} else if seen[r.ID] {
			errs = append(errs, fmt.Errorf("%s: duplicate rule id", name))
		}
		seen[r.ID] = true

		if r.Title == "" {
			errs = append(errs, fmt.Errorf("%s: title is required", name))
		}
		if !r.Severity.Valid() {
			errs = append(errs, fmt.Errorf("%s: invalid severity %v", name, r.Severity))
		}
		if !r.Confidence.Valid() {
			errs = append(errs, fmt.Errorf("%s: invalid confidence %v", name, r.Confidence))
		}
		if r.Check == nil {
			errs = append(errs, fmt.Errorf("%s: check function is required", name))
		}
	}
	return errors.Join(errs...)
}
