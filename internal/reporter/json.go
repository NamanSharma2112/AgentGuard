package reporter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/NamanSharma2112/AgentGuard/internal/findings"
)

// SchemaVersion is the version of the JSON report format. It changes only
// when a field is removed or its meaning changes; adding a field does not
// change it. docs/json-schema.md describes every field.
const SchemaVersion = 1

type jsonReport struct {
	SchemaVersion int           `json:"schema_version"`
	Tool          string        `json:"tool"`
	Version       string        `json:"version"`
	Repository    string        `json:"repository"`
	Summary       jsonSummary   `json:"summary"`
	Findings      []jsonFinding `json:"findings"`
	Suppressed    []jsonFinding `json:"suppressed"`
}

type jsonSummary struct {
	FilesDiscovered int        `json:"files_discovered"`
	FilesScanned    int        `json:"files_scanned"`
	TotalFindings   int        `json:"total_findings"`
	HiddenFindings  int        `json:"hidden_findings"`
	Suppressed      int        `json:"suppressed_findings"`
	MinimumSeverity string     `json:"minimum_severity"`
	BySeverity      jsonCounts `json:"by_severity"`
}

// jsonCounts is a struct rather than a map so the keys keep this order;
// encoding/json would sort map keys alphabetically.
type jsonCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
}

type jsonFinding struct {
	RuleID      string `json:"rule_id"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Detail      string `json:"detail"`
	Severity    string `json:"severity"`
	Confidence  string `json:"confidence"`
	File        string `json:"file"`
	Line        int    `json:"line"`
	Column      int    `json:"column"`
	Evidence    string `json:"evidence"`
	Remediation string `json:"remediation"`
	Fingerprint string `json:"fingerprint"`
	// Suppression is set only in the "suppressed" list.
	Suppression *jsonSuppression `json:"suppression,omitempty"`
}

type jsonSuppression struct {
	Kind   string `json:"kind"`           // "comment", "config" or "baseline"
	Reason string `json:"reason"`         // the justification given
	Line   int    `json:"line,omitempty"` // the ignore comment's line
}

// JSON writes r as one JSON document followed by a newline, and nothing
// else: no progress messages, colors or other terminal formatting.
//
// Strings are written faithfully (a file name is the real file name), but
// any character that could act on a terminal or hide text is written as a
// \u escape, so printing the raw JSON is as safe as printing the terminal
// report. A JSON parser turns the escapes back into the original text.
func JSON(w io.Writer, r Report) error {
	c := r.counts()
	out := jsonReport{
		SchemaVersion: SchemaVersion,
		Tool:          r.Tool,
		Version:       r.Version,
		Repository:    r.Repository,
		Summary: jsonSummary{
			FilesDiscovered: r.FilesDiscovered,
			FilesScanned:    r.FilesScanned,
			TotalFindings:   len(r.Findings),
			HiddenFindings:  r.Hidden,
			Suppressed:      len(r.Suppressed),
			MinimumSeverity: lower(r.MinSeverity),
			BySeverity: jsonCounts{
				Critical: c[findings.SeverityCritical],
				High:     c[findings.SeverityHigh],
				Medium:   c[findings.SeverityMedium],
				Low:      c[findings.SeverityLow],
				Info:     c[findings.SeverityInfo],
			},
		},
		Findings:   make([]jsonFinding, 0, len(r.Findings)), // [] rather than null when empty
		Suppressed: make([]jsonFinding, 0, len(r.Suppressed)),
	}
	for _, f := range r.Findings {
		out.Findings = append(out.Findings, toJSON(f))
	}
	for _, f := range r.Suppressed {
		out.Suppressed = append(out.Suppressed, toJSON(f))
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	// The report is never embedded in HTML, and escaping < and > would
	// turn the sanitizer's "<U+200B>" markers into "<U+200B>".
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		return fmt.Errorf("encode JSON report: %w", err)
	}
	_, err := w.Write(escapeUnsafe(buf.Bytes()))
	return err
}

func toJSON(f findings.Finding) jsonFinding {
	jf := jsonFinding{
		RuleID:      f.RuleID,
		Title:       f.Title,
		Description: f.Description,
		Detail:      f.Detail,
		Severity:    lower(f.Severity),
		Confidence:  strings.ToLower(f.Confidence.String()),
		File:        f.File,
		Line:        f.Line,
		Column:      f.Column,
		Evidence:    f.Evidence,
		Remediation: f.Remediation,
		Fingerprint: f.Fingerprint,
	}
	if s := f.Suppression; s != nil {
		jf.Suppression = &jsonSuppression{Kind: string(s.Kind), Reason: s.Reason, Line: s.Line}
	}
	return jf
}

// escapeUnsafe rewrites every character in encoded JSON that
// findings.NeedsEscape flags as a \u escape (a surrogate pair above
// U+FFFF). encoding/json already escapes C0 controls and U+2028/U+2029
// inside strings, but leaves DEL, C1 controls, bidirectional and
// zero-width characters raw. Outside strings, JSON contains only ASCII
// punctuation, digits, letters, spaces and newlines, so every character
// rewritten here is inside a string, where a \u escape is valid and
// decodes to the same character.
func escapeUnsafe(data []byte) []byte {
	var out bytes.Buffer
	out.Grow(len(data))
	for i := 0; i < len(data); {
		r, size := utf8.DecodeRune(data[i:])
		switch {
		case r == '\n' || r == ' ':
			// Structural whitespace from the encoder's indentation;
			// inside strings these are already "\n" or a plain space.
			out.WriteRune(r)
		case findings.NeedsEscape(r):
			if r1, r2 := utf16.EncodeRune(r); r1 != utf8.RuneError {
				fmt.Fprintf(&out, `\u%04x\u%04x`, r1, r2)
			} else {
				fmt.Fprintf(&out, `\u%04x`, r)
			}
		default:
			out.Write(data[i : i+size])
		}
		i += size
	}
	return out.Bytes()
}

func lower(s findings.Severity) string { return strings.ToLower(s.String()) }
