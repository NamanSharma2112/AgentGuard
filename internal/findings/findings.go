// Package findings defines the result of a scan: what was detected, where,
// how serious it would be, and how sure the rule is. It has no knowledge of
// how findings are produced or presented.
package findings

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
)

// Severity is how much harm a finding could cause if it is a true positive.
// Higher values are more severe. The zero value is invalid, so a rule that
// forgets to set a severity is caught instead of silently becoming INFO.
type Severity int

const (
	SeverityInfo Severity = iota + 1
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

var severityNames = map[Severity]string{
	SeverityInfo:     "INFO",
	SeverityLow:      "LOW",
	SeverityMedium:   "MEDIUM",
	SeverityHigh:     "HIGH",
	SeverityCritical: "CRITICAL",
}

func (s Severity) String() string {
	if name, ok := severityNames[s]; ok {
		return name
	}
	return fmt.Sprintf("UNKNOWN(%d)", int(s))
}

// Valid reports whether s is one of the defined severities.
func (s Severity) Valid() bool {
	_, ok := severityNames[s]
	return ok
}

// AtLeast reports whether s is as severe as threshold or more.
func (s Severity) AtLeast(threshold Severity) bool {
	return s >= threshold
}

// ParseSeverity converts a name such as "high" to a Severity, ignoring case
// and surrounding spaces.
func ParseSeverity(text string) (Severity, error) {
	for s, name := range severityNames {
		if strings.EqualFold(strings.TrimSpace(text), name) {
			return s, nil
		}
	}
	return 0, fmt.Errorf("invalid severity %q: want one of critical, high, medium, low, info", text)
}

// Confidence is how likely a finding is to be a true positive.
// The zero value is invalid.
type Confidence int

const (
	ConfidenceLow Confidence = iota + 1
	ConfidenceMedium
	ConfidenceHigh
)

var confidenceNames = map[Confidence]string{
	ConfidenceLow:    "LOW",
	ConfidenceMedium: "MEDIUM",
	ConfidenceHigh:   "HIGH",
}

func (c Confidence) String() string {
	if name, ok := confidenceNames[c]; ok {
		return name
	}
	return fmt.Sprintf("UNKNOWN(%d)", int(c))
}

// Valid reports whether c is one of the defined confidence levels.
func (c Confidence) Valid() bool {
	_, ok := confidenceNames[c]
	return ok
}

// ParseConfidence converts a name such as "medium" to a Confidence.
func ParseConfidence(text string) (Confidence, error) {
	for c, name := range confidenceNames {
		if strings.EqualFold(strings.TrimSpace(text), name) {
			return c, nil
		}
	}
	return 0, fmt.Errorf("invalid confidence %q: want one of high, medium, low", text)
}

// Finding is one detected issue at one location.
type Finding struct {
	RuleID string
	Title  string
	// Description explains what the rule detects and why it matters.
	Description string
	// Detail explains this particular match, for example which character
	// was found. Like Evidence, it is sanitized.
	Detail     string
	Severity   Severity
	Confidence Confidence
	// File is relative to the scan root.
	File string
	// Line and Column are 1-based. Column counts Unicode code points, not
	// bytes. A Line of 0 means the finding applies to the whole file.
	Line   int
	Column int
	// Evidence is a short excerpt that has already been passed through
	// Sanitize, so it is safe to print.
	Evidence    string
	Remediation string

	// Fingerprint identifies the finding across scans (see
	// SetFingerprints). It is empty until set.
	Fingerprint string
	// Suppression, when set, says who accepted the finding and why. A
	// suppressed finding is still reported, but it does not count towards
	// a failing exit status.
	Suppression *Suppression
}

// Suppressed reports whether the finding was accepted and so does not
// count towards a failing exit status.
func (f Finding) Suppressed() bool { return f.Suppression != nil }

// SuppressionKind says what accepted a finding.
type SuppressionKind string

const (
	// SuppressedByComment is an agentguard-ignore comment in the file.
	SuppressedByComment SuppressionKind = "comment"
	// SuppressedByConfig is an ignore entry in the configuration file.
	SuppressedByConfig SuppressionKind = "config"
	// SuppressedByBaseline is a baseline of findings accepted earlier.
	SuppressedByBaseline SuppressionKind = "baseline"
)

// Suppression records who accepted a finding and why.
type Suppression struct {
	Kind SuppressionKind
	// Reason is the justification given, already sanitized.
	Reason string
	// Line is the line of the ignore comment, for SuppressedByComment.
	Line int
}

// SetFingerprints sets each finding's Fingerprint. fs must be in canonical
// order (see Normalize).
//
// A fingerprint hashes the rule, the file, and the normalized evidence and
// detail, plus the finding's position among identical findings in the
// file. Line numbers are left out on purpose, so a finding keeps its
// identity when lines above it are added or removed; changing the text a
// finding is about gives it a new identity. Evidence and detail are
// already redacted, so a fingerprint is never a hash of a secret alone.
func SetFingerprints(fs []Finding) {
	seen := make(map[string]int, len(fs))
	for i := range fs {
		f := &fs[i]
		key := strings.Join([]string{f.RuleID, filepath.ToSlash(f.File), normalizeSpace(f.Evidence), normalizeSpace(f.Detail)}, "\x00")
		n := seen[key]
		seen[key] = n + 1
		sum := sha256.Sum256([]byte(key + "\x00" + fmt.Sprint(n)))
		f.Fingerprint = hex.EncodeToString(sum[:])
	}
}

func normalizeSpace(s string) string { return strings.Join(strings.Fields(s), " ") }

// Normalize sorts findings into their canonical order (file, line, column,
// rule ID) and removes duplicates: findings from the same rule at the same
// location. It modifies and returns the given slice.
func Normalize(fs []Finding) []Finding {
	slices.SortFunc(fs, compare)
	return slices.CompactFunc(fs, func(a, b Finding) bool {
		return a.RuleID == b.RuleID && a.File == b.File && a.Line == b.Line && a.Column == b.Column
	})
}

func compare(a, b Finding) int {
	return cmp.Or(
		// Compare slash forms so the order is identical on every OS.
		strings.Compare(filepath.ToSlash(a.File), filepath.ToSlash(b.File)),
		cmp.Compare(a.Line, b.Line),
		cmp.Compare(a.Column, b.Column),
		strings.Compare(a.RuleID, b.RuleID),
		cmp.Compare(b.Severity, a.Severity), // tie-breakers keep the order total
		strings.Compare(a.Evidence, b.Evidence),
	)
}
