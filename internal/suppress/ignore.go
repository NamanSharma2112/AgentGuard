package suppress

import (
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/NamanSharma2112/AgentGuard/internal/findings"
)

// Ignore is an ignore entry from the configuration: findings of these
// rules, in files matching these paths, are accepted for this reason.
type Ignore struct {
	// Rules are rule IDs, compared case-insensitively.
	Rules []string
	// Paths are patterns (see MatchPath). Empty means every file.
	Paths []string
	// Reason is required and shown with every finding it covers.
	Reason string
}

// ApplyIgnores marks the findings that ignore entries cover as suppressed.
// Findings that are already suppressed keep their first suppression.
func ApplyIgnores(fs []findings.Finding, ignores []Ignore) {
	for i := range fs {
		f := &fs[i]
		if f.Suppressed() {
			continue
		}
		for _, ig := range ignores {
			if !names(ig.Rules, f.RuleID) || !matchAny(ig.Paths, f.File) {
				continue
			}
			f.Suppression = &findings.Suppression{Kind: findings.SuppressedByConfig, Reason: ig.Reason}
			break
		}
	}
}

func matchAny(patterns []string, file string) bool {
	if len(patterns) == 0 {
		return true
	}
	for _, p := range patterns {
		if MatchPath(p, file) {
			return true
		}
	}
	return false
}

// CheckPattern reports whether p is a usable path pattern: relative,
// slash-separated, without "." or ".." segments, with valid wildcards.
func CheckPattern(p string) error {
	switch {
	case p == "":
		return errors.New("the pattern is empty")
	case strings.HasPrefix(p, "/") || strings.Contains(p, `\`) || (len(p) > 1 && p[1] == ':'):
		return errors.New("use a path relative to the scanned directory, with forward slashes")
	case len(p) > 300:
		return errors.New("the pattern is longer than 300 bytes")
	}
	for _, seg := range strings.Split(p, "/") {
		switch {
		case seg == "" || seg == "." || seg == "..":
			return fmt.Errorf("the pattern has an empty, \".\" or \"..\" segment")
		case seg == "**":
		case strings.Contains(seg, "**"):
			return errors.New("** must be a whole segment, as in docs/**/*.md")
		default:
			if _, err := path.Match(seg, ""); err != nil {
				return fmt.Errorf("invalid wildcard in %q", seg)
			}
		}
	}
	return nil
}

// MatchPath reports whether file, slash-separated and relative to the scan
// root, matches pattern. "*" and "?" match within one path segment, "**"
// matches any number of segments (none included), and "[...]" matches a
// set of characters. Matching is case-sensitive. A pattern that fails
// CheckPattern matches nothing.
func MatchPath(pattern, file string) bool {
	if CheckPattern(pattern) != nil {
		return false
	}
	return matchSegments(strings.Split(pattern, "/"), strings.Split(file, "/"))
}

func matchSegments(pat, segs []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			for i := 0; i <= len(segs); i++ {
				if matchSegments(pat[1:], segs[i:]) {
					return true
				}
			}
			return false
		}
		if len(segs) == 0 {
			return false
		}
		if ok, _ := path.Match(pat[0], segs[0]); !ok {
			return false
		}
		pat, segs = pat[1:], segs[1:]
	}
	return len(segs) == 0
}

// ApplySeverity changes the severity of findings whose rule has an
// override. Keys are rule IDs, compared case-insensitively.
func ApplySeverity(fs []findings.Finding, overrides map[string]findings.Severity) {
	if len(overrides) == 0 {
		return
	}
	upper := make(map[string]findings.Severity, len(overrides))
	for id, s := range overrides {
		upper[strings.ToUpper(id)] = s
	}
	for i := range fs {
		if s, ok := upper[strings.ToUpper(fs[i].RuleID)]; ok {
			fs[i].Severity = s
		}
	}
}
