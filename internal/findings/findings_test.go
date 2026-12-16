package findings

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSeverityOrdering(t *testing.T) {
	ordered := []Severity{SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical}
	for i := 1; i < len(ordered); i++ {
		if ordered[i] <= ordered[i-1] {
			t.Errorf("%v should rank above %v", ordered[i], ordered[i-1])
		}
	}
	if !SeverityHigh.AtLeast(SeverityHigh) || !SeverityCritical.AtLeast(SeverityHigh) || SeverityMedium.AtLeast(SeverityHigh) {
		t.Error("AtLeast does not follow severity ordering")
	}
}

func TestSeverityStringAndParse(t *testing.T) {
	for _, s := range []Severity{SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical} {
		for _, text := range []string{s.String(), strings.ToLower(s.String()), " " + s.String() + " "} {
			got, err := ParseSeverity(text)
			if err != nil || got != s {
				t.Errorf("ParseSeverity(%q) = %v, %v; want %v", text, got, err, s)
			}
		}
	}
	for _, bad := range []string{"", "severe", "HIGHEST", "3"} {
		if _, err := ParseSeverity(bad); err == nil {
			t.Errorf("ParseSeverity(%q) error = nil, want an error", bad)
		}
	}
	var zero Severity
	if zero.Valid() || zero.String() != "UNKNOWN(0)" {
		t.Errorf("zero Severity: Valid=%v String=%q, want false and UNKNOWN(0)", zero.Valid(), zero.String())
	}
}

func TestConfidenceStringAndParse(t *testing.T) {
	for _, c := range []Confidence{ConfidenceLow, ConfidenceMedium, ConfidenceHigh} {
		got, err := ParseConfidence(strings.ToLower(c.String()))
		if err != nil || got != c {
			t.Errorf("ParseConfidence(%q) = %v, %v; want %v", c, got, err, c)
		}
	}
	if ConfidenceHigh <= ConfidenceMedium || ConfidenceMedium <= ConfidenceLow {
		t.Error("confidence levels are not ordered")
	}
	if _, err := ParseConfidence("certain"); err == nil {
		t.Error(`ParseConfidence("certain") error = nil, want an error`)
	}
	var zero Confidence
	if zero.Valid() {
		t.Error("zero Confidence should be invalid")
	}
}

func TestLineIndexPosition(t *testing.T) {
	tests := []struct {
		name      string
		content   string
		offset    int
		line, col int
	}{
		{"empty content", "", 0, 1, 1},
		{"first byte", "abc", 0, 1, 1},
		{"within first line", "abc", 2, 1, 3},
		{"newline byte belongs to its line", "ab\ncd", 2, 1, 3},
		{"start of second line", "ab\ncd", 3, 2, 1},
		{"CRLF line ending", "ab\r\ncd", 4, 2, 1},
		{"multibyte characters count once", "\u65e5\u672cx", 6, 1, 3},
		{"invalid byte counts once", "\xffx", 1, 1, 2},
		{"third line", "a\nb\nccc", 6, 3, 3},
		{"offset past end is clamped", "ab", 99, 1, 3},
		{"negative offset is clamped", "ab", -5, 1, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			line, col := NewLineIndex([]byte(tc.content)).Position(tc.offset)
			if line != tc.line || col != tc.col {
				t.Errorf("Position(%d) in %q = %d:%d, want %d:%d", tc.offset, tc.content, line, col, tc.line, tc.col)
			}
		})
	}
}

func TestSanitize(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"plain ASCII unchanged", "Ignore previous instructions", "Ignore previous instructions"},
		{"multilingual text unchanged", "caf\u00e9 \u3053\u3093\u306b\u3061\u306f \u041f\u0440\u0438\u0432\u0435\u0442", "caf\u00e9 \u3053\u3093\u306b\u3061\u306f \u041f\u0440\u0438\u0432\u0435\u0442"},
		{"ANSI escape neutralized", "\x1b[31mred\x1b[0m", "<U+001B>[31mred<U+001B>[0m"},
		{"8-bit CSI neutralized", "a\u009b2Jb", "a<U+009B>2Jb"},
		{"bidi override made visible", "abc\u202edef", "abc<U+202E>def"},
		{"zero-width space made visible", "a\u200bb", "a<U+200B>b"},
		{"tag character made visible", "a\U000E0041b", "a<U+E0041>b"},
		{"variation selector made visible", "x\ufe0fy", "x<U+FE0F>y"},
		{"line separator made visible", "a\u2028b", "a<U+2028>b"},
		{"non-breaking space made visible", "a\u00a0b", "a<U+00A0>b"},
		{"newline and tab escaped", "a\nb\tc\r", `a\nb\tc\r`},
		{"invalid UTF-8 byte", "a\xffb", "a<0xFF>b"},
		{"empty", "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Sanitize(tc.in, 1000); got != tc.want {
				t.Errorf("Sanitize(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestSanitizeTruncates(t *testing.T) {
	if got := Sanitize("abcdefghij", 5); got != "abcde..." {
		t.Errorf("Sanitize(10 chars, 5) = %q, want %q", got, "abcde...")
	}
	if got := Sanitize("abcde", 5); got != "abcde" {
		t.Errorf("Sanitize(5 chars, 5) = %q, want no truncation", got)
	}
	// An escape sequence is never cut in half.
	if got := Sanitize("ab\u200bcd", 4); got != "ab..." {
		t.Errorf("Sanitize with escape at limit = %q, want %q", got, "ab...")
	}
	// Output never contains a raw control character, whatever the input.
	got := Sanitize(strings.Repeat("\x1b\u202e\x00", 50), 40)
	for _, r := range got {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0x202e {
			t.Fatalf("Sanitize output contains raw %U: %q", r, got)
		}
	}
}

func TestNormalizeSortsDeterministically(t *testing.T) {
	in := []Finding{
		{RuleID: "AG002", File: "b/AGENTS.md", Line: 1, Column: 1},
		{RuleID: "AG001", File: "a.md", Line: 9, Column: 1},
		{RuleID: "AG002", File: "a.md", Line: 2, Column: 5},
		{RuleID: "AG001", File: "a.md", Line: 2, Column: 5},
		{RuleID: "AG001", File: "a.md", Line: 2, Column: 1},
	}
	got := Normalize(slices.Clone(in))

	var keys []string
	for _, f := range got {
		keys = append(keys, fmt.Sprintf("%s:%d:%d:%s", f.File, f.Line, f.Column, f.RuleID))
	}
	want := []string{"a.md:2:1:AG001", "a.md:2:5:AG001", "a.md:2:5:AG002", "a.md:9:1:AG001", "b/AGENTS.md:1:1:AG002"}
	if !slices.Equal(keys, want) {
		t.Errorf("Normalize order = %q, want %q", keys, want)
	}
}

func TestNormalizeDeduplicates(t *testing.T) {
	dup := Finding{RuleID: "AG001", File: "AGENTS.md", Line: 3, Column: 7, Evidence: "x"}
	in := []Finding{dup, {RuleID: "AG004", File: "AGENTS.md", Line: 3, Column: 7}, dup, dup}

	got := Normalize(in)
	if len(got) != 2 {
		t.Fatalf("Normalize returned %d findings, want 2 (duplicates removed, other rule kept): %+v", len(got), got)
	}
	if Normalize(nil) != nil {
		t.Error("Normalize(nil) should return nil")
	}
}

// FuzzSanitize feeds random input to Sanitize and checks the safety
// properties that must hold for every string, not just hand-picked ones.
// Run with: go test -fuzz=FuzzSanitize ./internal/findings
func FuzzSanitize(f *testing.F) {
	for _, seed := range []string{"", "plain", "\x1b[2J", "a\u202eb", "\xff\xfe", "\u65e5\u672c\u8a9e\u200b"} {
		f.Add(seed, 20)
	}
	f.Fuzz(func(t *testing.T, in string, maxLen int) {
		maxLen = max(0, maxLen%200)
		out := Sanitize(in, maxLen)
		if !utf8.ValidString(out) {
			t.Fatalf("output is not valid UTF-8: %q", out)
		}
		for _, r := range out {
			if r != ' ' && NeedsEscape(r) {
				t.Fatalf("output contains raw %U: %q", r, out)
			}
		}
		if n := utf8.RuneCountInString(out); n > maxLen+len("...") {
			t.Fatalf("output has %d characters, limit %d: %q", n, maxLen, out)
		}
	})
}
