package rules

import (
	"regexp"
	"slices"
	"strings"
)

// Findings quote the text they are about. When that text holds a
// credential, the report must not become a second copy of it, so every
// excerpt and detail is redacted before it is printed, whichever rule
// produced it. Hiding a little too much is harmless; printing a key is not.

var (
	// "https://user:PASSWORD@host"
	urlPassword = regexp.MustCompile(`://[^/\s:@"'<>]+:([^/\s@"'<>]+)@`)

	// API_KEY=VALUE and "token": "VALUE". A value after a space, as in
	// "--password VALUE", is not tied to its name and is not covered.
	namedSecret = regexp.MustCompile(`(?i)[\w.-]*(?:token|secret|passw(?:or)?d|passwd|api[_-]?key|apikey|access[_-]?key|private[_-]?key|[_-]key\b|credentials?|cookie)[\w.-]*["']?\s*[:=]\s*["']?([^\s"'&,;]+)`)

	// "Authorization: Bearer VALUE"
	authScheme = regexp.MustCompile(`(?i)\b(?:bearer|basic|token)\s+([A-Za-z0-9._~+/=-]{8,})`)
)

// RedactSecrets replaces credentials in text with a redacted form, using the
// same detection as finding evidence. Callers that store or display text
// derived from scanned files use it as a second line of defence.
func RedactSecrets(text string) string { return redactSecrets(text) }

// span is a byte range of a credential and what to print instead.
type span struct {
	start, end  int
	replacement string
}

// secretSpans returns the credentials in text, sorted and not overlapping.
func secretSpans(text string) []span {
	var spans []span
	for _, loc := range secretFormat.FindAllStringIndex(text, -1) {
		spans = append(spans, span{loc[0], loc[1], redacted(text[loc[0]:loc[1]])})
	}
	for _, re := range []*regexp.Regexp{urlPassword, namedSecret, authScheme} {
		for _, loc := range re.FindAllStringSubmatchIndex(text, -1) {
			if value := text[loc[2]:loc[3]]; re == urlPassword || literalSecret(value) {
				spans = append(spans, span{loc[2], loc[3], "<redacted>"})
			}
		}
	}
	slices.SortFunc(spans, func(a, b span) int { return a.start - b.start })

	merged := spans[:0]
	for _, s := range spans {
		if n := len(merged); n > 0 && s.start < merged[n-1].end {
			merged[n-1].end = max(merged[n-1].end, s.end)
			merged[n-1].replacement = "<redacted>"
			continue
		}
		merged = append(merged, s)
	}
	return merged
}

// redactSecrets replaces every credential in text.
func redactSecrets(text string) string {
	return replaceSpans(text, secretSpans(text), 0)
}

// replaceSpans replaces the spans (relative to base) that fall inside text.
func replaceSpans(text string, spans []span, base int) string {
	var b strings.Builder
	last := 0
	for _, s := range spans {
		start, end := s.start-base, s.end-base
		if start < last || end > len(text) {
			continue
		}
		b.WriteString(text[last:start])
		b.WriteString(s.replacement)
		last = end
	}
	b.WriteString(text[last:])
	return b.String()
}
