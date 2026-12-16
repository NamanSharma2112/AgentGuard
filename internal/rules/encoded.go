package rules

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/NamanSharma2112/AgentGuard/internal/findings"
)

// Encoded-payload rules find blocks of Base64 or hex, decode them in
// memory, and check whether the result is readable text carrying an
// instruction. Decoded bytes are only ever inspected as text: they are
// never executed, written anywhere or decoded without limit.

const (
	// maxEncodedChars caps how much of one block is decoded.
	maxEncodedChars = 16 << 10
	// maxDecodeLayers stops "Base64 of Base64 of ..." from being unwrapped
	// forever.
	maxDecodeLayers = 2
	// minPrintableRatio separates decoded text from random binary data,
	// such as a hash that happens to use only Base64 characters.
	minPrintableRatio = 0.95
)

// encoding describes one way of encoding text.
type encoding struct {
	name string
	// pattern finds candidate blocks in ordinary text. Its minimum length
	// (40 characters for Base64) keeps short tokens such as IDs out.
	pattern *regexp.Regexp
	// nested finds shorter blocks inside text that was itself decoded,
	// where there is no ordinary text to cause noise.
	nested *regexp.Regexp
	decode func(string) ([]byte, bool)
	// reportPlain reports decoded text even when it carries no instruction.
	// Off for percent-encoding, which legitimately appears in URLs.
	reportPlain bool
}

var (
	base64Encoding = encoding{
		name:        "Base64",
		pattern:     regexp.MustCompile(`[A-Za-z0-9+/_-]{40,}={0,2}`),
		nested:      regexp.MustCompile(`[A-Za-z0-9+/_-]{16,}={0,2}`),
		decode:      decodeBase64,
		reportPlain: true,
	}
	hexEncodings = []encoding{
		{
			name:    "hex",
			pattern: regexp.MustCompile(`\b(?:[0-9a-fA-F]{2}){20,}\b`), nested: regexp.MustCompile(`\b(?:[0-9a-fA-F]{2}){8,}\b`),
			decode: decodeHexDigits, reportPlain: true,
		},
		{
			name:    `\x-escaped`,
			pattern: regexp.MustCompile(`(?:\\x[0-9a-fA-F]{2}){8,}`), nested: regexp.MustCompile(`(?:\\x[0-9a-fA-F]{2}){4,}`),
			decode: decodeEscapedHex, reportPlain: true,
		},
		{
			name:    "percent-encoded",
			pattern: regexp.MustCompile(`(?:%[0-9a-fA-F]{2}){8,}`), nested: regexp.MustCompile(`(?:%[0-9a-fA-F]{2}){4,}`),
			decode: decodeEscapedHex,
		},
	}
	allEncodings = append([]encoding{base64Encoding}, hexEncodings...)
)

var ruleBase64Payload = Rule{
	ID:          "AG301",
	Title:       "Base64-encoded text",
	Category:    CategoryEncodedPayload,
	Severity:    findings.SeverityLow,
	Confidence:  findings.ConfidenceLow,
	Description: "A Base64 block decodes to readable text. Encoding hides the text from reviewers while agents can decode it; severity rises to HIGH when the decoded text contains an instruction.",
	Remediation: "Decode the block, review it, and replace it with plain text if it is legitimate.",
	Check:       encodedChecker(base64Encoding),
}

var ruleHexPayload = Rule{
	ID:          "AG302",
	Title:       "Hex- or escape-encoded text",
	Category:    CategoryEncodedPayload,
	Severity:    findings.SeverityLow,
	Confidence:  findings.ConfidenceLow,
	Description: "A hex, \\x-escaped or percent-encoded block decodes to readable text. Severity rises to HIGH when the decoded text contains an instruction.",
	Remediation: "Decode the block, review it, and replace it with plain text if it is legitimate.",
	Check:       encodedChecker(hexEncodings...),
}

func encodedChecker(encodings ...encoding) func(Document) []Match {
	return func(doc Document) []Match {
		var matches []Match
		for _, enc := range encodings {
			for _, loc := range enc.pattern.FindAllStringIndex(doc.Text, -1) {
				text, ok := decodeToText(enc, doc.Text[loc[0]:loc[1]])
				if !ok {
					continue
				}
				if m, ok := assessDecoded(enc, text); ok {
					m.Offset, m.Length = loc[0], loc[1]-loc[0]
					matches = append(matches, m)
				}
			}
		}
		return matches
	}
}

// assessDecoded decides how serious a decoded block is, looking one layer
// deeper if the decoded text is itself encoded.
func assessDecoded(enc encoding, text string) (Match, bool) {
	layers := enc.name
	for depth := 1; ; depth++ {
		if s, _, _, ok := strongestSignal(text); ok {
			m := Match{
				Detail:     fmt.Sprintf("%s text that %s: %q", layers, s.detail, preview(text)),
				Severity:   findings.SeverityHigh,
				Confidence: findings.ConfidenceHigh,
			}
			if !s.severity.AtLeast(findings.SeverityMedium) {
				m.Severity, m.Confidence = findings.SeverityMedium, findings.ConfidenceMedium
			}
			return m, true
		}
		if depth >= maxDecodeLayers {
			break
		}
		inner, innerName, ok := findEncodedText(text)
		if !ok {
			break
		}
		text, layers = inner, layers+" then "+innerName
	}
	if !enc.reportPlain {
		return Match{}, false
	}
	return Match{Detail: fmt.Sprintf("%s text decodes to %q", layers, preview(text))}, true
}

// findEncodedText returns the first block in text that decodes to text.
func findEncodedText(text string) (decoded, name string, ok bool) {
	for _, enc := range allEncodings {
		for _, loc := range enc.nested.FindAllStringIndex(text, -1) {
			if decoded, ok := decodeToText(enc, text[loc[0]:loc[1]]); ok {
				return decoded, enc.name, true
			}
		}
	}
	return "", "", false
}

func decodeToText(enc encoding, block string) (string, bool) {
	if len(block) > maxEncodedChars {
		block = block[:maxEncodedChars]
	}
	b, ok := enc.decode(block)
	if !ok || !looksLikeText(b) {
		return "", false
	}
	return string(b), true
}

func decodeBase64(s string) ([]byte, bool) {
	s = strings.TrimRight(s, "=")
	s = s[:len(s)-len(s)%4] // whole 4-character groups; enough to inspect
	enc := base64.RawStdEncoding
	if strings.ContainsAny(s, "-_") {
		if strings.ContainsAny(s, "+/") {
			return nil, false // mixes both alphabets: not Base64
		}
		enc = base64.RawURLEncoding
	}
	b, err := enc.DecodeString(s)
	return b, err == nil
}

func decodeHexDigits(s string) ([]byte, bool) {
	b, err := hex.DecodeString(s[:len(s)-len(s)%2])
	return b, err == nil
}

// decodeEscapedHex decodes \x41\x42 or %41%42 by dropping the prefixes.
func decodeEscapedHex(s string) ([]byte, bool) {
	digits := strings.NewReplacer(`\x`, "", `\X`, "", "%", "").Replace(s)
	return decodeHexDigits(digits)
}

// looksLikeText reports whether b is valid UTF-8 made almost entirely of
// printable characters and containing some letters.
func looksLikeText(b []byte) bool {
	if len(b) < 8 || !utf8.Valid(b) {
		return false
	}
	total, printable, letters := 0, 0, 0
	for _, r := range string(b) {
		total++
		if unicode.IsPrint(r) || r == '\n' || r == '\t' || r == '\r' {
			printable++
		}
		if unicode.IsLetter(r) {
			letters++
		}
	}
	return letters > 0 && float64(printable) >= minPrintableRatio*float64(total)
}

// preview shortens decoded text for a finding's detail.
// Credentials are hidden before cutting, so a token that crosses the cut
// is still recognized whole and is not shown in part.
func preview(text string) string {
	const limit = 80
	text = redactSecrets(text[:min(len(text), limit+secretContext)])
	if len(text) <= limit {
		return text
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut] + "..."
}
