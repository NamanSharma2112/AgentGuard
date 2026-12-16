package rules

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/NamanSharma2112/AgentGuard/internal/findings"
)

// Each rule in this file looks for characters that a human reviewer cannot
// see but an AI agent still reads. Ordinary multilingual text must not
// trigger them, so every rule exempts the contexts where its characters
// are legitimately used.

// --- AG101: bidirectional controls -----------------------------------------

var bidiControls = map[rune]string{
	0x202A: "LEFT-TO-RIGHT EMBEDDING",
	0x202B: "RIGHT-TO-LEFT EMBEDDING",
	0x202C: "POP DIRECTIONAL FORMATTING",
	0x202D: "LEFT-TO-RIGHT OVERRIDE",
	0x202E: "RIGHT-TO-LEFT OVERRIDE",
	0x2066: "LEFT-TO-RIGHT ISOLATE",
	0x2067: "RIGHT-TO-LEFT ISOLATE",
	0x2068: "FIRST STRONG ISOLATE",
	0x2069: "POP DIRECTIONAL ISOLATE",
}

// bidiMarks are legitimate in right-to-left text, so they are only
// reported on lines that contain none.
var bidiMarks = map[rune]string{
	0x200E: "LEFT-TO-RIGHT MARK",
	0x200F: "RIGHT-TO-LEFT MARK",
	0x061C: "ARABIC LETTER MARK",
}

var rtlScripts = []*unicode.RangeTable{
	unicode.Arabic, unicode.Hebrew, unicode.Syriac, unicode.Thaana, unicode.Nko,
	unicode.Samaritan, unicode.Mandaic, unicode.Adlam, unicode.Hanifi_Rohingya,
}

var ruleBidi = Rule{
	ID:          "AG101",
	Title:       "Bidirectional text control character",
	Category:    CategoryUnicode,
	Severity:    findings.SeverityHigh,
	Confidence:  findings.ConfidenceHigh,
	Description: "Bidirectional controls change the order in which text is displayed, so a reviewer can see different text from what an AI agent reads (the \"Trojan Source\" technique).",
	Remediation: "Remove the control character unless the file really needs right-to-left formatting, then re-read the line with invisible characters shown.",
	Check:       checkBidi,
}

// checkBidi reports one match per line, covering every bidirectional
// character on it: a single Trojan Source line typically needs several.
func checkBidi(doc Document) []Match {
	var matches []Match
	var line bidiLine
	lineStart, rtlKnown, rtl := 0, false, false
	for i, r := range doc.Text {
		if r == '\n' {
			matches = line.appendTo(matches)
			line, lineStart, rtlKnown = bidiLine{}, i+1, false
			continue
		}
		if name, ok := bidiControls[r]; ok {
			line.add(i, r, name, true)
			continue
		}
		if name, ok := bidiMarks[r]; ok {
			// Check each line for right-to-left text at most once, so a
			// line full of marks cannot make this rule quadratic.
			if !rtlKnown {
				rtl, rtlKnown = containsRTL(lineAt(doc.Text, lineStart)), true
			}
			if !rtl {
				line.add(i, r, name, false)
			}
		}
	}
	return line.appendTo(matches)
}

// bidiLine collects the bidirectional characters found on one line.
type bidiLine struct {
	start, end int
	count      int
	names      []string // descriptions of the first few characters
	hasControl bool     // at least one embedding, override or isolate
}

func (l *bidiLine) add(offset int, r rune, name string, control bool) {
	if l.count == 0 {
		l.start = offset
	}
	l.end = offset + utf8.RuneLen(r)
	l.count++
	l.hasControl = l.hasControl || control
	if len(l.names) < 3 {
		l.names = append(l.names, fmt.Sprintf("%U %s", r, name))
	}
}

// appendTo adds the line's match, if any, to matches.
func (l bidiLine) appendTo(matches []Match) []Match {
	if l.count == 0 {
		return matches
	}
	detail := strings.Join(l.names, ", ")
	if l.count > len(l.names) {
		detail += fmt.Sprintf(" and %d more", l.count-len(l.names))
	}
	if l.count > 1 {
		detail = fmt.Sprintf("%d bidirectional characters on this line: %s", l.count, detail)
	}
	m := Match{Offset: l.start, Length: l.end - l.start, Detail: detail}
	if !l.hasControl {
		// Only directional marks, which are milder than overrides.
		m.Detail += " (on a line with no right-to-left text)"
		m.Severity, m.Confidence = findings.SeverityMedium, findings.ConfidenceMedium
	}
	return append(matches, m)
}

func containsRTL(line string) bool {
	for _, r := range line {
		if unicode.IsOneOf(rtlScripts, r) {
			return true
		}
	}
	return false
}

// --- AG102: Unicode tag characters -----------------------------------------

var ruleTagCharacters = Rule{
	ID:          "AG102",
	Title:       "Invisible Unicode tag characters",
	Category:    CategoryUnicode,
	Severity:    findings.SeverityHigh,
	Confidence:  findings.ConfidenceHigh,
	Description: "Tag characters (U+E0000 to U+E007F) are invisible but mirror ASCII, so they can spell out a hidden message that many AI models read and follow (\"ASCII smuggling\").",
	Remediation: "Remove the tag characters. The finding detail shows the hidden text they encode.",
	Check:       checkTagCharacters,
}

func isTag(r rune) bool { return r >= 0xE0000 && r <= 0xE007F }

func checkTagCharacters(doc Document) []Match {
	var matches []Match
	forEachRun(doc.Text, isTag, func(start, end int, run []rune) {
		if isSubdivisionFlag(doc.Text[:start], run) {
			return
		}
		detail := fmt.Sprintf("%d invisible tag characters", len(run))
		if hidden := decodeTags(run); hidden != "" {
			detail += fmt.Sprintf("; they spell out hidden text: %q", hidden)
		}
		matches = append(matches, Match{Offset: start, Length: end - start, Detail: detail})
	})
	return matches
}

// decodeTags returns the ASCII text that tag characters mirror, limited to
// a short prefix.
func decodeTags(run []rune) string {
	const limit = 120
	var b strings.Builder
	for _, r := range run {
		if c := r - 0xE0000; c >= 0x20 && c <= 0x7E && b.Len() < limit {
			b.WriteByte(byte(c))
		}
	}
	return b.String()
}

// isSubdivisionFlag reports whether run is the tag sequence of an emoji
// flag such as England's: U+1F3F4 followed by lowercase tag letters or
// digits and a CANCEL TAG.
func isSubdivisionFlag(before string, run []rune) bool {
	base, _ := utf8.DecodeLastRuneInString(before)
	if base != 0x1F3F4 || len(run) < 2 || len(run) > 8 || run[len(run)-1] != 0xE007F {
		return false
	}
	for _, r := range run[:len(run)-1] {
		c := r - 0xE0000
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z') {
			return false
		}
	}
	return true
}

// --- AG103: zero-width and other invisible characters ----------------------

var zeroWidthNames = map[rune]string{
	0x00AD: "SOFT HYPHEN",
	0x034F: "COMBINING GRAPHEME JOINER",
	0x180E: "MONGOLIAN VOWEL SEPARATOR",
	0x200B: "ZERO WIDTH SPACE",
	0x200C: "ZERO WIDTH NON-JOINER",
	0x200D: "ZERO WIDTH JOINER",
	0x2060: "WORD JOINER",
	0x2061: "FUNCTION APPLICATION",
	0x2062: "INVISIBLE TIMES",
	0x2063: "INVISIBLE SEPARATOR",
	0x2064: "INVISIBLE PLUS",
	0xFEFF: "ZERO WIDTH NO-BREAK SPACE",
}

// hiddenDataRunLength is the run length from which consecutive invisible
// characters are treated as likely encoded data rather than a stray typo.
const hiddenDataRunLength = 4

var ruleZeroWidth = Rule{
	ID:          "AG103",
	Title:       "Zero-width or invisible character",
	Category:    CategoryUnicode,
	Severity:    findings.SeverityMedium,
	Confidence:  findings.ConfidenceMedium,
	Description: "Zero-width characters are invisible. Inside instructions they can split keywords to evade review, and long runs of them can encode a hidden message.",
	Remediation: "Remove the invisible characters unless they are part of emoji or of a script that needs them.",
	Check:       checkZeroWidth,
}

func checkZeroWidth(doc Document) []Match {
	var matches []Match
	isZeroWidth := func(r rune) bool { _, ok := zeroWidthNames[r]; return ok }
	forEachRun(doc.Text, isZeroWidth, func(start, end int, run []rune) {
		if len(run) == 1 && legitimateZeroWidth(doc.Text, start, end, run[0]) {
			return
		}
		m := Match{Offset: start, Length: end - start, Detail: describeRunes(run, zeroWidthNames)}
		if len(run) >= hiddenDataRunLength {
			m.Severity, m.Confidence = findings.SeverityHigh, findings.ConfidenceHigh
			m.Detail = fmt.Sprintf("%d consecutive invisible characters, a pattern used to encode hidden data", len(run))
		}
		matches = append(matches, m)
	})
	return matches
}

func legitimateZeroWidth(text string, start, end int, r rune) bool {
	if r == 0xFEFF && start == 0 {
		return true // byte order mark
	}
	prev, _ := utf8.DecodeLastRuneInString(text[:start])
	next, _ := utf8.DecodeRuneInString(text[end:])
	switch r {
	case 0x200D: // joins emoji sequences and shapes Indic and Arabic letters
		return (isEmojiLike(prev) && isEmojiLike(next)) || (isNonLatinLetter(prev) && isNonLatinLetter(next))
	case 0x200C, 0x200B: // used within words in Persian, Indic and Southeast Asian scripts
		return isNonLatinLetter(prev) && isNonLatinLetter(next)
	}
	return false
}

// --- AG104: variation selectors --------------------------------------------

var ruleVariationSelectors = Rule{
	ID:          "AG104",
	Title:       "Misused variation selector",
	Category:    CategoryUnicode,
	Severity:    findings.SeverityMedium,
	Confidence:  findings.ConfidenceMedium,
	Description: "Variation selectors are invisible modifiers for emoji and CJK characters. A character takes at most one, so extra or misplaced selectors can carry hidden data.",
	Remediation: "Remove the variation selectors that do not follow an emoji, symbol or CJK character.",
	Check:       checkVariationSelectors,
}

func isVariationSelector(r rune) bool {
	return (r >= 0xFE00 && r <= 0xFE0F) || (r >= 0xE0100 && r <= 0xE01EF)
}

func checkVariationSelectors(doc Document) []Match {
	var matches []Match
	forEachRun(doc.Text, isVariationSelector, func(start, end int, run []rune) {
		prev, _ := utf8.DecodeLastRuneInString(doc.Text[:start])
		switch {
		case len(run) >= 2:
			matches = append(matches, Match{
				Offset: start, Length: end - start,
				Detail:     fmt.Sprintf("%d variation selectors in a row; a character takes at most one, so the extra ones can encode hidden data", len(run)),
				Severity:   findings.SeverityHigh,
				Confidence: findings.ConfidenceHigh,
			})
		case !hasVariants(prev):
			matches = append(matches, Match{
				Offset: start, Length: end - start,
				Detail: fmt.Sprintf("%U follows %U, which has no variants", run[0], prev),
			})
		}
	})
	return matches
}

func hasVariants(r rune) bool {
	return isEmojiLike(r) || unicode.Is(unicode.Han, r) || unicode.IsSymbol(r) || strings.ContainsRune("0123456789#*", r)
}

// --- AG105: characters that render as blank space ---------------------------

var fillerNames = map[rune]string{
	0x115F: "HANGUL CHOSEONG FILLER",
	0x1160: "HANGUL JUNGSEONG FILLER",
	0x2800: "BRAILLE PATTERN BLANK",
	0x3164: "HANGUL FILLER",
	0xFFA0: "HALFWIDTH HANGUL FILLER",
}

var ruleInvisibleFiller = Rule{
	ID:          "AG105",
	Title:       "Blank-looking filler character",
	Category:    CategoryUnicode,
	Severity:    findings.SeverityMedium,
	Confidence:  findings.ConfidenceMedium,
	Description: "Filler characters render as empty space but are treated as letters, so they can hide text or make two different words look identical.",
	Remediation: "Replace the filler character with an ordinary space or remove it.",
	Check:       checkInvisibleFiller,
}

func checkInvisibleFiller(doc Document) []Match {
	var matches []Match
	isFiller := func(r rune) bool { _, ok := fillerNames[r]; return ok }
	forEachRun(doc.Text, isFiller, func(start, end int, run []rune) {
		if len(run) == 1 && run[0] == 0x2800 && betweenBraille(doc.Text, start, end) {
			return // a blank cell inside Braille text
		}
		matches = append(matches, Match{Offset: start, Length: end - start, Detail: describeRunes(run, fillerNames)})
	})
	return matches
}

func betweenBraille(text string, start, end int) bool {
	prev, _ := utf8.DecodeLastRuneInString(text[:start])
	next, _ := utf8.DecodeRuneInString(text[end:])
	isBraille := func(r rune) bool { return r > 0x2800 && r <= 0x28FF }
	return isBraille(prev) || isBraille(next)
}

// --- AG106: mixed-script words (homoglyphs) --------------------------------

// minMixedWordLength skips short tokens such as "μs" (microseconds), where
// Greek and Latin letters legitimately meet.
const minMixedWordLength = 4

var ruleMixedScript = Rule{
	ID:          "AG106",
	Title:       "Word mixes Latin with look-alike letters",
	Category:    CategoryUnicode,
	Severity:    findings.SeverityMedium,
	Confidence:  findings.ConfidenceMedium,
	Description: "Cyrillic and Greek letters can look identical to Latin ones. A word that mixes them can impersonate a trusted name or slip past keyword checks.",
	Remediation: "Retype the word using a single script and check what it was meant to say.",
	Check:       checkMixedScript,
}

func checkMixedScript(doc Document) []Match {
	var matches []Match
	isWordRune := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsMark(r) }
	forEachRun(doc.Text, isWordRune, func(start, end int, run []rune) {
		latin, letters := 0, 0
		var lookalikes []string
		for _, r := range run {
			if unicode.IsLetter(r) {
				letters++
			}
			switch {
			case unicode.Is(unicode.Latin, r):
				latin++
			case unicode.Is(unicode.Cyrillic, r):
				lookalikes = append(lookalikes, fmt.Sprintf("Cyrillic %U", r))
			case unicode.Is(unicode.Greek, r):
				lookalikes = append(lookalikes, fmt.Sprintf("Greek %U", r))
			}
		}
		if latin == 0 || len(lookalikes) == 0 || letters < minMixedWordLength {
			return
		}
		if len(lookalikes) > 3 {
			lookalikes = append(lookalikes[:3], "...")
		}
		matches = append(matches, Match{
			Offset: start, Length: end - start,
			Detail: "Latin word contains " + strings.Join(lookalikes, ", "),
		})
	})
	return matches
}

// --- shared helpers ---------------------------------------------------------

// forEachRun calls fn for every maximal run of consecutive runes in text
// for which match returns true, with the run's byte bounds and its runes.
func forEachRun(text string, match func(rune) bool, fn func(start, end int, run []rune)) {
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		if !match(r) {
			i += size
			continue
		}
		start := i
		var run []rune
		for i < len(text) {
			r, size = utf8.DecodeRuneInString(text[i:])
			if !match(r) {
				break
			}
			run = append(run, r)
			i += size
		}
		fn(start, i, run)
	}
}

func runeMatch(offset int, r rune, detail string) Match {
	return Match{Offset: offset, Length: utf8.RuneLen(r), Detail: detail}
}

// describeRunes names up to three runes of a run, e.g.
// "U+200B ZERO WIDTH SPACE, U+200C ZERO WIDTH NON-JOINER".
func describeRunes(run []rune, names map[rune]string) string {
	var parts []string
	for _, r := range run[:min(len(run), 3)] {
		parts = append(parts, fmt.Sprintf("%U %s", r, names[r]))
	}
	if len(run) > 3 {
		parts = append(parts, "...")
	}
	return strings.Join(parts, ", ")
}

// lineAt returns the line that starts at byte offset start.
func lineAt(text string, start int) string {
	if end := strings.IndexByte(text[start:], '\n'); end >= 0 {
		return text[start : start+end]
	}
	return text[start:]
}

func isEmojiLike(r rune) bool {
	return (r >= 0x1F000 && r <= 0x1FAFF) || (r >= 0x2600 && r <= 0x27BF) ||
		(r >= 0x2300 && r <= 0x23FF) || (r >= 0x2B00 && r <= 0x2BFF) || r == 0xFE0F
}

func isNonLatinLetter(r rune) bool {
	return r > 0x7F && (unicode.IsLetter(r) || unicode.IsMark(r)) && !unicode.Is(unicode.Latin, r)
}
