package findings

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// DefaultEvidenceLength is the default maximum length of evidence, in
// characters of sanitized output.
const DefaultEvidenceLength = 120

// Sanitize makes untrusted text safe to print and unambiguous to read.
//
// Scanned files are attacker-controlled. Printed verbatim, their bytes could
// send terminal escape sequences (recolor, clear or rewrite the screen),
// reorder the report with bidirectional controls, or hide characters
// entirely. Sanitize replaces every such character with a visible escape:
// \n, \t and \r for common whitespace, <U+XXXX> for other code points and
// <0xXX> for bytes that are not valid UTF-8. Ordinary text in any language
// is left unchanged.
//
// The result is cut to at most maxLen characters, plus "..." if truncated.
// Escapes are never split.
func Sanitize(text string, maxLen int) string {
	var b strings.Builder
	length := 0
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		piece := escape(r, size, text[i])
		pieceLen := utf8.RuneCountInString(piece)
		if length+pieceLen > maxLen {
			b.WriteString("...")
			break
		}
		b.WriteString(piece)
		length += pieceLen
		i += size
	}
	return b.String()
}

// escape returns the printable form of one decoded rune. first is the
// rune's first byte, used when the rune is an invalid encoding.
func escape(r rune, size int, first byte) string {
	switch {
	case r == utf8.RuneError && size == 1:
		return fmt.Sprintf("<0x%02X>", first)
	case r == '\n':
		return `\n`
	case r == '\t':
		return `\t`
	case r == '\r':
		return `\r`
	case NeedsEscape(r):
		return fmt.Sprintf("<U+%04X>", r)
	default:
		return string(r)
	}
}

// NeedsEscape reports whether r is invisible, a control or formatting
// character, or a space other than U+0020, any of which can hide content or
// manipulate a terminal. Sanitize escapes these, and so does the JSON
// report, so neither can carry them to a terminal.
func NeedsEscape(r rune) bool {
	switch {
	case r == ' ':
		return false
	case !unicode.IsGraphic(r): // controls (C0, C1, DEL), format (Cf: bidi, zero-width, tags), line/paragraph separators
		return true
	case unicode.Is(unicode.Zs, r): // non-breaking and other unusual spaces
		return true
	case unicode.Is(unicode.Variation_Selector, r): // invisible, and usable to smuggle data
		return true
	case isHangulFiller(r): // render as blank but count as letters
		return true
	}
	return false
}

func isHangulFiller(r rune) bool {
	return r == 0x115F || r == 0x1160 || r == 0x3164 || r == 0xFFA0
}
