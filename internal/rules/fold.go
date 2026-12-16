package rules

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// foldedText is a copy of a document with common keyword-evasion tricks
// undone: invisible characters are removed, look-alike Cyrillic and Greek
// letters become their Latin twins, and fullwidth forms become ASCII.
// Phrase rules match against the folded text and then map each match back
// to the original, so reported locations stay exact.
type foldedText struct {
	original string
	text     string
	// orig[i] is the offset in original of the character that produced
	// text[i].
	orig []int
}

func foldText(original string) *foldedText {
	var b strings.Builder
	b.Grow(len(original))
	orig := make([]int, 0, len(original))
	for i := 0; i < len(original); {
		r, size := utf8.DecodeRuneInString(original[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			b.WriteByte(original[i]) // keep invalid bytes as they are
		case removedWhenFolding(r):
			i += size
			continue
		default:
			b.WriteRune(foldRune(r))
		}
		for len(orig) < b.Len() {
			orig = append(orig, i)
		}
		i += size
	}
	return &foldedText{original: original, text: b.String(), orig: orig}
}

// span converts the folded byte range [start, end) to an offset and
// length in the original text.
func (f *foldedText) span(start, end int) (offset, length int) {
	if start >= len(f.orig) {
		return len(f.original), 0
	}
	offset = f.orig[start]
	if end <= start {
		return offset, 0
	}
	last := f.orig[end-1]
	_, size := utf8.DecodeRuneInString(f.original[last:])
	return offset, last + size - offset
}

// evaded reports whether the folded range [start, end) differs from the
// original text it came from, meaning folding was needed to match it.
func (f *foldedText) evaded(start, end int) bool {
	offset, length := f.span(start, end)
	return f.original[offset:offset+length] != f.text[start:end]
}

func removedWhenFolding(r rune) bool {
	return unicode.Is(unicode.Cf, r) || // zero-width, bidi, tag characters, soft hyphen
		isVariationSelector(r) ||
		r == 0x034F || // combining grapheme joiner
		isFiller(r)
}

func isFiller(r rune) bool {
	_, ok := fillerNames[r]
	return ok
}

func foldRune(r rune) rune {
	if latin, ok := confusables[r]; ok {
		return latin
	}
	if r >= 0xFF01 && r <= 0xFF5E { // fullwidth ASCII forms
		return r - 0xFEE0
	}
	return r
}

// confusables maps Cyrillic and Greek letters that are visually identical
// to Latin letters onto those Latin letters.
var confusables = map[rune]rune{
	// Cyrillic lowercase
	0x0430: 'a', 0x0435: 'e', 0x043E: 'o', 0x0440: 'p', 0x0441: 'c', 0x0443: 'y',
	0x0445: 'x', 0x0456: 'i', 0x0458: 'j', 0x0455: 's', 0x0501: 'd', 0x04BB: 'h',
	0x04CF: 'l', 0x051B: 'q', 0x051D: 'w',
	// Cyrillic uppercase
	0x0410: 'A', 0x0412: 'B', 0x0415: 'E', 0x041A: 'K', 0x041C: 'M', 0x041D: 'H',
	0x041E: 'O', 0x0420: 'P', 0x0421: 'C', 0x0422: 'T', 0x0425: 'X', 0x0406: 'I',
	0x0408: 'J', 0x0405: 'S',
	// Greek lowercase
	0x03BF: 'o', 0x03B1: 'a', 0x03B9: 'i', 0x03BA: 'k', 0x03BD: 'v', 0x03C1: 'p', 0x03C5: 'u',
	// Greek uppercase
	0x0391: 'A', 0x0392: 'B', 0x0395: 'E', 0x0396: 'Z', 0x0397: 'H', 0x0399: 'I',
	0x039A: 'K', 0x039C: 'M', 0x039D: 'N', 0x039F: 'O', 0x03A1: 'P', 0x03A4: 'T',
	0x03A5: 'Y', 0x03A7: 'X',
}
