package findings

import (
	"bytes"
	"sort"
	"unicode/utf8"
)

// LineIndex converts byte offsets in a file into 1-based line and column
// numbers. Building it once per file makes each lookup a binary search, so a
// file with thousands of findings cannot make location lookups quadratic.
type LineIndex struct {
	content []byte
	starts  []int // byte offset at which each line begins; starts[0] == 0
}

// NewLineIndex indexes content. Lines end at '\n'; a preceding '\r' is part
// of the line ending and never affects the column of the next line.
func NewLineIndex(content []byte) *LineIndex {
	starts := []int{0}
	for i := 0; ; {
		next := bytes.IndexByte(content[i:], '\n')
		if next < 0 {
			break
		}
		i += next + 1
		starts = append(starts, i)
	}
	return &LineIndex{content: content, starts: starts}
}

// Position returns the line and column of the byte at offset. Columns count
// code points; each invalid UTF-8 byte counts as one. Offsets outside the
// content are clamped to its bounds.
func (x *LineIndex) Position(offset int) (line, column int) {
	offset = max(0, min(offset, len(x.content)))
	// Find the last line that starts at or before offset.
	i := sort.Search(len(x.starts), func(i int) bool { return x.starts[i] > offset }) - 1
	return i + 1, utf8.RuneCount(x.content[x.starts[i]:offset]) + 1
}
