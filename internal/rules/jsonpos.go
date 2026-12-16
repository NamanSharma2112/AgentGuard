package rules

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// encoding/json can decode a configuration but cannot say where a value
// was in the file, and it silently keeps only the last of two duplicate
// keys. Findings need positions, and duplicates matter (a reviewer may read
// the first value while a client uses the last), so this file builds a
// small tree from the decoder's token stream, keeping every member and the
// byte range of every value. It is data only: nothing is evaluated.

type jsonKind int

const (
	jsonNull jsonKind = iota
	jsonBool
	jsonNumber
	jsonString
	jsonArray
	jsonObject
)

// jsonValue is one JSON value and where it is in the source.
type jsonValue struct {
	kind  jsonKind
	str   string // decoded string, number literal, or "true"/"false"
	start int    // offset of the value's first byte
	end   int    // offset just past the value

	members []jsonMember // objects, in source order, duplicates kept
	items   []*jsonValue // arrays
}

// jsonMember is one key/value pair of an object.
type jsonMember struct {
	key      string
	keyStart int
	keyEnd   int
	value    *jsonValue
}

// get returns the last value for key, which is what JavaScript's
// JSON.parse (and so most MCP clients) would use. It returns nil when the
// value is not an object or has no such key.
func (v *jsonValue) get(key string) *jsonValue {
	if v == nil || v.kind != jsonObject {
		return nil
	}
	var found *jsonValue
	for _, m := range v.members {
		if m.key == key {
			found = m.value
		}
	}
	return found
}

// stringValue returns the decoded string and true if v is a JSON string.
func (v *jsonValue) stringValue() (string, bool) {
	if v == nil || v.kind != jsonString {
		return "", false
	}
	return v.str, true
}

// maxJSONDepth bounds nesting. Real MCP configurations are four or five
// levels deep; the limit only stops hostile input from exhausting the stack.
const maxJSONDepth = 64

// jsonError is a parse error with the byte offset where it was found.
type jsonError struct {
	offset int
	msg    string
}

func (e *jsonError) Error() string { return e.msg }

type jsonParser struct {
	dec  *json.Decoder
	text string
}

// parseJSON parses text as a single JSON value.
func parseJSON(text string) (*jsonValue, error) {
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber() // keep numbers as written; never round them
	p := &jsonParser{dec: dec, text: text}

	v, err := p.value(0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, &jsonError{offset: skipJSONSpace(text, v.end), msg: "unexpected data after the end of the JSON value"}
	}
	return v, nil
}

// next returns the next token and the offset of its first byte. The
// decoder consumes ':' and ',' itself, so the token starts at the first
// byte after the previous token that is not whitespace or a separator.
func (p *jsonParser) next() (json.Token, int, error) {
	prev := int(p.dec.InputOffset())
	tok, err := p.dec.Token()
	if err != nil {
		return nil, 0, p.wrap(err)
	}
	return tok, skipJSONSpace(p.text, prev), nil
}

func (p *jsonParser) value(depth int) (*jsonValue, error) {
	tok, start, err := p.next()
	if err != nil {
		return nil, err
	}
	end := func() int { return int(p.dec.InputOffset()) }

	switch t := tok.(type) {
	case string:
		return &jsonValue{kind: jsonString, str: t, start: start, end: end()}, nil
	case json.Number:
		return &jsonValue{kind: jsonNumber, str: t.String(), start: start, end: end()}, nil
	case bool:
		return &jsonValue{kind: jsonBool, str: fmt.Sprint(t), start: start, end: end()}, nil
	case nil:
		return &jsonValue{kind: jsonNull, start: start, end: end()}, nil
	case json.Delim:
		if depth >= maxJSONDepth {
			return nil, &jsonError{offset: start, msg: fmt.Sprintf("JSON is nested more than %d levels deep", maxJSONDepth)}
		}
		v := &jsonValue{start: start}
		switch t {
		case '{':
			v.kind = jsonObject
			for p.dec.More() {
				keyTok, keyStart, err := p.next()
				if err != nil {
					return nil, err
				}
				key, _ := keyTok.(string) // the decoder only returns string keys
				keyEnd := end()
				member, err := p.value(depth + 1)
				if err != nil {
					return nil, err
				}
				v.members = append(v.members, jsonMember{key: key, keyStart: keyStart, keyEnd: keyEnd, value: member})
			}
		case '[':
			v.kind = jsonArray
			for p.dec.More() {
				item, err := p.value(depth + 1)
				if err != nil {
					return nil, err
				}
				v.items = append(v.items, item)
			}
		}
		if _, _, err := p.next(); err != nil { // the closing '}' or ']'
			return nil, err
		}
		v.end = end()
		return v, nil
	}
	return nil, &jsonError{offset: start, msg: fmt.Sprintf("unexpected JSON token %v", tok)}
}

// wrap turns a decoder error into a jsonError with the best offset known.
func (p *jsonParser) wrap(err error) error {
	offset := int(p.dec.InputOffset())
	var syntax *json.SyntaxError
	switch {
	case errors.As(err, &syntax):
		offset = int(syntax.Offset)
	case err == io.EOF || errors.Is(err, io.ErrUnexpectedEOF):
		return &jsonError{offset: len(p.text), msg: "unexpected end of JSON input"}
	}
	return &jsonError{offset: min(max(offset, 0), len(p.text)), msg: err.Error()}
}

func skipJSONSpace(text string, i int) int {
	for i < len(text) && strings.IndexByte(" \t\r\n:,", text[i]) >= 0 {
		i++
	}
	return i
}
