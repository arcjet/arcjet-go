// Package utf8view gives text that may hold invalid UTF-8 a valid UTF-8 view
// for detection, with the byte offsets of the view mapped back to the text.
//
// The WebAssembly detectors take UTF-8 and report byte offsets into it. Text
// with an invalid byte must not cut detection short, and offsets must still
// slice the caller's text, so each invalid byte is read as its Latin-1
// character (U+0080 to U+00FF): it stays one character, so the tokens around
// it are joined as before, and everything valid is unchanged.
package utf8view

import (
	"sort"
	"strings"
	"unicode/utf8"
)

// View is the valid UTF-8 form of a text.
type View struct {
	// Text is valid UTF-8.
	Text string
	// expanded holds the offset in Text of each invalid byte's two-byte
	// Latin-1 character, in order.
	expanded []int
}

// New returns the view of text. When text is valid UTF-8 the view is text
// itself and offsets map to themselves.
func New(text string) View {
	if utf8.ValidString(text) {
		return View{Text: text}
	}
	var b strings.Builder
	b.Grow(len(text) + 8)
	var expanded []int
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		if r == utf8.RuneError && size <= 1 {
			expanded = append(expanded, b.Len())
			b.WriteRune(rune(text[i]))
			i++
			continue
		}
		b.WriteString(text[i : i+size])
		i += size
	}
	return View{Text: b.String(), expanded: expanded}
}

// Original maps a byte offset in v.Text to the text v was made from. An
// offset inside an invalid byte's two-byte character maps past that byte,
// so a span mapped back never splits it.
func (v View) Original(offset int) int {
	// Characters that start before offset.
	before := sort.SearchInts(v.expanded, offset)
	if before > 0 && v.expanded[before-1]+1 == offset {
		// Inside the last of them: round up to its end.
		return offset - before + 1
	}
	return offset - before
}
