package utf8view

import (
	"testing"
	"unicode/utf8"
)

func TestNewKeepsValidText(t *testing.T) {
	v := New("héllo")
	if v.Text != "héllo" || v.Original(3) != 3 {
		t.Fatalf("got %q, %d", v.Text, v.Original(3))
	}
}

func TestNewMapsInvalidBytesBack(t *testing.T) {
	text := "a\xffb c\xfe\xfd d"
	v := New(text)
	if !utf8.ValidString(v.Text) {
		t.Fatalf("view %q is not valid UTF-8", v.Text)
	}
	if v.Text != "aÿb cþý d" {
		t.Fatalf("view = %q", v.Text)
	}
	// Every character boundary of the view maps to the matching byte.
	for viewOffset, want := range map[int]int{0: 0, 1: 1, 3: 2, 4: 3, 5: 4, 6: 5, 8: 6, 10: 7, 11: 8, 12: 9} {
		if got := v.Original(viewOffset); got != want {
			t.Errorf("Original(%d) = %d, want %d", viewOffset, got, want)
		}
	}
	// An offset inside an expanded byte rounds up past it.
	if got := v.Original(2); got != 2 {
		t.Errorf("Original(2) = %d, want 2", got)
	}
}
