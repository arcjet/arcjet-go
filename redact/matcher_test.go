package redact

import (
	"math/rand"
	"reflect"
	"strings"
	"testing"
	"time"
)

// naiveFind is the leftmost-longest search the matcher must agree with.
func naiveFind(texts []string, value string) []replacementMatch {
	var matches []replacementMatch
	for i := 0; i < len(value); {
		found := ""
		for _, text := range texts {
			if text != "" && len(text) > len(found) && strings.HasPrefix(value[i:], text) {
				found = text
			}
		}
		if found == "" {
			i++
			continue
		}
		matches = append(matches, replacementMatch{start: i, text: found})
		i += len(found)
	}
	return matches
}

func TestMatcherAgreesWithALeftmostLongestSearch(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	word := func(n int) string {
		var b strings.Builder
		for range rng.Intn(n) + 1 {
			b.WriteByte("ab<>#"[rng.Intn(5)])
		}
		return b.String()
	}
	for range 5000 {
		texts := make([]string, rng.Intn(5)+1)
		for i := range texts {
			texts[i] = word(6)
		}
		value := word(40)
		got := newReplacementMatcher(texts).find(value)
		want := naiveFind(texts, value)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("texts %q in %q: got %v, want %v", texts, value, got, want)
		}
	}
}

func TestMatcherIsLinearForLongReplacements(t *testing.T) {
	// A replacement that keeps a long plaintext, scanned against text that
	// matches all of it but the last byte at every position.
	text := strings.Repeat("a", 8000) + "b"
	value := strings.Repeat("a", 160000)
	start := time.Now()
	if got := newReplacementMatcher([]string{text}).find(value); len(got) != 0 {
		t.Fatalf("found %d matches", len(got))
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("find took %s", elapsed)
	}
}
