package arcjet

import (
	"context"
	"testing"
)

func TestDetectCardNumbers(t *testing.T) {
	const text = "card 4111111111111111 and order 12345"
	cards, err := DetectCardNumbers(context.Background(), text)
	if err != nil {
		t.Fatal(err)
	}
	if len(cards) != 1 {
		t.Fatalf("got %d cards, want 1: %+v", len(cards), cards)
	}
	c := cards[0]
	if c.Type != SensitiveInfoCreditCardNumber || text[c.Start:c.End] != "4111111111111111" {
		t.Fatalf("got %+v, want the card number", c)
	}
}

func TestDetectCardNumbersFindsNone(t *testing.T) {
	cards, err := DetectCardNumbers(context.Background(), "email a@example.com, order 12345")
	if err != nil {
		t.Fatal(err)
	}
	if len(cards) != 0 {
		t.Fatalf("got %+v, want none", cards)
	}
}

// These cases differ between the previous issuer table and the shared card
// definition, so they catch an old component being shipped.
var cardDefinitionCases = []struct {
	name string
	card string // "" when the text holds no card
}{
	{"Mastercard 55", "5500000000000004"},
	{"Mir at 17 digits", "22040000000000006"},
	{"mixed separators", "5500 0000-0000 0004"},
	// Unrelated numbers beside the card, separated only by spaces, stay out
	// of its span.
	{"numbers beside the card", "5500 0000-0000 0004"},
	{"no 18-digit numbers starting with 4", ""},
}

const formerlyDetected = "400000000000000002"

// cardDefinitionText returns the text for a case and the card's offset in it.
func cardDefinitionText(name, card string) (string, int) {
	switch {
	case card == "":
		return "card " + formerlyDetected + " ok", 0
	case name == "numbers beside the card":
		return "card 12 " + card + " 77 ok", len("card 12 ")
	default:
		return "card " + card + " ok", len("card ")
	}
}

func TestDetectCardNumbersUsesTheSharedDefinition(t *testing.T) {
	for _, tc := range cardDefinitionCases {
		t.Run(tc.name, func(t *testing.T) {
			text, start := cardDefinitionText(tc.name, tc.card)
			cards, err := DetectCardNumbers(context.Background(), text)
			if err != nil {
				t.Fatal(err)
			}
			if tc.card == "" {
				if len(cards) != 0 {
					t.Fatalf("got %+v, want none", cards)
				}
				return
			}
			want := DetectedSensitiveInfoEntity{Start: start, End: start + len(tc.card), Type: SensitiveInfoCreditCardNumber}
			if len(cards) != 1 || cards[0] != want {
				t.Fatalf("got %+v, want %+v", cards, want)
			}
		})
	}
}

func TestDetectCardNumbersReadsPastInvalidUTF8(t *testing.T) {
	for _, text := range []string{"card a\xffb 4111111111111111", "\xff\xfe 4111111111111111", "card 4111111111111111 \xff"} {
		cards, err := DetectCardNumbers(context.Background(), text)
		if err != nil {
			t.Fatalf("DetectCardNumbers(%q) error = %v", text, err)
		}
		if len(cards) != 1 || text[cards[0].Start:cards[0].End] != "4111111111111111" {
			t.Errorf("DetectCardNumbers(%q) = %+v, want the card", text, cards)
		}
	}
}
