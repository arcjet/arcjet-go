package rampart

import (
	"context"
	"errors"
	"testing"

	arcjet "github.com/arcjet/arcjet-go"
)

func TestDetectFindsCardsAroundInvalidUTF8(t *testing.T) {
	b, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	deny := arcjet.SensitiveInfoEntities{Deny: true, Entities: []arcjet.EntityType{arcjet.SensitiveInfoCreditCardNumber}}
	for _, text := range []string{"card a\xffb 4111111111111111", "card 4111111111111111 \xff"} {
		res, err := b.Detect(context.Background(), arcjet.SensitiveInfoBackendContext{}, text, deny, nil)
		if err != nil {
			t.Fatalf("Detect(%q) error = %v", text, err)
		}
		if len(res.Denied) != 1 || text[res.Denied[0].Start:res.Denied[0].End] != "4111111111111111" {
			t.Errorf("Detect(%q) denied %+v, want just the card", text, res.Denied)
		}
	}
}

func TestDetectFindsCardsWithTheRecognizerWhenCardDetectionFails(t *testing.T) {
	saved := detectCardNumbers
	detectCardNumbers = func(context.Context, string) ([]arcjet.DetectedSensitiveInfoEntity, error) {
		return nil, errors.New("card detection failed")
	}
	defer func() { detectCardNumbers = saved }()

	b, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	deny := arcjet.SensitiveInfoEntities{Deny: true, Entities: []arcjet.EntityType{arcjet.SensitiveInfoCreditCardNumber}}
	text := "card 4111 1111 1111 1111 ok"
	res, err := b.Detect(context.Background(), arcjet.SensitiveInfoBackendContext{}, text, deny, nil)
	if err != nil {
		t.Fatalf("Detect error = %v", err)
	}
	if len(res.Denied) != 1 || text[res.Denied[0].Start:res.Denied[0].End] != "4111 1111 1111 1111" {
		t.Fatalf("denied %+v, want the card", res.Denied)
	}
	// Finding nothing without the card scan is not a clean result when cards
	// would be denied, whether or not the text holds a card the recognizer
	// misses (a number right before it, here).
	for _, text := range []string{"nothing here", "card 12 5500 0000-0000 0004 77 ok"} {
		if _, err := b.Detect(context.Background(), arcjet.SensitiveInfoBackendContext{}, text, deny, nil); err == nil {
			t.Fatalf("Detect(%q) returned a clean result, want the card detection error", text)
		}
	}
	// When cards are not denied, the result stands.
	email := arcjet.SensitiveInfoEntities{Deny: true, Entities: []arcjet.EntityType{arcjet.SensitiveInfoEmail}}
	clean, err := b.Detect(context.Background(), arcjet.SensitiveInfoBackendContext{}, "nothing here", email, nil)
	if err != nil || len(clean.Denied) != 0 {
		t.Fatalf("clean text: denied %+v, error %v", clean.Denied, err)
	}
}

func TestDetectFallbackCardDoesNotHideADenial(t *testing.T) {
	saved := detectCardNumbers
	detectCardNumbers = func(context.Context, string) ([]arcjet.DetectedSensitiveInfoEntity, error) {
		return nil, errors.New("card detection failed")
	}
	defer func() { detectCardNumbers = saved }()

	// An 18-digit Luhn-valid number the recognizer reads as a card but card
	// detection does not: the model's bank account is still denied.
	text := "acct 400000000000000002"
	bankAccount := func(value string) []DetectedSpan {
		return []DetectedSpan{{Start: 5, End: len(value), Type: arcjet.SensitiveInfoBankAccount}}
	}
	b, err := New(Options{Recognizers: []Recognizer{bankAccount}})
	if err != nil {
		t.Fatal(err)
	}
	deny := arcjet.SensitiveInfoEntities{Deny: true, Entities: []arcjet.EntityType{arcjet.SensitiveInfoBankAccount}}
	res, err := b.Detect(context.Background(), arcjet.SensitiveInfoBackendContext{}, text, deny, nil)
	if err != nil {
		t.Fatalf("Detect error = %v", err)
	}
	found := false
	for _, e := range res.Denied {
		found = found || e.Type == arcjet.SensitiveInfoBankAccount
	}
	if !found {
		t.Fatalf("denied %+v, want the bank account", res.Denied)
	}
}
