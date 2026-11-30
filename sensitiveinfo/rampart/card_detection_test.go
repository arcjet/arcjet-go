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

func TestDetectReturnsAFailedCardScanWhateverElseIsFound(t *testing.T) {
	saved := detectCardNumbers
	detectCardNumbers = func(context.Context, string) ([]arcjet.DetectedSensitiveInfoEntity, error) {
		return nil, errors.New("card detection failed")
	}
	defer func() { detectCardNumbers = saved }()

	name := func(value string) []DetectedSpan {
		return []DetectedSpan{{Start: 6, End: 12, Type: arcjet.SensitiveInfoSurname}}
	}
	b, err := New(Options{Recognizers: []Recognizer{name}})
	if err != nil {
		t.Fatal(err)
	}
	for _, listed := range []arcjet.EntityType{
		arcjet.SensitiveInfoCreditCardNumber,
		arcjet.SensitiveInfoSurname,
		arcjet.SensitiveInfoEmail,
	} {
		deny := arcjet.SensitiveInfoEntities{Deny: true, Entities: []arcjet.EntityType{listed}}
		if _, err := b.Detect(context.Background(), arcjet.SensitiveInfoBackendContext{}, "Hello Rivera", deny, nil); err == nil {
			t.Fatalf("Detect denying %s returned a result, want the card detection error", listed)
		}
	}
}
