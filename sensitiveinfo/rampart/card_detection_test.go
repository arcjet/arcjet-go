package rampart

import (
	"context"
	"errors"
	"strings"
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

func TestDetectReturnsAFailedCardScanWithWhatElseIsDenied(t *testing.T) {
	saved := detectCardNumbers
	cause := errors.New("card detection failed")
	detectCardNumbers = func(context.Context, string) ([]arcjet.DetectedSensitiveInfoEntity, error) {
		return nil, cause
	}
	defer func() { detectCardNumbers = saved }()

	name := func(value string) []DetectedSpan {
		return []DetectedSpan{{Start: 6, End: 12, Type: arcjet.SensitiveInfoSurname}}
	}
	b, err := New(Options{Recognizers: []Recognizer{name}})
	if err != nil {
		t.Fatal(err)
	}
	for listed, wantDenied := range map[arcjet.EntityType]int{
		arcjet.SensitiveInfoCreditCardNumber: 0,
		arcjet.SensitiveInfoSurname:          1,
		arcjet.SensitiveInfoEmail:            0,
	} {
		deny := arcjet.SensitiveInfoEntities{Deny: true, Entities: []arcjet.EntityType{listed}}
		_, err := b.Detect(context.Background(), arcjet.SensitiveInfoBackendContext{}, "Hello Rivera", deny, nil)
		var incomplete *arcjet.SensitiveInfoIncompleteScanError
		if !errors.As(err, &incomplete) {
			t.Fatalf("Detect denying %s returned %v, want an incomplete scan error", listed, err)
		}
		if !errors.Is(err, cause) {
			t.Errorf("Detect denying %s: error does not wrap the card detection error", listed)
		}
		if len(incomplete.Denied) != wantDenied {
			t.Errorf("Detect denying %s: %d denied, want %d", listed, len(incomplete.Denied), wantDenied)
		}
	}
}

// A model that fails does not discard the cards the card scan found.
func TestDetectReturnsAFailedModelWithTheCardsFound(t *testing.T) {
	saved := detectCardNumbers
	detectCardNumbers = func(context.Context, string) ([]arcjet.DetectedSensitiveInfoEntity, error) {
		return []arcjet.DetectedSensitiveInfoEntity{{Start: 5, End: 24, Type: arcjet.SensitiveInfoCreditCardNumber}}, nil
	}
	defer func() { detectCardNumbers = saved }()

	b, err := New(Options{Recognizers: []Recognizer{}})
	if err != nil {
		t.Fatal(err)
	}
	// A cancelled context makes the model fail after its first window, so the
	// text is long enough to need more than one.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	value := "card 4111 1111 1111 1111 " + strings.Repeat("filler ", 2000)
	deny := arcjet.SensitiveInfoEntities{Deny: true, Entities: []arcjet.EntityType{arcjet.SensitiveInfoCreditCardNumber}}
	_, err = b.Detect(ctx, arcjet.SensitiveInfoBackendContext{}, value, deny, nil)
	incomplete, ok := errors.AsType[*arcjet.SensitiveInfoIncompleteScanError](err)
	if !ok {
		t.Fatalf("Detect returned %v, want an incomplete scan error", err)
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error does not wrap the model's error: %v", err)
	}
	if len(incomplete.Denied) != 1 || incomplete.Denied[0].Type != arcjet.SensitiveInfoCreditCardNumber {
		t.Errorf("denied = %v, want the card", incomplete.Denied)
	}
}
