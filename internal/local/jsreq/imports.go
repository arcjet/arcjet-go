package jsreq

import (
	"context"

	"github.com/tetratelabs/wazero"

	"github.com/arcjet/arcjet-go/internal/local/guestconfig"
)

// Callbacks lets callers override the default fail-open import
// implementations. Any nil field uses a built-in default.
//
// Mirrors arcjet-py's `ImportCallbacks` so the user-visible custom-detect
// hook has parity across SDKs.
type Callbacks struct {
	// DetectSensitiveInfo classifies tokens that the native analyzer didn't
	// recognise. Return nil for a token to leave it unclassified.
	DetectSensitiveInfo func(ctx context.Context, tokens []string) []SensitiveInfoEntity
}

// NewFactory compiles the js_req component and wires its host import
// callbacks, applying fail-open defaults for any callback left unset.
//
// Mirrors arcjet-py's wire_imports and arcjet-js's createCoreImports:
// callbacks in, a ready-to-instantiate factory out. Keeping the
// five-interface wiring inside this package means callers never handle
// the import interfaces individually.
//
// The factory uses guestconfig.RuntimeConfig: each instance's memory is
// capped at guestconfig.MemoryLimitPages, and a call runs to completion even
// when its context is done. Use it for the short calls every request makes;
// NewCancellableFactory is for sensitive-info scans.
func NewFactory(ctx context.Context, cb Callbacks) (*JsReqFactory, error) {
	return newFactory(ctx, guestconfig.RuntimeConfig(), cb)
}

// NewCancellableFactory is NewFactory with guestconfig.CancellableRuntimeConfig:
// a call also stops when its context is done. A sensitive-info scan of
// caller-supplied text can run for seconds, so it uses this factory; the
// cancellation checks would slow every other call.
func NewCancellableFactory(ctx context.Context, cb Callbacks) (*JsReqFactory, error) {
	return newFactory(ctx, guestconfig.CancellableRuntimeConfig(), cb)
}

func newFactory(ctx context.Context, config wazero.RuntimeConfig, cb Callbacks) (*JsReqFactory, error) {
	return NewJsReqFactory(
		ctx,
		config,
		defaultEmailOverrides{},
		sensitiveInfoIdentifier{detect: cb.DetectSensitiveInfo},
		defaultBotVerifier{},
		defaultBotIdentifier{},
		defaultFilterOverrides{},
	)
}

// defaultEmailOverrides returns unknown for every email-validation query.
// The wasm analyzer treats unknown as "skip", giving fail-open behavior.
type defaultEmailOverrides struct{}

func (defaultEmailOverrides) IsFreeEmail(context.Context, string) EmailValidatorOverridesValidatorResponse {
	return EmailValidatorOverridesValidatorResponseUnknown
}
func (defaultEmailOverrides) IsDisposableEmail(context.Context, string) EmailValidatorOverridesValidatorResponse {
	return EmailValidatorOverridesValidatorResponseUnknown
}
func (defaultEmailOverrides) HasMxRecords(context.Context, string) EmailValidatorOverridesValidatorResponse {
	return EmailValidatorOverridesValidatorResponseUnknown
}
func (defaultEmailOverrides) HasGravatar(context.Context, string) EmailValidatorOverridesValidatorResponse {
	return EmailValidatorOverridesValidatorResponseUnknown
}

type sensitiveInfoIdentifier struct {
	detect func(ctx context.Context, tokens []string) []SensitiveInfoEntity
}

func (s sensitiveInfoIdentifier) Detect(ctx context.Context, tokens []string) []*SensitiveInfoEntity {
	if s.detect == nil {
		return make([]*SensitiveInfoEntity, len(tokens))
	}
	raw := s.detect(ctx, tokens)
	// The wasm callback expects exactly one slot per input token. If a
	// user callback returns the wrong arity we pad/truncate to keep the
	// component happy rather than panicking — the per-slot value can still
	// be nil to mean "unclassified".
	out := make([]*SensitiveInfoEntity, len(tokens))
	for i := 0; i < len(tokens) && i < len(raw); i++ {
		if raw[i] != nil {
			out[i] = &raw[i]
		}
	}
	return out
}

type defaultBotVerifier struct{}

func (defaultBotVerifier) Verify(context.Context, string, string) VerifyBotValidatorResponse {
	return VerifyBotValidatorResponseUnverifiable
}

type defaultBotIdentifier struct{}

func (defaultBotIdentifier) Detect(context.Context, string) []BotEntity {
	return nil
}

type defaultFilterOverrides struct{}

func (defaultFilterOverrides) IpLookup(context.Context, string) *string {
	return nil
}
