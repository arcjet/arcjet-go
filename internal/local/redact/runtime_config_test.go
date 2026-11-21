package redact

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/sys"

	"github.com/arcjet/arcjet-go/internal/local/guestconfig"
)

func redactConfig() RedactSensitiveInfoConfig {
	window := uint32(1)
	return RedactSensitiveInfoConfig{ContextWindowSize: &window, SkipCustomDetect: true, SkipCustomRedact: true}
}

func newTestInstance(t *testing.T, factory *RedactFactory) *RedactInstance {
	t.Helper()
	inst, err := factory.Instantiate(context.Background())
	if err != nil {
		t.Fatalf("Instantiate: %v", err)
	}
	t.Cleanup(func() { _ = inst.Close(context.Background()) })
	return inst
}

func TestNewFactoryStopsCallOnDoneContext(t *testing.T) {
	factory, err := NewFactory(context.Background(), Callbacks{})
	if err != nil {
		t.Fatalf("NewFactory: %v", err)
	}
	t.Cleanup(func() { factory.Close(context.Background()) })
	inst := newTestInstance(t, factory)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = inst.Redact(ctx, "reach me at test@example.com", redactConfig())
	var exitErr *sys.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != sys.ExitCodeContextCanceled {
		t.Fatalf("Redact with a cancelled context: err = %v, want a *sys.ExitError with ExitCodeContextCanceled", err)
	}
}

// TestDefaultRuntimeConfigIgnoresDoneContext is the control for
// TestNewFactoryStopsCallOnDoneContext: without CloseOnContextDone, wazero
// runs the same call to completion.
func TestDefaultRuntimeConfigIgnoresDoneContext(t *testing.T) {
	factory, err := NewRedactFactory(context.Background(), wazero.NewRuntimeConfig(), customRedact{})
	if err != nil {
		t.Fatalf("NewRedactFactory: %v", err)
	}
	t.Cleanup(func() { factory.Close(context.Background()) })
	inst := newTestInstance(t, factory)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	redactions, err := inst.Redact(ctx, "reach me at test@example.com", redactConfig())
	if err != nil {
		t.Fatalf("Redact: %v", err)
	}
	if len(redactions) != 1 {
		t.Fatalf("redactions = %v, want one email", redactions)
	}
}

// oversizeText returns text whose redaction needs more guest memory than
// guestconfig.MemoryLimitPages allows, but well under wasm's 4 GiB, so only
// the limit makes the call fail. Single-letter words are the densest input
// measured: redacting n bytes of them peaks near 63n bytes of guest memory, so
// a text of limit/48 bytes needs about 1.3 times the limit.
func oversizeText() string {
	n := guestconfig.MemoryLimitPages * 65536 / 48
	return strings.Repeat("a ", n/2)
}

func TestNewFactoryLimitsGuestMemory(t *testing.T) {
	factory, err := NewFactory(context.Background(), Callbacks{})
	if err != nil {
		t.Fatalf("NewFactory: %v", err)
	}
	t.Cleanup(func() { factory.Close(context.Background()) })
	inst := newTestInstance(t, factory)

	if _, err := inst.Redact(context.Background(), oversizeText(), redactConfig()); err == nil {
		t.Fatal("Redact of text larger than the memory limit allows: err = nil, want an error")
	}
}
