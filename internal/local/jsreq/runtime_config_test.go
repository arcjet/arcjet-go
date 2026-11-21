package jsreq

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/sys"

	"github.com/arcjet/arcjet-go/internal/local/guestconfig"
)

func detectConfig() SensitiveInfoConfig {
	window := uint32(1)
	return SensitiveInfoConfig{
		Entities:          SensitiveInfoEntitiesDeny{Value: []SensitiveInfoEntity{SensitiveInfoEntityEmail{}}},
		ContextWindowSize: &window,
		SkipCustomDetect:  true,
	}
}

func newTestInstance(t *testing.T, factory *JsReqFactory) *JsReqInstance {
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
	_, err = inst.DetectSensitiveInfo(ctx, "reach me at test@example.com", detectConfig())
	var exitErr *sys.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != sys.ExitCodeContextCanceled {
		t.Fatalf("DetectSensitiveInfo with a cancelled context: err = %v, want a *sys.ExitError with ExitCodeContextCanceled", err)
	}
}

// TestDefaultRuntimeConfigIgnoresDoneContext is the control for
// TestNewFactoryStopsCallOnDoneContext: without CloseOnContextDone, wazero
// runs the same call to completion.
func TestDefaultRuntimeConfigIgnoresDoneContext(t *testing.T) {
	factory, err := NewJsReqFactory(context.Background(), wazero.NewRuntimeConfig(),
		defaultEmailOverrides{}, sensitiveInfoIdentifier{}, defaultBotVerifier{}, defaultBotIdentifier{}, defaultFilterOverrides{})
	if err != nil {
		t.Fatalf("NewJsReqFactory: %v", err)
	}
	t.Cleanup(func() { factory.Close(context.Background()) })
	inst := newTestInstance(t, factory)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, err := inst.DetectSensitiveInfo(ctx, "reach me at test@example.com", detectConfig())
	if err != nil {
		t.Fatalf("DetectSensitiveInfo: %v", err)
	}
	if len(result.Denied) != 1 {
		t.Fatalf("Denied = %v, want one email", result.Denied)
	}
}

// oversizeText returns text whose scan needs more guest memory than
// guestconfig.MemoryLimitPages allows, but well under wasm's 4 GiB, so only
// the limit makes the call fail. Single-letter words are the densest input
// measured: a scan of n bytes of them peaks near 63n bytes of guest memory, so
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

	if _, err := inst.DetectSensitiveInfo(context.Background(), oversizeText(), detectConfig()); err == nil {
		t.Fatal("DetectSensitiveInfo of text larger than the memory limit allows: err = nil, want an error")
	}
}
