package jsreq

import (
	"context"
	"errors"
	"strings"
	"testing"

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

func TestNewCancellableFactoryStopsCallOnDoneContext(t *testing.T) {
	factory, err := NewCancellableFactory(context.Background(), Callbacks{})
	if err != nil {
		t.Fatalf("NewCancellableFactory: %v", err)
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

// TestNewFactoryIgnoresDoneContext checks that the factory for request
// rules runs a call to completion on a done context. CloseOnContextDone makes
// the guest check for cancellation in every loop, which costs fingerprinting
// several times its runtime on a request with many headers, so only the
// cancellable factory enables it.
func TestNewFactoryIgnoresDoneContext(t *testing.T) {
	factory, err := NewFactory(context.Background(), Callbacks{})
	if err != nil {
		t.Fatalf("NewFactory: %v", err)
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
// measured, and under the limit a scan of them fails past about 16 MiB, where
// the guest doubles a buffer; this text is about 21 MiB.
func oversizeText() string {
	n := guestconfig.MemoryLimitPages * 65536 / 48
	return strings.Repeat("a ", n/2)
}

func TestFactoriesLimitGuestMemory(t *testing.T) {
	for name, newFactory := range map[string]func(context.Context, Callbacks) (*JsReqFactory, error){
		"NewFactory":            NewFactory,
		"NewCancellableFactory": NewCancellableFactory,
	} {
		t.Run(name, func(t *testing.T) {
			factory, err := newFactory(context.Background(), Callbacks{})
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			t.Cleanup(func() { factory.Close(context.Background()) })
			inst := newTestInstance(t, factory)

			if _, err := inst.DetectSensitiveInfo(context.Background(), oversizeText(), detectConfig()); err == nil {
				t.Fatal("DetectSensitiveInfo of text larger than the memory limit allows: err = nil, want an error")
			}
		})
	}
}
