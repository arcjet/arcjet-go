package jsreq

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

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

// stopsOnDoneContext reports whether a call into an instance from factory
// stops when its context is done.
func stopsOnDoneContext(t *testing.T, factory *JsReqFactory) bool {
	t.Helper()
	inst := newTestInstance(t, factory)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := inst.DetectSensitiveInfo(ctx, "reach me at test@example.com", detectConfig())
	if err == nil {
		return false
	}
	var exitErr *sys.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != sys.ExitCodeContextCanceled {
		t.Fatalf("DetectSensitiveInfo: unexpected error %v", err)
	}
	return true
}

// The two factories compile the guest into different code, and only the
// cancellable one checks for a done context. They share one compilation
// cache, and each keeps its own behaviour whichever was compiled first, so a
// cached build of one configuration is never handed to the other.
func TestFactoriesKeepTheirConfigurationAcrossCompilations(t *testing.T) {
	ctx := context.Background()
	for i, cancellable := range []bool{true, false, true, false} {
		newFactory := NewFactory
		if cancellable {
			newFactory = NewCancellableFactory
		}
		factory, err := newFactory(ctx, Callbacks{})
		if err != nil {
			t.Fatalf("factory %d: %v", i, err)
		}
		got := stopsOnDoneContext(t, factory)
		factory.Close(ctx)
		if got != cancellable {
			t.Fatalf("factory %d (cancellable = %v): call stopped on a done context = %v", i, cancellable, got)
		}
	}
}

// A factory after the first reuses the guest compiled for its
// configuration rather than compiling it again. The comparison is with an
// uncached compile timed in the same process, so a slow machine slows both.
func TestFactoriesReuseTheCompiledGuest(t *testing.T) {
	ctx := context.Background()
	for name, newFactory := range map[string]func(context.Context, Callbacks) (*JsReqFactory, error){
		"NewFactory":            NewFactory,
		"NewCancellableFactory": NewCancellableFactory,
	} {
		t.Run(name, func(t *testing.T) {
			warm, err := newFactory(ctx, Callbacks{})
			if err != nil {
				t.Fatal(err)
			}
			warm.Close(ctx)

			start := time.Now()
			cached, err := newFactory(ctx, Callbacks{})
			cachedTime := time.Since(start)
			if err != nil {
				t.Fatal(err)
			}
			cached.Close(ctx)

			start = time.Now()
			uncached, err := NewJsReqFactory(ctx, wazero.NewRuntimeConfig(),
				defaultEmailOverrides{}, sensitiveInfoIdentifier{}, defaultBotVerifier{}, defaultBotIdentifier{}, defaultFilterOverrides{})
			uncachedTime := time.Since(start)
			if err != nil {
				t.Fatal(err)
			}
			uncached.Close(ctx)

			if cachedTime*4 > uncachedTime {
				t.Fatalf("second factory took %v, uncached compile %v; want under a quarter", cachedTime, uncachedTime)
			}
		})
	}
}
