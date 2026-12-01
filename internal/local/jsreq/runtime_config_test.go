package jsreq

import (
	"context"
	"errors"
	"strings"
	"sync"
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

// stopsWhenCancelledMidCall reports whether a scan from a factory built by
// newFactory stops when its context is cancelled after the guest is already
// running. The custom detect callback, which the guest calls once per token,
// cancels the context on its first call, so only the compiled code's own
// cancellation checks can stop the rest of the scan.
func stopsWhenCancelledMidCall(t *testing.T, newFactory func(context.Context, Callbacks) (*JsReqFactory, error)) bool {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var once sync.Once
	factory, err := newFactory(context.Background(), Callbacks{
		DetectSensitiveInfo: func(_ context.Context, tokens []string) []SensitiveInfoEntity {
			once.Do(cancel)
			return make([]SensitiveInfoEntity, len(tokens))
		},
	})
	if err != nil {
		t.Fatalf("factory: %v", err)
	}
	defer factory.Close(context.Background())
	inst := newTestInstance(t, factory)

	config := detectConfig()
	config.SkipCustomDetect = false
	_, err = inst.DetectSensitiveInfo(ctx, strings.Repeat("a ", 1<<16), config)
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
// cancellable one checks for cancellation while the guest runs. They share
// one compilation cache, and each keeps its own behaviour whichever was
// compiled first, so a cached build of one configuration is never handed to
// the other.
func TestFactoriesKeepTheirConfigurationAcrossCompilations(t *testing.T) {
	for i, cancellable := range []bool{true, false, true, false} {
		newFactory := NewFactory
		if cancellable {
			newFactory = NewCancellableFactory
		}
		if got := stopsWhenCancelledMidCall(t, newFactory); got != cancellable {
			t.Fatalf("factory %d (cancellable = %v): scan stopped when cancelled mid-call = %v", i, cancellable, got)
		}
	}
}

// A factory after the first reuses the guest compiled for its configuration
// rather than compiling it again. The comparison is with an uncached compile
// of the same configuration in the same process, so a slow machine slows
// both, and the fastest of three cached builds is used, so one scheduling
// pause cannot fail the test.
func TestFactoriesReuseTheCompiledGuest(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		newFactory  func(context.Context, Callbacks) (*JsReqFactory, error)
		cancellable bool
	}{
		"NewFactory":            {NewFactory, false},
		"NewCancellableFactory": {NewCancellableFactory, true},
	} {
		t.Run(name, func(t *testing.T) {
			build := func(newFactory func() (*JsReqFactory, error)) time.Duration {
				start := time.Now()
				factory, err := newFactory()
				elapsed := time.Since(start)
				if err != nil {
					t.Fatal(err)
				}
				factory.Close(ctx)
				return elapsed
			}
			cached := func() (*JsReqFactory, error) { return tc.newFactory(ctx, Callbacks{}) }
			build(cached)
			cachedTime := min(build(cached), build(cached), build(cached))

			uncachedConfig := wazero.NewRuntimeConfig().
				WithMemoryLimitPages(guestconfig.MemoryLimitPages).
				WithCloseOnContextDone(tc.cancellable)
			uncachedTime := build(func() (*JsReqFactory, error) {
				return newFactory(ctx, uncachedConfig, Callbacks{})
			})

			if cachedTime*4 > uncachedTime {
				t.Fatalf("cached factory took %v, uncached compile %v; want under a quarter", cachedTime, uncachedTime)
			}
		})
	}
}
