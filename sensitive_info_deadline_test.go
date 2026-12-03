package arcjet

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	decidev1 "github.com/arcjet/arcjet-go/internal/proto/decide/v1alpha1"
	"github.com/arcjet/arcjet-go/internal/proto/decide/v1alpha1/decidev1alpha1connect"
	decidev2 "github.com/arcjet/arcjet-go/internal/proto/decide/v2"
	"github.com/arcjet/arcjet-go/internal/proto/decide/v2/decidev2connect"
)

// expiringContext is a context whose deadline passes when expire is called,
// so a test can end it while a scan is running instead of racing a timer.
type expiringContext struct {
	context.Context
	done chan struct{}
	once sync.Once
}

func newExpiringContext() *expiringContext {
	return &expiringContext{Context: context.Background(), done: make(chan struct{})}
}

func (c *expiringContext) Deadline() (time.Time, bool) { return time.Now().Add(time.Hour), true }
func (c *expiringContext) Done() <-chan struct{}       { return c.done }
func (c *expiringContext) expire()                     { c.once.Do(func() { close(c.done) }) }

func (c *expiringContext) Err() error {
	select {
	case <-c.done:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

// scanStopper provides a custom detect callback that records that the scan
// reached it, ends the scan's context, and returns only once that context is
// done, so the guest is still running when the context ends.
type scanStopper struct {
	entered atomic.Bool
	end     func()
}

func (s *scanStopper) detect(ctx context.Context, tokens []string) []EntityType {
	s.entered.Store(true)
	s.end()
	<-ctx.Done()
	return make([]EntityType, len(tokens))
}

// context returns the scan's context: one whose deadline the callback makes
// pass, or, when cancelled is set, one the callback cancels.
func (s *scanStopper) context(t *testing.T, cancelled bool) context.Context {
	t.Helper()
	if cancelled {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		s.end = cancel
		return ctx
	}
	ctx := newExpiringContext()
	s.end = ctx.expire
	return ctx
}

// requireEntered fails the test unless the scan reached the callback, so a
// passing test stopped a scan that was running.
func (s *scanStopper) requireEntered(t *testing.T) {
	t.Helper()
	if !s.entered.Load() {
		t.Fatal("the scan never reached the detect callback")
	}
}

// warmScanFactory compiles eval's scan factory on a context the test does not
// end, so ending the scan's context can only stop the scan.
func warmScanFactory(t *testing.T, eval *localEvaluator) {
	t.Helper()
	if _, err := eval.scanFactoryLazy(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// A scan that the context stops before it finishes denies, with an error
// reason, rather than skipping the rule: Decide never sees the text, so a
// skipped rule would let the request through unchecked.
func TestSensitiveInfoDeniesWhenTheScanIsStopped(t *testing.T) {
	tests := []struct {
		name      string
		mode      Mode
		cancelled bool
		wantMsg   string
		wantState decidev1.RuleState
		wantOuter decidev1.Conclusion
	}{
		{
			name: "live, deadline", mode: ModeLive,
			wantMsg:   "sensitive info scan did not finish: context deadline exceeded",
			wantState: decidev1.RuleState_RULE_STATE_RUN, wantOuter: decidev1.Conclusion_CONCLUSION_DENY,
		},
		{
			name: "live, cancelled", mode: ModeLive, cancelled: true,
			wantMsg:   "sensitive info scan did not finish: context canceled",
			wantState: decidev1.RuleState_RULE_STATE_RUN, wantOuter: decidev1.Conclusion_CONCLUSION_DENY,
		},
		{
			name: "dry run, deadline", mode: ModeDryRun,
			wantMsg:   "sensitive info scan did not finish: context deadline exceeded",
			wantState: decidev1.RuleState_RULE_STATE_DRY_RUN, wantOuter: decidev1.Conclusion_CONCLUSION_ALLOW,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stopper := &scanStopper{}
			rule := SensitiveInfo(SensitiveInfoOptions{Mode: tt.mode, Deny: []EntityType{SensitiveInfoEmail}})
			var logs bytes.Buffer
			eval := newLazyLocalEvaluator(stopper.detect)
			eval.log = slog.New(slog.NewTextHandler(&logs, nil))
			defer eval.close(context.Background())
			warmScanFactory(t, eval)
			ctx := stopper.context(t, tt.cancelled)

			const text = "reach me at user@example.com"
			decision, err := rule.evaluateLocal(ctx, ProtectDetails{}, ProtectOptions{SensitiveInfoValue: text}, eval)
			if err != nil {
				t.Fatalf("evaluateLocal: %v", err)
			}
			stopper.requireEntered(t)
			if decision == nil {
				t.Fatal("expected a decision")
			}
			if got := decision.decision.GetConclusion(); got != tt.wantOuter {
				t.Fatalf("outer conclusion = %s, want %s", got, tt.wantOuter)
			}
			results := decision.decision.GetRuleResults()
			if len(results) != 1 {
				t.Fatalf("rule results = %#v", results)
			}
			result := results[0]
			if result.GetConclusion() != decidev1.Conclusion_CONCLUSION_DENY || result.GetState() != tt.wantState {
				t.Fatalf("rule result = %s/%s", result.GetConclusion(), result.GetState())
			}
			if got := result.GetReason().GetError().GetMessage(); got != tt.wantMsg {
				t.Fatalf("error reason = %q, want %q", got, tt.wantMsg)
			}
			if result.GetTtl() != 0 {
				t.Fatalf("ttl = %d, want 0 so the denial is never cached", result.GetTtl())
			}
			if n := strings.Count(logs.String(), "sensitive info scan did not finish"); n != 1 {
				t.Fatalf("warnings = %d, want 1: %q", n, logs.String())
			}
			if strings.Contains(logs.String(), "user@example.com") || strings.Contains(result.GetReason().GetError().GetMessage(), "user@example.com") {
				t.Fatal("the warning or error reason contains the scanned text")
			}
		})
	}
}

// Protect returns the denial even though the deadline has passed: a live
// local denial returns without calling Decide, and is reported on a context
// that the deadline does not cancel.
func TestProtectDeniesWhenTheDeadlineStopsTheScan(t *testing.T) {
	stopper := &scanStopper{}
	handler := &testDecideHandler{reportCh: make(chan struct{}, 1)}
	path, h := decidev1alpha1connect.NewDecideServiceHandler(handler)
	mux := http.NewServeMux()
	mux.Handle(path, h)

	// NewClient compiles the scan factory, so the deadline below cannot pass
	// while the guest compiles.
	client, err := NewClient(Config{
		Key:                 "ajkey_test",
		BaseURL:             "http://arcjet.test",
		HTTPClient:          &http.Client{Transport: handlerTransport{handler: mux}},
		Log:                 slog.New(slog.DiscardHandler),
		SensitiveInfoDetect: stopper.detect,
		Rules: []Rule{
			SensitiveInfo(SensitiveInfoOptions{Mode: ModeLive, Deny: []EntityType{SensitiveInfoEmail}}),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close(context.Background())

	ctx := stopper.context(t, false)
	decision, err := client.ProtectDetails(ctx, ProtectDetails{}, WithSensitiveInfoValue("reach me at user@example.com"))
	if err != nil {
		t.Fatalf("ProtectDetails: %v", err)
	}
	stopper.requireEntered(t)
	if !decision.IsDenied() || !decision.IsErrored() {
		t.Fatalf("decision = %#v, want a denial with an error reason", decision)
	}
	handler.waitReport(t)
	snap := handler.snapshot()
	if snap.decideCalls != 0 || snap.reportCalls != 1 {
		t.Fatalf("decide=%d report=%d, want the report-only path", snap.decideCalls, snap.reportCalls)
	}
}

// GuardSensitiveInfo submits a computed DENY when the context stops the scan,
// which the server enforces for a live rule, rather than resultError, which
// it treats as failing open.
func TestGuardSensitiveInfoDeniesWhenTheScanIsStopped(t *testing.T) {
	stopper := &scanStopper{}
	rule, err := GuardSensitiveInfo(GuardSensitiveInfoOptions{Mode: ModeLive, Deny: []EntityType{SensitiveInfoEmail}})
	if err != nil {
		t.Fatal(err)
	}
	eval := newLazyLocalEvaluator(stopper.detect)
	defer eval.close(context.Background())
	warmScanFactory(t, eval)
	ctx := stopper.context(t, true)

	sub, err := rule.Text("reach me at user@example.com").guardSubmission(ctx, eval)
	if err != nil {
		t.Fatal(err)
	}
	stopper.requireEntered(t)
	wire, err := jsonMarshal(sub)
	if err != nil {
		t.Fatal(err)
	}
	body := string(wire)
	if strings.Contains(body, "resultError") {
		t.Fatalf("submission reports resultError, which fails open: %s", body)
	}
	if !strings.Contains(body, `"conclusion":"GUARD_CONCLUSION_DENY"`) || !strings.Contains(body, `"detected":false`) {
		t.Fatalf("submission is not a computed DENY with nothing detected: %s", body)
	}
	if strings.Contains(body, "user@example.com") {
		t.Fatalf("submission contains the scanned text: %s", body)
	}
}

// Guard cannot deliver the computed DENY once the caller's context has ended,
// because its call to Arcjet runs on the same context. It still denies: a
// failed Guard call returns DENY with reason ERROR alongside the RPC error.
func TestGuardDeniesWhenCancellationStopsTheScan(t *testing.T) {
	stopper := &scanStopper{}
	handler := &testGuardHandler{resp: &decidev2.GuardResponse{
		Decision: &decidev2.GuardDecision{Id: "gdec_stopped", Conclusion: decidev2.GuardConclusion_GUARD_CONCLUSION_ALLOW},
	}}
	path, h := decidev2connect.NewDecideServiceHandler(handler)
	mux := http.NewServeMux()
	mux.Handle(path, h)
	client, err := NewGuardClient(GuardConfig{
		Key:                 "ajkey_test",
		BaseURL:             "http://arcjet.test",
		HTTPClient:          &http.Client{Transport: handlerTransport{handler: mux}},
		SensitiveInfoDetect: stopper.detect,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close(context.Background())
	rule, err := GuardSensitiveInfo(GuardSensitiveInfoOptions{Mode: ModeLive, Deny: []EntityType{SensitiveInfoEmail}})
	if err != nil {
		t.Fatal(err)
	}
	warmScanFactory(t, client.local)
	ctx := stopper.context(t, true)

	decision, err := client.Guard(ctx, GuardRequest{
		Label: "tools.stopped",
		Rules: []GuardRuleInput{rule.Text("reach me at user@example.com")},
	})
	stopper.requireEntered(t)
	if err == nil {
		t.Fatal("Guard on a cancelled context: err = nil, want the RPC error")
	}
	if decision.Conclusion != ConclusionDeny || decision.Reason != ReasonError {
		t.Fatalf("decision = %s/%s, want DENY with reason ERROR", decision.Conclusion, decision.Reason)
	}
}

// A LOCAL remote-policy input whose scan the context stops is attested as a
// DENY with nothing detected, like input over the scan limit, rather than
// LOCAL_POLICY_ERROR.
func TestRemotePolicyLocalResultDeniesWhenTheScanIsStopped(t *testing.T) {
	stopper := &scanStopper{}
	policy := &decidev2.GuardLocalPolicyProjection{PolicyId: "policy-id", Revision: "revision-1"}
	rule := &decidev2.GuardLocalSensitiveInfoRule{EntityFilter: &decidev2.GuardLocalSensitiveInfoRule_EntitiesDeny{
		EntitiesDeny: &decidev2.EntityList{Entities: []string{"EMAIL"}},
	}}
	eval := newLazyLocalEvaluator(stopper.detect)
	defer eval.close(context.Background())
	warmScanFactory(t, eval)
	runtime := newRemotePolicyRuntime(&blockingPolicyClient{}, "key", "ua", eval, nil)
	ctx := stopper.context(t, true)

	result := runtime.localResult(ctx, policy, rule, "reach me at user@example.com")
	stopper.requireEntered(t)
	if result.GetError() != nil {
		t.Fatalf("result is an error, which fails open: %#v", result.GetError())
	}
	computed := result.GetLocalSensitiveInfo()
	if computed.GetConclusion() != decidev2.GuardConclusion_GUARD_CONCLUSION_DENY {
		t.Fatalf("conclusion = %v, want DENY", computed.GetConclusion())
	}
	if computed.GetDetected() || len(computed.GetDetectedEntityTypes()) != 0 || len(computed.GetDetectedEntities()) != 0 {
		t.Fatalf("an unfinished scan must report no detection: %#v", computed)
	}
}

// A backend scan that its context stopped part way can still report what it
// found. What it found is denied, as for any incomplete scan; only a stopped
// scan that found nothing is denied as unscanned.
func TestStoppedScanDeniesWhatItFound(t *testing.T) {
	found := []DetectedSensitiveInfoEntity{{Start: 0, End: 5, Type: SensitiveInfoGivenName}}
	for _, tt := range []struct {
		name    string
		denied  []DetectedSensitiveInfoEntity
		wantMsg string
	}{
		{name: "found something", denied: found, wantMsg: sensitiveInfoFailureMessage},
		{name: "found nothing", wantMsg: "sensitive info scan did not finish: context deadline exceeded"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stopped := &SensitiveInfoIncompleteScanError{Denied: tt.denied, Err: context.DeadlineExceeded}
			eval := newLazyLocalEvaluator(nil)
			eval.log = slog.New(slog.DiscardHandler)
			defer eval.close(context.Background())

			rule := SensitiveInfo(SensitiveInfoOptions{
				Mode:    ModeLive,
				Deny:    []EntityType{SensitiveInfoGivenName},
				Backend: &mockBackend{err: stopped},
			})
			decision, err := rule.evaluateLocal(context.Background(), ProtectDetails{}, ProtectOptions{SensitiveInfoValue: "Sarah"}, eval)
			if err != nil {
				t.Fatalf("evaluateLocal: %v", err)
			}
			if decision == nil || !decision.liveDeny() {
				t.Fatalf("expected a live denial, got %#v", decision)
			}
			if got := decision.decision.GetReason().GetError().GetMessage(); got != tt.wantMsg {
				t.Fatalf("error reason = %q, want %q", got, tt.wantMsg)
			}

			guardRule, err := GuardSensitiveInfo(GuardSensitiveInfoOptions{
				Mode:    ModeLive,
				Deny:    []EntityType{SensitiveInfoGivenName},
				Backend: &mockBackend{err: stopped},
			})
			if err != nil {
				t.Fatal(err)
			}
			sub, err := guardRule.Text("Sarah").guardSubmission(context.Background(), eval)
			if err != nil {
				t.Fatal(err)
			}
			wire, err := jsonMarshal(sub)
			if err != nil {
				t.Fatal(err)
			}
			body := string(wire)
			wantDetected := `"detected":false`
			if len(tt.denied) > 0 {
				wantDetected = `"detected":true`
			}
			if !strings.Contains(body, `"conclusion":"GUARD_CONCLUSION_DENY"`) || !strings.Contains(body, wantDetected) {
				t.Fatalf("Guard submission = %s, want a computed DENY with %s", body, wantDetected)
			}

			runtime := newRemotePolicyRuntime(&blockingPolicyClient{}, "key", "ua", eval, &mockBackend{err: stopped})
			policyRule := &decidev2.GuardLocalSensitiveInfoRule{EntityFilter: &decidev2.GuardLocalSensitiveInfoRule_EntitiesDeny{
				EntitiesDeny: &decidev2.EntityList{Entities: []string{string(SensitiveInfoGivenName)}},
			}}
			computed := runtime.localResult(context.Background(), &decidev2.GuardLocalPolicyProjection{PolicyId: "p1"}, policyRule, "Sarah").GetLocalSensitiveInfo()
			if computed.GetConclusion() != decidev2.GuardConclusion_GUARD_CONCLUSION_DENY {
				t.Fatalf("remote policy conclusion = %v, want DENY", computed.GetConclusion())
			}
			if computed.GetDetected() != (len(tt.denied) > 0) {
				t.Fatalf("remote policy detected = %v, want %v", computed.GetDetected(), len(tt.denied) > 0)
			}
		})
	}
}
