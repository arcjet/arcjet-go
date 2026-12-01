package arcjet

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	decidev1 "github.com/arcjet/arcjet-go/internal/proto/decide/v1alpha1"
	"github.com/arcjet/arcjet-go/internal/proto/decide/v1alpha1/decidev1alpha1connect"
	decidev2 "github.com/arcjet/arcjet-go/internal/proto/decide/v2"
)

// waitForDone is a custom detect callback that returns only once the scan's
// context is done, so the guest is still running when the deadline passes or
// the context is cancelled.
func waitForDone(ctx context.Context, tokens []string) []EntityType {
	<-ctx.Done()
	return make([]EntityType, len(tokens))
}

// stoppedScanContext returns a context that ends while a scan using
// waitForDone is running: by its deadline, or by cancellation from inside
// the callback.
func stoppedScanContext(t *testing.T, cancelled bool) (context.Context, SensitiveInfoDetect) {
	t.Helper()
	if !cancelled {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		t.Cleanup(cancel)
		return ctx, waitForDone
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return ctx, func(ctx context.Context, tokens []string) []EntityType {
		cancel()
		return waitForDone(ctx, tokens)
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
			ctx, detect := stoppedScanContext(t, tt.cancelled)
			rule := SensitiveInfo(SensitiveInfoOptions{Mode: tt.mode, Deny: []EntityType{SensitiveInfoEmail}})
			var logs bytes.Buffer
			eval := newLazyLocalEvaluator(detect)
			eval.log = slog.New(slog.NewTextHandler(&logs, nil))
			defer eval.close(context.Background())

			const text = "reach me at user@example.com"
			decision, err := rule.evaluateLocal(ctx, ProtectDetails{}, ProtectOptions{SensitiveInfoValue: text}, eval)
			if err != nil {
				t.Fatalf("evaluateLocal: %v", err)
			}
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
	handler := &testDecideHandler{reportCh: make(chan struct{}, 1)}
	path, h := decidev1alpha1connect.NewDecideServiceHandler(handler)
	mux := http.NewServeMux()
	mux.Handle(path, h)

	client, err := NewClient(Config{
		Key:                 "ajkey_test",
		BaseURL:             "http://arcjet.test",
		HTTPClient:          &http.Client{Transport: handlerTransport{handler: mux}},
		Log:                 slog.New(slog.DiscardHandler),
		SensitiveInfoDetect: waitForDone,
		Rules: []Rule{
			SensitiveInfo(SensitiveInfoOptions{Mode: ModeLive, Deny: []EntityType{SensitiveInfoEmail}}),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close(context.Background())

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	decision, err := client.ProtectDetails(ctx, ProtectDetails{}, WithSensitiveInfoValue("reach me at user@example.com"))
	if err != nil {
		t.Fatalf("ProtectDetails: %v", err)
	}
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
	ctx, detect := stoppedScanContext(t, true)
	rule, err := GuardSensitiveInfo(GuardSensitiveInfoOptions{Mode: ModeLive, Deny: []EntityType{SensitiveInfoEmail}})
	if err != nil {
		t.Fatal(err)
	}
	eval := newLazyLocalEvaluator(detect)
	defer eval.close(context.Background())

	sub, err := rule.Text("reach me at user@example.com").guardSubmission(ctx, eval)
	if err != nil {
		t.Fatal(err)
	}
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

// A LOCAL remote-policy input whose scan the context stops is attested as a
// DENY with nothing detected, like input over the scan limit, rather than
// LOCAL_POLICY_ERROR.
func TestRemotePolicyLocalResultDeniesWhenTheScanIsStopped(t *testing.T) {
	ctx, detect := stoppedScanContext(t, true)
	policy := &decidev2.GuardLocalPolicyProjection{PolicyId: "policy-id", Revision: "revision-1"}
	rule := &decidev2.GuardLocalSensitiveInfoRule{EntityFilter: &decidev2.GuardLocalSensitiveInfoRule_EntitiesDeny{
		EntitiesDeny: &decidev2.EntityList{Entities: []string{"EMAIL"}},
	}}
	eval := newLazyLocalEvaluator(detect)
	defer eval.close(context.Background())
	runtime := newRemotePolicyRuntime(&blockingPolicyClient{}, "key", "ua", eval, nil)

	result := runtime.localResult(ctx, policy, rule, "reach me at user@example.com")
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
