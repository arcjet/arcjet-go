package arcjet

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"time"
)

// OnGuardError selects what a helper does when policy could not be
// evaluated: Guard returned an error, the decision failed open, or a Resolve
// hook failed. The zero value is deny, so a policy literal that omits the
// field fails closed. OnGuardErrorAllow covers availability failures. Service
// denials, known rule denials, and misconfigured policies still block.
type OnGuardError int

const (
	// OnGuardErrorDeny blocks the action when policy was not evaluated.
	OnGuardErrorDeny OnGuardError = iota
	// OnGuardErrorAllow can proceed after an unavailable SDK verdict or a resolver
	// failure. A Guard service denial or a known rule denial still blocks.
	OnGuardErrorAllow
)

// String returns "deny" or "allow".
func (o OnGuardError) String() string {
	switch o {
	case OnGuardErrorDeny:
		return "deny"
	case OnGuardErrorAllow:
		return "allow"
	}
	// A value outside the two constants, which a caller can produce by
	// converting an integer.
	return fmt.Sprintf("OnGuardError(%d)", int(o))
}

// GuardActionInputs are the per-call values a GuardActionPolicy.Resolve hook
// computes from runtime input.
type GuardActionInputs struct {
	// Actor is the resolved actor identity available to remote policies.
	Actor string
	// Inputs are the resolved typed values exposed to remote policies.
	Inputs map[string]GuardPolicyInput
	// Rules are the resolved bound rule inputs.
	Rules []GuardRuleInput
}

// GuardActionPolicy describes one guarded action.
type GuardActionPolicy struct {
	// Action names the action. It is sent as the Guard label, so it must be a
	// valid label slug, and it names the capture event.
	Action string
	// Actor is an optional actor identity available to remote policies. An
	// empty string means unset.
	Actor string
	// Inputs are typed values exposed to remote policies.
	Inputs map[string]GuardPolicyInput
	// Rules are bound rule inputs. Guard is called even when Rules is empty,
	// because the server selects remote policy by label.
	Rules []GuardRuleInput
	// Resolve, when set, computes Actor, Inputs, and Rules at call time and
	// replaces the static fields above. An error counts as unevaluated
	// policy.
	Resolve func(ctx context.Context) (GuardActionInputs, error)
	// Metadata is attached to the Guard call and to the capture event. The
	// capture event's "outcome" key is written by GuardAction and overrides
	// any caller value of that name.
	Metadata Metadata
	// CorrelationID, when set, wins over the ID carried by the context.
	CorrelationID string
	// OnGuardError controls whether eligible availability failures block the action.
	OnGuardError OnGuardError
}

// GuardDeniedError is returned by GuardAction when policy evaluated and
// denied the action. It is returned regardless of OnGuardError.
type GuardDeniedError struct {
	Action   string
	Decision GuardDecision
	// Err is set when the decision was reached but something around it
	// failed, such as a locally enforced denial whose report to the server
	// did not send. The denial stands; Err says what else went wrong, so a
	// caller can alert on the lost telemetry rather than never learning of
	// it. Nil in the ordinary case.
	Err error
}

// Unwrap returns [GuardDeniedError.Err], so errors.Is and errors.As reach a
// failure that accompanied the denial.
func (e *GuardDeniedError) Unwrap() error { return e.Err }

// Error implements error.
func (e *GuardDeniedError) Error() string {
	return fmt.Sprintf("arcjet: denied action %q (%s)", e.Action, e.Decision.Reason)
}

// GuardUnavailableError is returned by GuardAction when policy could not be
// evaluated and the policy fails closed. Err holds the error Guard or Resolve
// returned, when there was one. Decision holds the SDK decision Guard
// returned, when there was one. The Go client returns both on a transport
// failure, so both fields can be set.
type GuardUnavailableError struct {
	Action   string
	Decision *GuardDecision
	Err      error
}

// Error implements error.
func (e *GuardUnavailableError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("arcjet: policy for action %q could not be evaluated: %v", e.Action, e.Err)
	}
	return fmt.Sprintf("arcjet: policy for action %q could not be evaluated", e.Action)
}

// Unwrap returns Err so errors.Is and errors.As see the underlying error.
func (e *GuardUnavailableError) Unwrap() error { return e.Err }

const (
	guardOutcomeSuccess     = "success"
	guardOutcomeDegraded    = "degraded"
	guardOutcomeDenied      = "denied"
	guardOutcomeError       = "error"
	guardOutcomeUnavailable = "unavailable"
)

// defaultGuardTimeout bounds a Decide service call whose context carries no
// deadline. Without it a service that accepts a connection and then stops
// responding would hang the caller forever rather than failing closed. It
// matches the Protect default. [GuardClient.Guard] applies it per RPC, so
// GuardAction inherits it; GuardAction keeps its own wrap because that one
// bounds the whole Guard call, local evaluation included, which is the budget
// a fail-closed action wants.
const defaultGuardTimeout = 2 * time.Second

func captureGuardOutcome(client *GuardClient, policy GuardActionPolicy, correlationID, decisionID, outcome string) {
	md := make(Metadata, len(policy.Metadata)+1)
	maps.Copy(md, policy.Metadata)
	md["outcome"] = outcome
	client.Capture(CaptureEvent{
		Action:        policy.Action,
		CorrelationID: correlationID,
		DecisionID:    decisionID,
		Metadata:      md,
	})
}

// GuardAction evaluates policy for one action and runs fn only if the policy
// allows it. It is the fail-closed helper for consequential effects: tool
// calls, jobs, and workers.
//
// A nil fn returns *GuardUnavailableError wrapping ErrNilAction; Guard is not
// called and no capture event is recorded. Otherwise, every call reaches
// Guard, including with no rules, because the server selects remote policy
// by the action label. An enforcement denial returns *GuardDeniedError. An
// unavailable decision returns *GuardUnavailableError by default. An explicit
// OnGuardErrorAllow may proceed when the SDK could not obtain a verdict.
//
// Each call records one capture event named policy.Action whose metadata
// "outcome" is "success", "degraded", "denied", "error", or "unavailable".
// A decision ID is attached when the decision has one. Capture is
// best-effort and never affects the returned values.
//
// The correlation ID is policy.CorrelationID when set, otherwise the ID
// carried by ctx via ContextWithCorrelationID, otherwise none.
func GuardAction[T any](ctx context.Context, client *GuardClient, policy GuardActionPolicy, fn func(context.Context) (T, error)) (T, error) {
	var zero T
	if fn == nil {
		return zero, &GuardUnavailableError{Action: policy.Action, Err: ErrNilAction}
	}
	if ctx == nil {
		// A nil context is misconfiguration, and a fail-closed helper must
		// not panic on it. Denying is better than substituting a background
		// context, which would run the action with no deadline and no
		// cancellation the caller can reach.
		return zero, &GuardUnavailableError{
			Action: policy.Action,
			Err:    fmt.Errorf("%w: context is nil", ErrGuardMisconfigured),
		}
	}
	correlationID := policy.CorrelationID
	if correlationID == "" {
		correlationID, _ = CorrelationIDFromContext(ctx)
	}
	// The action runs under the ID this call resolved, so a nested guard or
	// capture inside fn joins the same Sequence. A no-op when the context
	// already carries it.
	ctx = ContextWithCorrelationID(ctx, correlationID)

	inputs := GuardActionInputs{Actor: policy.Actor, Inputs: policy.Inputs, Rules: policy.Rules}
	var decision GuardDecision
	var guardErr error
	var guardCalled bool
	if policy.Resolve != nil {
		inputs, guardErr = policy.Resolve(ctx)
	}
	if guardErr == nil {
		req := GuardRequest{
			Label:         policy.Action,
			Inputs:        inputs.Inputs,
			Metadata:      policy.Metadata,
			CorrelationID: correlationID,
			Rules:         inputs.Rules,
		}
		if inputs.Actor != "" {
			actor := inputs.Actor
			req.Actor = &actor
		}
		guardCalled = true
		guardCtx, cancel := withDefaultDeadline(ctx, defaultGuardTimeout)
		decision, guardErr = client.Guard(guardCtx, req)
		cancel()
	}

	// A completed enforcement denial wins even when reporting it failed.
	if decision.IsDenied() && decision.Reason != ReasonError {
		captureGuardOutcome(client, policy, correlationID, decision.ID, guardOutcomeDenied)
		return zero, &GuardDeniedError{Action: policy.Action, Decision: decision, Err: guardErr}
	}

	// Guard marks a request it could not use with ErrGuardMisconfigured, and
	// that class is not an availability problem, so OnGuardErrorAllow does
	// not cover it: allowing there would run the action under policy that was
	// never evaluated. A Resolve hook that fails never reaches Guard and
	// stays governed by OnGuardError.
	hasDecision := decision.ID != "" || decision.Conclusion != ""
	misconfigured := guardCalled && errors.Is(guardErr, ErrGuardMisconfigured)

	degraded := false
	if guardActionUnavailable(decision, guardErr) {
		if (decision.IsDenied() && !decision.overridableUnavailable) || misconfigured || policy.OnGuardError != OnGuardErrorAllow {
			captureGuardOutcome(client, policy, correlationID, decision.ID, guardOutcomeUnavailable)
			unavailable := &GuardUnavailableError{Action: policy.Action, Err: guardErr}
			// guardCalled alone is not enough: a programmer error (nil client,
			// invalid label) also reaches client.Guard but returns the
			// zero-value decision, which is not a decision to report. Require
			// the decision to carry an ID or a conclusion too.
			if guardCalled && hasDecision {
				d := decision
				unavailable.Decision = &d
			}
			return zero, unavailable
		}
		degraded = true
	}

	out, err := fn(ctx)
	if err != nil {
		captureGuardOutcome(client, policy, correlationID, decision.ID, guardOutcomeError)
		return out, err
	}
	outcome := guardOutcomeSuccess
	if degraded {
		outcome = guardOutcomeDegraded
	}
	captureGuardOutcome(client, policy, correlationID, decision.ID, outcome)
	return out, nil
}

func guardActionUnavailable(decision GuardDecision, err error) bool {
	return err != nil || !decision.IsAllowed() || decision.HasFailedOpen()
}
