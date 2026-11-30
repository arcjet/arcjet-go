package arcjet

import (
	"encoding/json"
	"strconv"

	"google.golang.org/protobuf/encoding/protojson"

	decidev2 "github.com/arcjet/arcjet-go/internal/proto/decide/v2"
)

type guardRuleSubmissionWire struct {
	ConfigID string  `json:"configId"`
	InputID  string  `json:"inputId"`
	Label    *string `json:"label,omitempty"`
	// MetadataJSON carries per-key JSON-encoded metadata. The legacy plain-string
	// `metadata` field is deliberately not written: the server prefers this one
	// and falls back to the legacy map only for older SDKs.
	MetadataJSON map[string]string `json:"metadataJson,omitempty"`
	Rule         map[string]any    `json:"rule"`
	Mode         string            `json:"mode"`

	// metadata is the caller's un-encoded metadata. Unexported so it is not
	// serialized: Guard encodes it once it knows the rule's index, which the
	// warning message needs.
	metadata Metadata
}

type guardResponseWire struct {
	Decision guardDecisionWire `json:"decision"`
	// The proto/wire field is named "errors" but carries request-validation
	// diagnostics (the decision is still valid) — surfaced as
	// GuardDecision.Warnings.
	Warnings []Warning `json:"errors,omitempty"`
}

type guardDecisionWire struct {
	ID          string                `json:"id"`
	Conclusion  protoEnumName         `json:"conclusion"`
	Reason      protoEnumName         `json:"reason"`
	RuleResults []guardRuleResultWire `json:"ruleResults"`
}

type guardRuleResultWire struct {
	ResultID           string                      `json:"resultId"`
	ConfigID           string                      `json:"configId"`
	InputID            string                      `json:"inputId"`
	Type               protoEnumName               `json:"type"`
	TokenBucket        *GuardTokenBucketResult     `json:"tokenBucket,omitempty"`
	FixedWindow        *GuardFixedWindowResult     `json:"fixedWindow,omitempty"`
	SlidingWindow      *GuardSlidingWindowResult   `json:"slidingWindow,omitempty"`
	PromptInjection    *GuardPromptResult          `json:"promptInjection,omitempty"`
	ModerateContent    *GuardModerateContentResult `json:"moderateContent,omitempty"`
	LocalSensitiveInfo *GuardSensitiveInfoResult   `json:"localSensitiveInfo,omitempty"`
	LocalCustom        *GuardLocalCustomResult     `json:"localCustom,omitempty"`
	Error              *ArcjetError                `json:"error,omitempty"`
	NotRun             map[string]any              `json:"notRun,omitempty"`
	// Additive proto field; the Decide service does not emit per-rule
	// diagnostics yet, so this decodes empty until then.
	Warnings []Warning `json:"warnings,omitempty"`
}

// GuardDecision is the result of a Guard evaluation.
type GuardDecision struct {
	// ID is the server decision ID. It is empty when best-effort reporting of a
	// locally enforced decision fails.
	ID         string
	Conclusion Conclusion
	Reason     ReasonType
	Results    []GuardRuleResult
	// PolicyEvaluation reports remote-policy selection and availability.
	PolicyEvaluation *GuardPolicyEvaluation
	// PolicyResults are remote-policy results, separate from positional SDK rule Results.
	PolicyResults []GuardPolicyResult
	// Warnings are decision-level diagnostics from request validation (e.g. an
	// invalid metadata key that was stripped). The decision is still valid;
	// warnings never change the conclusion.
	Warnings                []Warning
	requiredChecksCompleted bool
	overridableUnavailable  bool
}

// IsAllowed reports whether Arcjet allowed the Guard call.
func (d GuardDecision) IsAllowed() bool {
	return d.Conclusion == ConclusionAllow
}

// IsDenied reports whether Arcjet denied the Guard call.
func (d GuardDecision) IsDenied() bool {
	return d.Conclusion == ConclusionDeny
}

// ErrorResults returns the rule results that errored — rules (or the decision
// itself) that could not be processed. Empty when nothing errored. Each carries
// its *ArcjetError in Error; correlate one to a rule via ConfigID/InputID.
// An errored rule result uses an ALLOW placeholder. The aggregate can deny.
func (d GuardDecision) ErrorResults() []GuardRuleResult {
	var out []GuardRuleResult
	for _, r := range d.Results {
		if r.Error != nil {
			out = append(out, r)
		}
	}
	for _, r := range d.PolicyResults {
		if r.Error != nil {
			out = append(out, erroredGuardRuleResult(r.Error.Code, r.Error.Message))
		}
	}
	if d.PolicyEvaluation != nil && (d.PolicyEvaluation.Status == GuardPolicyStatusIncomplete || d.PolicyEvaluation.Status == GuardPolicyStatusUnavailable) {
		out = append(out, erroredGuardRuleResult("REMOTE_POLICY_UNAVAILABLE", "remote Guard policy was unavailable"))
	}
	return out
}

// GuardPolicyStatus is the aggregate remote-policy evaluation status.
type GuardPolicyStatus string

const (
	// GuardPolicyStatusUnknown represents an unspecified or future status.
	GuardPolicyStatusUnknown GuardPolicyStatus = "UNKNOWN"
	// GuardPolicyStatusNotConfigured means no remote policy matched the label.
	GuardPolicyStatusNotConfigured GuardPolicyStatus = "NOT_CONFIGURED"
	// GuardPolicyStatusApplied means the remote policy was fully evaluated.
	GuardPolicyStatusApplied GuardPolicyStatus = "APPLIED"
	// GuardPolicyStatusIncomplete means required policy evaluation was incomplete.
	GuardPolicyStatusIncomplete GuardPolicyStatus = "INCOMPLETE"
	// GuardPolicyStatusUnavailable means the remote policy could not be evaluated.
	GuardPolicyStatusUnavailable GuardPolicyStatus = "UNAVAILABLE"
)

// GuardPolicyEvaluation describes remote-policy selection for a Guard call.
type GuardPolicyEvaluation struct {
	Revision        string            `json:"revision"`
	Status          GuardPolicyStatus `json:"status"`
	RefreshRequired bool              `json:"refreshRequired"`
}

// GuardPolicyResult is one remotely configured rule result. Variant fields are
// nil unless that variant was evaluated; unknown variants fail open.
type GuardPolicyResult struct {
	ResultID             string                           `json:"resultId"`
	PolicyID             string                           `json:"policyId"`
	PolicyRevision       string                           `json:"policyRevision"`
	RuleID               string                           `json:"ruleId"`
	Type                 GuardRuleType                    `json:"type"`
	Mode                 Mode                             `json:"mode"`
	Execution            GuardRuleExecution               `json:"execution"`
	Source               GuardRuleSource                  `json:"source"`
	Conclusion           Conclusion                       `json:"conclusion"`
	Reason               ReasonType                       `json:"reason"`
	PromptInjection      *GuardPromptResult               `json:"promptInjection,omitempty"`
	AllowedStringValues  *GuardStringConstraintResult     `json:"allowedStringValues,omitempty"`
	DeniedStringValues   *GuardStringConstraintResult     `json:"deniedStringValues,omitempty"`
	StringLength         *GuardStringConstraintResult     `json:"stringLength,omitempty"`
	StringListMembership *GuardStringListMembershipResult `json:"stringListMembership,omitempty"`
	LocalSensitiveInfo   *GuardSensitiveInfoResult        `json:"localSensitiveInfo,omitempty"`
	PolicyExpression     *GuardPolicyExpressionResult     `json:"policyExpression,omitempty"`
	Error                *ArcjetError                     `json:"error,omitempty"`
	NotRun               bool                             `json:"notRun,omitempty"`
	// SensitiveInfo is a sensitive-information detection Arcjet ran on the
	// server, so Arcjet saw the value; Execution is [GuardRuleExecutionServer].
	// LocalSensitiveInfo is the in-process detection, where the value never
	// left the SDK.
	SensitiveInfo *GuardSensitiveInfoResult `json:"sensitiveInfo,omitempty"`
	// IPThreat is IP threat intelligence for the destinations a call would
	// contact, evaluated by Arcjet.
	IPThreat *GuardIPThreatResult `json:"ipThreat,omitempty"`
}

// GuardIPThreatResult is Arcjet's assessment of the destinations a call would
// contact, from the same IP threat intelligence Protect uses for the caller of
// an HTTP request. It describes the destination with the worst assessment.
type GuardIPThreatResult struct {
	Conclusion Conclusion `json:"conclusion"`
	// Detected reports whether the worst destination scored high or critical.
	Detected bool `json:"detected"`
	// RiskLevel is the worst risk: "none", "low", "medium", "high" or
	// "critical". Later servers may add values, so treat an unrecognized one
	// as unknown rather than as an error.
	RiskLevel string `json:"riskLevel"`
	// Reputation is the reputation of the address that produced RiskLevel.
	Reputation string `json:"reputation"`
	// Activities are activities observed for that address, such as "malware"
	// or "botnet".
	Activities []string `json:"activities"`
	// Host is the destination that produced the worst assessment. It is empty
	// when nothing scored above "none".
	Host string `json:"host"`
	// IP is the address that was looked up for Host.
	IP string `json:"ip"`
}

// GuardPolicyExpressionResult is the result of a remote policy rule decided by
// the policy's expression language.
//
// It carries the conclusion and nothing more. Which conditions fired is a
// property of the compiled artifact named by PolicyRevision, not something the
// result restates.
type GuardPolicyExpressionResult struct {
	Conclusion Conclusion `json:"conclusion"`
}

// GuardRuleExecution identifies where a remote rule was evaluated.
type GuardRuleExecution string

const (
	GuardRuleExecutionUnknown GuardRuleExecution = "UNKNOWN"
	GuardRuleExecutionSDK     GuardRuleExecution = "SDK"
	GuardRuleExecutionServer  GuardRuleExecution = "SERVER"
)

// GuardRuleSource identifies where a rule was configured.
type GuardRuleSource string

const (
	GuardRuleSourceRemote GuardRuleSource = "REMOTE"
)

// GuardStringMatchOperator identifies string matching semantics.
type GuardStringMatchOperator string

const (
	GuardStringMatchOperatorExact       GuardStringMatchOperator = "EXACT"
	GuardStringMatchOperatorEmailDomain GuardStringMatchOperator = "EMAIL_DOMAIN"
	GuardStringMatchOperatorUnknown     GuardStringMatchOperator = "UNKNOWN"
)

type GuardStringConstraintResult struct {
	Conclusion    Conclusion                `json:"conclusion"`
	MatchOperator *GuardStringMatchOperator `json:"matchOperator,omitempty"`
}

// GuardStringListMembershipResult contains a string-list membership result.
type GuardStringListMembershipResult struct {
	Conclusion Conclusion `json:"conclusion"`
	Matched    bool       `json:"matched"`
}

// HasFailedOpen reports whether this decision returned ALLOW only because a
// rule or the decision could not be processed — i.e. it failed open. Gate a
// fail-closed policy on this:
//
//	if decision.HasFailedOpen() {
//		return deny()
//	}
//
// "Failed open" describes an outcome of this decision, not the policy
// configuration.
func (d GuardDecision) HasFailedOpen() bool {
	return d.Conclusion == ConclusionAllow && !d.requiredChecksCompleted && len(d.ErrorResults()) > 0
}

// Err returns the first per-rule ArcjetError carried by this decision, or nil
// if no rule errored. Warnings are not errors and are not returned here. Useful
// with errors.Is / errors.As when bubbling up Arcjet errors to handlers.
func (d GuardDecision) Err() error {
	for _, r := range d.Results {
		if r.Error != nil {
			return *r.Error
		}
	}
	return nil
}

// GuardRuleResult is the per-rule result included in a Guard decision.
type GuardRuleResult struct {
	ResultID           string
	ConfigID           string
	InputID            string
	Type               GuardRuleType
	Conclusion         Conclusion
	Reason             ReasonType
	TokenBucket        *GuardTokenBucketResult
	FixedWindow        *GuardFixedWindowResult
	SlidingWindow      *GuardSlidingWindowResult
	PromptInjection    *GuardPromptResult
	ModerateContent    *GuardModerateContentResult
	LocalSensitiveInfo *GuardSensitiveInfoResult
	LocalCustom        *GuardLocalCustomResult
	Error              *ArcjetError
	NotRun             bool
	// Warnings are per-rule diagnostics: this rule was processed correctly
	// (the result is trustworthy) but something about it should be fixed.
	// Informational; never changes the rule's conclusion. Empty until the
	// Decide service emits per-rule diagnostics.
	Warnings []Warning
}

// GuardTokenBucketResult contains Guard token bucket result details.
type GuardTokenBucketResult struct {
	Conclusion            Conclusion `json:"conclusion"`
	RemainingTokens       int        `json:"remainingTokens"`
	MaxTokens             int        `json:"maxTokens"`
	ResetAtUnixSeconds    int64      `json:"resetAtUnixSeconds"`
	RefillRate            int        `json:"refillRate"`
	RefillIntervalSeconds int        `json:"refillIntervalSeconds"`
}

// GuardFixedWindowResult contains Guard fixed window result details.
type GuardFixedWindowResult struct {
	Conclusion         Conclusion `json:"conclusion"`
	RemainingRequests  int        `json:"remainingRequests"`
	MaxRequests        int        `json:"maxRequests"`
	ResetAtUnixSeconds int64      `json:"resetAtUnixSeconds"`
	WindowSeconds      int        `json:"windowSeconds"`
}

// GuardSlidingWindowResult contains Guard sliding window result details.
type GuardSlidingWindowResult struct {
	Conclusion         Conclusion `json:"conclusion"`
	RemainingRequests  int        `json:"remainingRequests"`
	MaxRequests        int        `json:"maxRequests"`
	ResetAtUnixSeconds int64      `json:"resetAtUnixSeconds"`
	IntervalSeconds    int        `json:"intervalSeconds"`
}

// GuardPromptResult contains Guard prompt injection result details.
type GuardPromptResult struct {
	Conclusion Conclusion         `json:"conclusion"`
	Detected   bool               `json:"detected"`
	Billing    *GuardBillingUsage `json:"billing,omitempty"`
}

// GuardModerateContentResult contains Guard content moderation result details.
// Detected is the binary verdict; Billing is optional usage in text_units.
type GuardModerateContentResult struct {
	Conclusion Conclusion         `json:"conclusion"`
	Detected   bool               `json:"detected"`
	Billing    *GuardBillingUsage `json:"billing,omitempty"`
	// DetectedCategories lists the categories of harmful content detected,
	// such as "HATE_SPEECH" or "INSULTS", in a fixed order rather than by
	// score. Scores and thresholds are never returned.
	//
	// Detected is authoritative. DetectedCategories is empty when nothing was
	// detected, and can also be empty when harmful content was detected but
	// categories are unavailable, for example from an older server. New
	// categories may be added, so treat an unrecognized value as harmful
	// content of an unknown kind.
	DetectedCategories []ModerationCategory `json:"detectedCategories,omitempty"`
}

// GuardBillingUsage contains metered usage for a Guard rule evaluation.
type GuardBillingUsage struct {
	Unit  string `json:"unit"`
	Count uint64 `json:"count"`
}

// UnmarshalJSON accepts the quoted uint64 representation emitted by
// protojson while retaining the natural uint64 public API.
func (b *GuardBillingUsage) UnmarshalJSON(data []byte) error {
	var wire struct {
		Unit  string          `json:"unit"`
		Count json.RawMessage `json:"count"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	b.Unit = wire.Unit
	if len(wire.Count) == 0 {
		b.Count = 0
		return nil
	}
	var quoted string
	if err := json.Unmarshal(wire.Count, &quoted); err == nil {
		count, err := strconv.ParseUint(quoted, 10, 64)
		if err != nil {
			return err
		}
		b.Count = count
		return nil
	}
	return json.Unmarshal(wire.Count, &b.Count)
}

// GuardSensitiveInfoResult contains Guard sensitive information result details.
type GuardSensitiveInfoResult struct {
	Conclusion          Conclusion   `json:"conclusion"`
	Detected            bool         `json:"detected"`
	DetectedEntityTypes []EntityType `json:"detectedEntityTypes"`
	// Billing is metered usage in text_units. It is set only for a detection
	// Arcjet ran on the server, and can be nil there too; a local detection
	// runs on your own hardware and is never billed.
	Billing *GuardBillingUsage `json:"billing,omitempty"`
}

// GuardLocalCustomResult contains custom local Guard result details.
type GuardLocalCustomResult struct {
	Conclusion Conclusion        `json:"conclusion"`
	Data       map[string]string `json:"data,omitempty"`
}

// IsDenied reports whether this Guard rule result denied the Guard call.
func (r GuardRuleResult) IsDenied() bool {
	return r.Conclusion == ConclusionDeny
}

// IsErrored reports whether this Guard rule result contains an error.
func (r GuardRuleResult) IsErrored() bool {
	return r.Error != nil
}

func (resp guardResponseWire) toGuardDecision() GuardDecision {
	results := make([]GuardRuleResult, 0, len(resp.Decision.RuleResults))
	for _, r := range resp.Decision.RuleResults {
		results = append(results, r.toGuardRuleResult())
	}
	return GuardDecision{
		ID:         resp.Decision.ID,
		Conclusion: parseConclusion(string(resp.Decision.Conclusion)),
		Reason:     parseGuardReason(string(resp.Decision.Reason)),
		Results:    results,
		Warnings:   warningsFromWire(resp.Warnings),
	}
}

// guardErrorDecision denies when Guard cannot obtain a usable response.
func guardErrorDecision(code, message string) GuardDecision {
	return GuardDecision{
		Conclusion: ConclusionDeny,
		Reason:     ReasonError,
		Results:    []GuardRuleResult{erroredGuardRuleResult(code, message)},
	}
}

// erroredGuardRuleResult describes an error without rule correlation.
func erroredGuardRuleResult(code, message string) GuardRuleResult {
	return GuardRuleResult{
		Conclusion: ConclusionAllow,
		Reason:     ReasonError,
		Error:      &ArcjetError{Code: code, Message: message},
	}
}

// warningsFromWire copies the decoded wire warnings into a fresh slice,
// preserving exactly what the server sent. The values arrive via
// protojson.Marshal -> json.Unmarshal from a validated proto, so the fields are
// always well-typed strings; a copy here keeps the public Warnings slice
// independent of the wire struct without mutating server-provided values.
func warningsFromWire(in []Warning) []Warning {
	if len(in) == 0 {
		return nil
	}
	return append([]Warning(nil), in...)
}

func guardDecisionFromProto(resp *decidev2.GuardResponse) GuardDecision {
	if resp == nil {
		return guardErrorDecision("NO_DECISION", "empty guard response")
	}
	decision := resp.GetDecision()
	if decision == nil {
		return guardErrorDecision("NO_DECISION", "empty guard response")
	}
	// Keep the mature SDK-rule conversion independent while converting the new
	// remote-policy surface directly from generated protobuf values.
	data, err := protojson.Marshal(resp)
	if err != nil {
		return guardErrorDecision("TRANSPORT_ERROR", err.Error())
	}
	var wire guardResponseWire
	if err := json.Unmarshal(data, &wire); err != nil {
		return guardErrorDecision("TRANSPORT_ERROR", err.Error())
	}
	out := wire.toGuardDecision()
	if p := decision.GetPolicyEvaluation(); p != nil {
		out.PolicyEvaluation = &GuardPolicyEvaluation{Revision: p.GetRevision(), Status: policyStatus(p.GetStatus()), RefreshRequired: p.GetRefreshRequired()}
	}
	out.PolicyResults = make([]GuardPolicyResult, 0, len(decision.GetPolicyRuleResults()))
	for _, p := range decision.GetPolicyRuleResults() {
		out.PolicyResults = append(out.PolicyResults, policyResultFromProto(p))
	}
	return out
}

func enforcedGuardDecision(resp *decidev2.GuardResponse, request *decidev2.GuardRequest) GuardDecision {
	decision := guardDecisionFromProto(resp)
	if decision.IsDenied() {
		if resp.GetDecision().GetConclusion() != decidev2.GuardConclusion_GUARD_CONCLUSION_DENY {
			decision.overridableUnavailable = !hasLocalLiveDenial(request)
		}
		return decision
	}
	if resp.GetDecision().GetId() == "" || resp.GetDecision().GetConclusion() != decidev2.GuardConclusion_GUARD_CONCLUSION_ALLOW {
		failure := guardErrorDecision("NO_DECISION", "invalid Guard decision conclusion")
		failure.overridableUnavailable = !hasLocalLiveDenial(request) && !hasReturnedDenial(decision)
		return failure
	}
	if requiredGuardCheckIncomplete(decision, request.GetRuleSubmissions(), resp.GetDecision().GetRuleResults()) {
		decision.overridableUnavailable = !hasLocalLiveDenial(request) && !hasReturnedDenial(decision)
		decision.Conclusion, decision.Reason = ConclusionDeny, ReasonError
		decision.Results = append(decision.Results, erroredGuardRuleResult("REQUIRED_RULE_INCOMPLETE", "A required Guard rule could not be evaluated"))
	} else if decision.HasFailedOpen() {
		decision.requiredChecksCompleted = true
	}
	return decision
}

func hasLocalLiveDenial(request *decidev2.GuardRequest) bool {
	for _, submission := range request.GetRuleSubmissions() {
		if submission.GetMode() == decidev2.GuardRuleMode_GUARD_RULE_MODE_DRY_RUN {
			continue
		}
		rule := submission.GetRule()
		if rule.GetLocalCustom().GetResultComputed().GetConclusion() == decidev2.GuardConclusion_GUARD_CONCLUSION_DENY ||
			rule.GetLocalSensitiveInfo().GetResultComputed().GetConclusion() == decidev2.GuardConclusion_GUARD_CONCLUSION_DENY {
			return true
		}
	}
	return false
}

func hasReturnedDenial(decision GuardDecision) bool {
	for _, rule := range decision.Results {
		if rule.IsDenied() {
			return true
		}
	}
	for _, rule := range decision.PolicyResults {
		if rule.Conclusion == ConclusionDeny {
			return true
		}
	}
	return false
}

// guardLabelRejected signals that the supplied policy label was invalid.
const guardLabelRejected = "AJ1023"

func guardPolicyIncomplete(decision GuardDecision) bool {
	if policy := decision.PolicyEvaluation; policy != nil &&
		(policy.RefreshRequired || policy.Status == GuardPolicyStatusUnavailable || policy.Status == GuardPolicyStatusIncomplete) {
		return true
	}
	for _, warning := range decision.Warnings {
		if warning.Code == guardLabelRejected {
			return true
		}
	}
	return false
}

func requiredGuardCheckIncomplete(decision GuardDecision, submissions []*decidev2.GuardRuleSubmission, results []*decidev2.GuardRuleResult) bool {
	if guardPolicyIncomplete(decision) {
		return true
	}
	type proofKey struct {
		configID, inputID string
		kind              decidev2.GuardRuleType
	}
	complete := make(map[proofKey]int)
	denied := make(map[proofKey]bool)
	dryRun := make(map[[2]string]bool)
	for _, submission := range submissions {
		if submission.GetMode() == decidev2.GuardRuleMode_GUARD_RULE_MODE_DRY_RUN {
			dryRun[[2]string{submission.GetConfigId(), submission.GetInputId()}] = true
		}
	}
	for _, result := range results {
		id := [2]string{result.GetConfigId(), result.GetInputId()}
		if result.GetError() != nil && !dryRun[id] {
			return true
		}
		kind, verdict := guardResultVerdict(result)
		if kind == result.GetType() &&
			(result.GetMode() == decidev2.GuardRuleMode_GUARD_RULE_MODE_LIVE || result.GetMode() == decidev2.GuardRuleMode_GUARD_RULE_MODE_UNSPECIFIED) {
			key := proofKey{id[0], id[1], kind}
			switch verdict {
			case decidev2.GuardConclusion_GUARD_CONCLUSION_ALLOW:
				complete[key]++
			case decidev2.GuardConclusion_GUARD_CONCLUSION_DENY:
				denied[key] = true
			case decidev2.GuardConclusion_GUARD_CONCLUSION_UNSPECIFIED:
				// The result supplies no verdict.
			}
		}
	}
	for _, submission := range submissions {
		if submission.GetMode() == decidev2.GuardRuleMode_GUARD_RULE_MODE_DRY_RUN {
			continue
		}
		rule := submission.GetRule()
		if localGuardCheckIncomplete(rule) {
			return true
		}
		kind := guardSubmissionType(rule)
		key := proofKey{submission.GetConfigId(), submission.GetInputId(), kind}
		if kind == decidev2.GuardRuleType_GUARD_RULE_TYPE_UNSPECIFIED || complete[key] == 0 || denied[key] {
			return true
		}
		complete[key]--
	}
	return false
}

func localGuardCheckIncomplete(rule *decidev2.GuardRule) bool {
	switch local := rule.GetRule().(type) {
	case *decidev2.GuardRule_LocalCustom:
		return local.LocalCustom.GetResultComputed().GetConclusion() != decidev2.GuardConclusion_GUARD_CONCLUSION_ALLOW
	case *decidev2.GuardRule_LocalSensitiveInfo:
		return local.LocalSensitiveInfo.GetResultComputed().GetConclusion() != decidev2.GuardConclusion_GUARD_CONCLUSION_ALLOW
	default:
		return false
	}
}

func guardSubmissionType(rule *decidev2.GuardRule) decidev2.GuardRuleType {
	switch rule.GetRule().(type) {
	case *decidev2.GuardRule_TokenBucket:
		return decidev2.GuardRuleType_GUARD_RULE_TYPE_TOKEN_BUCKET
	case *decidev2.GuardRule_FixedWindow:
		return decidev2.GuardRuleType_GUARD_RULE_TYPE_FIXED_WINDOW
	case *decidev2.GuardRule_SlidingWindow:
		return decidev2.GuardRuleType_GUARD_RULE_TYPE_SLIDING_WINDOW
	case *decidev2.GuardRule_DetectPromptInjection:
		return decidev2.GuardRuleType_GUARD_RULE_TYPE_PROMPT_INJECTION
	case *decidev2.GuardRule_ModerateContent:
		return decidev2.GuardRuleType_GUARD_RULE_TYPE_MODERATE_CONTENT
	case *decidev2.GuardRule_LocalSensitiveInfo:
		return decidev2.GuardRuleType_GUARD_RULE_TYPE_LOCAL_SENSITIVE_INFO
	case *decidev2.GuardRule_LocalCustom:
		return decidev2.GuardRuleType_GUARD_RULE_TYPE_LOCAL_CUSTOM
	default:
		return decidev2.GuardRuleType_GUARD_RULE_TYPE_UNSPECIFIED
	}
}

func guardResultVerdict(result *decidev2.GuardRuleResult) (decidev2.GuardRuleType, decidev2.GuardConclusion) {
	switch r := result.GetResult().(type) {
	case *decidev2.GuardRuleResult_TokenBucket:
		return decidev2.GuardRuleType_GUARD_RULE_TYPE_TOKEN_BUCKET, r.TokenBucket.GetConclusion()
	case *decidev2.GuardRuleResult_FixedWindow:
		return decidev2.GuardRuleType_GUARD_RULE_TYPE_FIXED_WINDOW, r.FixedWindow.GetConclusion()
	case *decidev2.GuardRuleResult_SlidingWindow:
		return decidev2.GuardRuleType_GUARD_RULE_TYPE_SLIDING_WINDOW, r.SlidingWindow.GetConclusion()
	case *decidev2.GuardRuleResult_PromptInjection:
		return decidev2.GuardRuleType_GUARD_RULE_TYPE_PROMPT_INJECTION, r.PromptInjection.GetConclusion()
	case *decidev2.GuardRuleResult_ModerateContent:
		return decidev2.GuardRuleType_GUARD_RULE_TYPE_MODERATE_CONTENT, r.ModerateContent.GetConclusion()
	case *decidev2.GuardRuleResult_LocalSensitiveInfo:
		return decidev2.GuardRuleType_GUARD_RULE_TYPE_LOCAL_SENSITIVE_INFO, r.LocalSensitiveInfo.GetConclusion()
	case *decidev2.GuardRuleResult_LocalCustom:
		return decidev2.GuardRuleType_GUARD_RULE_TYPE_LOCAL_CUSTOM, r.LocalCustom.GetConclusion()
	default:
		return decidev2.GuardRuleType_GUARD_RULE_TYPE_UNSPECIFIED, decidev2.GuardConclusion_GUARD_CONCLUSION_UNSPECIFIED
	}
}

func policyStatus(s decidev2.GuardPolicyStatus) GuardPolicyStatus {
	switch s {
	case decidev2.GuardPolicyStatus_GUARD_POLICY_STATUS_NOT_CONFIGURED:
		return GuardPolicyStatusNotConfigured
	case decidev2.GuardPolicyStatus_GUARD_POLICY_STATUS_APPLIED:
		return GuardPolicyStatusApplied
	case decidev2.GuardPolicyStatus_GUARD_POLICY_STATUS_INCOMPLETE:
		return GuardPolicyStatusIncomplete
	case decidev2.GuardPolicyStatus_GUARD_POLICY_STATUS_UNAVAILABLE:
		return GuardPolicyStatusUnavailable
	default:
		return GuardPolicyStatusUnknown
	}
}

func policyConclusion(c decidev2.GuardConclusion) Conclusion {
	if c == decidev2.GuardConclusion_GUARD_CONCLUSION_DENY {
		return ConclusionDeny
	}
	return ConclusionAllow
}

func policyRuleType(t decidev2.GuardRuleType) GuardRuleType {
	switch t {
	case decidev2.GuardRuleType_GUARD_RULE_TYPE_PROMPT_INJECTION:
		return GuardRuleTypePromptInjection
	case decidev2.GuardRuleType_GUARD_RULE_TYPE_ALLOWED_STRING_VALUES:
		return GuardRuleTypeAllowedStringValues
	case decidev2.GuardRuleType_GUARD_RULE_TYPE_DENIED_STRING_VALUES:
		return GuardRuleTypeDeniedStringValues
	case decidev2.GuardRuleType_GUARD_RULE_TYPE_STRING_LENGTH:
		return GuardRuleTypeStringLength
	case decidev2.GuardRuleType_GUARD_RULE_TYPE_STRING_LIST_MEMBERSHIP:
		return GuardRuleTypeStringListMembership
	case decidev2.GuardRuleType_GUARD_RULE_TYPE_LOCAL_SENSITIVE_INFO:
		return GuardRuleTypeLocalSensitiveInfo
	case decidev2.GuardRuleType_GUARD_RULE_TYPE_POLICY_EXPRESSION:
		return GuardRuleTypePolicyExpression
	case decidev2.GuardRuleType_GUARD_RULE_TYPE_SENSITIVE_INFO:
		return GuardRuleTypeSensitiveInfo
	case decidev2.GuardRuleType_GUARD_RULE_TYPE_IP_THREAT:
		return GuardRuleTypeIPThreat
	default:
		return GuardRuleTypeUnknown
	}
}

func policyResultFromProto(p *decidev2.GuardPolicyRuleResult) GuardPolicyResult {
	r := GuardPolicyResult{Conclusion: ConclusionAllow, Source: GuardRuleSourceRemote}
	if p == nil {
		return r
	}
	r.ResultID, r.PolicyID, r.PolicyRevision, r.RuleID = p.GetResultId(), p.GetPolicyId(), p.GetPolicyRevision(), p.GetRuleId()
	r.Type = policyRuleType(p.GetType())
	if p.GetMode() == decidev2.GuardRuleMode_GUARD_RULE_MODE_DRY_RUN {
		r.Mode = ModeDryRun
	} else {
		r.Mode = ModeLive
	}
	switch p.GetExecution() {
	case decidev2.GuardRuleExecution_GUARD_RULE_EXECUTION_SDK:
		r.Execution = GuardRuleExecutionSDK
	case decidev2.GuardRuleExecution_GUARD_RULE_EXECUTION_SERVER:
		r.Execution = GuardRuleExecutionServer
	default:
		r.Execution = GuardRuleExecutionUnknown
	}
	setConstraint := func(v *decidev2.ResultStringConstraint, includeOperator bool) *GuardStringConstraintResult {
		op := GuardStringMatchOperatorUnknown
		switch v.GetMatchOperator() {
		case decidev2.GuardStringMatchOperator_GUARD_STRING_MATCH_OPERATOR_UNSPECIFIED, decidev2.GuardStringMatchOperator_GUARD_STRING_MATCH_OPERATOR_EXACT:
			op = GuardStringMatchOperatorExact
		case decidev2.GuardStringMatchOperator_GUARD_STRING_MATCH_OPERATOR_EMAIL_DOMAIN:
			op = GuardStringMatchOperatorEmailDomain
		}
		result := &GuardStringConstraintResult{Conclusion: policyConclusion(v.GetConclusion())}
		if includeOperator {
			result.MatchOperator = &op
		}
		return result
	}
	switch v := p.GetResult().(type) {
	case *decidev2.GuardPolicyRuleResult_PromptInjection:
		r.PromptInjection = &GuardPromptResult{Conclusion: policyConclusion(v.PromptInjection.GetConclusion()), Detected: v.PromptInjection.GetDetected(), Billing: billingUsage(v.PromptInjection.GetBilling())}
		r.Conclusion = r.PromptInjection.Conclusion
		r.Reason = ReasonPromptInjection
	case *decidev2.GuardPolicyRuleResult_AllowedStringValues:
		r.AllowedStringValues = setConstraint(v.AllowedStringValues, true)
		r.Conclusion = r.AllowedStringValues.Conclusion
		r.Reason = ReasonInputConstraint
	case *decidev2.GuardPolicyRuleResult_DeniedStringValues:
		r.DeniedStringValues = setConstraint(v.DeniedStringValues, true)
		r.Conclusion = r.DeniedStringValues.Conclusion
		r.Reason = ReasonInputConstraint
	case *decidev2.GuardPolicyRuleResult_StringLength:
		r.StringLength = setConstraint(v.StringLength, false)
		r.Conclusion = r.StringLength.Conclusion
		r.Reason = ReasonInputConstraint
	case *decidev2.GuardPolicyRuleResult_StringListMembership:
		r.StringListMembership = &GuardStringListMembershipResult{Conclusion: policyConclusion(v.StringListMembership.GetConclusion()), Matched: v.StringListMembership.GetMatched()}
		r.Conclusion = r.StringListMembership.Conclusion
		r.Reason = ReasonInputConstraint
	case *decidev2.GuardPolicyRuleResult_LocalSensitiveInfo:
		x := v.LocalSensitiveInfo
		r.LocalSensitiveInfo = &GuardSensitiveInfoResult{Conclusion: policyConclusion(x.GetConclusion()), Detected: x.GetDetected(), DetectedEntityTypes: entityTypes(x.GetDetectedEntityTypes())}
		r.Conclusion = r.LocalSensitiveInfo.Conclusion
		r.Reason = ReasonSensitiveInfo
	case *decidev2.GuardPolicyRuleResult_SensitiveInfo:
		// Arcjet saw this value, so it never goes in LocalSensitiveInfo.
		x := v.SensitiveInfo
		r.SensitiveInfo = &GuardSensitiveInfoResult{Conclusion: policyConclusion(x.GetConclusion()), Detected: x.GetDetected(), DetectedEntityTypes: entityTypes(x.GetDetectedEntityTypes()), Billing: billingUsage(x.GetBilling())}
		r.Conclusion = r.SensitiveInfo.Conclusion
		r.Reason = ReasonSensitiveInfo
	case *decidev2.GuardPolicyRuleResult_IpThreat:
		x := v.IpThreat
		r.IPThreat = &GuardIPThreatResult{
			Conclusion: policyConclusion(x.GetConclusion()),
			Detected:   x.GetDetected(),
			RiskLevel:  x.GetRiskLevel(),
			Reputation: x.GetReputation(),
			Activities: append([]string{}, x.GetActivities()...),
			Host:       x.GetHost(),
			IP:         x.GetIp(),
		}
		r.Conclusion = r.IPThreat.Conclusion
		r.Reason = ReasonIPThreat
	case *decidev2.GuardPolicyRuleResult_PolicyExpression:
		r.PolicyExpression = &GuardPolicyExpressionResult{Conclusion: policyConclusion(v.PolicyExpression.GetConclusion())}
		r.Conclusion = r.PolicyExpression.Conclusion
		r.Reason = ReasonPolicyExpression
	case *decidev2.GuardPolicyRuleResult_Error:
		r.Error = &ArcjetError{Code: v.Error.GetCode(), Message: v.Error.GetMessage()}
		r.Reason = ReasonError
	case *decidev2.GuardPolicyRuleResult_NotRun:
		r.NotRun = true
		r.Reason = ReasonNotRun
	}
	return r
}

func entityTypes(in []string) []EntityType {
	out := make([]EntityType, len(in))
	for i, t := range in {
		out[i] = EntityType(t)
	}
	return out
}

func billingUsage(b *decidev2.Billing) *GuardBillingUsage {
	if b == nil {
		return nil
	}
	return &GuardBillingUsage{Unit: b.GetUnit(), Count: b.GetCount()}
}

func (r guardRuleResultWire) toGuardRuleResult() GuardRuleResult {
	result := GuardRuleResult{
		ResultID:           r.ResultID,
		ConfigID:           r.ConfigID,
		InputID:            r.InputID,
		Type:               parseGuardRuleType(string(r.Type)),
		TokenBucket:        r.TokenBucket,
		FixedWindow:        r.FixedWindow,
		SlidingWindow:      r.SlidingWindow,
		PromptInjection:    r.PromptInjection,
		ModerateContent:    r.ModerateContent,
		LocalSensitiveInfo: r.LocalSensitiveInfo,
		LocalCustom:        r.LocalCustom,
		Error:              r.Error,
		NotRun:             r.NotRun != nil,
		Warnings:           warningsFromWire(r.Warnings),
	}
	switch {
	case r.TokenBucket != nil:
		result.Conclusion = r.TokenBucket.Conclusion
		result.Reason = ReasonRateLimit
	case r.FixedWindow != nil:
		result.Conclusion = r.FixedWindow.Conclusion
		result.Reason = ReasonRateLimit
	case r.SlidingWindow != nil:
		result.Conclusion = r.SlidingWindow.Conclusion
		result.Reason = ReasonRateLimit
	case r.PromptInjection != nil:
		result.Conclusion = r.PromptInjection.Conclusion
		result.Reason = ReasonPromptInjection
	case r.ModerateContent != nil:
		result.Conclusion = r.ModerateContent.Conclusion
		result.Reason = ReasonModerateContent
	case r.LocalSensitiveInfo != nil:
		result.Conclusion = r.LocalSensitiveInfo.Conclusion
		result.Reason = ReasonSensitiveInfo
	case r.LocalCustom != nil:
		result.Conclusion = r.LocalCustom.Conclusion
		result.Reason = ReasonCustom
	case r.Error != nil:
		result.Conclusion = ConclusionAllow
		result.Reason = ReasonError
	case r.NotRun != nil:
		result.Conclusion = ConclusionAllow
		result.Reason = ReasonNotRun
	default:
		result.Conclusion = ConclusionAllow
	}
	return result
}

func parseGuardReason(s string) ReasonType {
	switch s {
	case "GUARD_REASON_RATE_LIMIT":
		return ReasonRateLimit
	case "GUARD_REASON_PROMPT_INJECTION":
		return ReasonPromptInjection
	case "GUARD_REASON_MODERATE_CONTENT":
		return ReasonModerateContent
	case "GUARD_REASON_SENSITIVE_INFO":
		return ReasonSensitiveInfo
	case "GUARD_REASON_CUSTOM":
		return ReasonCustom
	case "GUARD_REASON_ERROR":
		return ReasonError
	case "GUARD_REASON_NOT_RUN":
		return ReasonNotRun
	case "GUARD_REASON_INPUT_CONSTRAINT":
		return ReasonInputConstraint
	case "GUARD_REASON_IP_THREAT":
		return ReasonIPThreat
	default:
		return ReasonUnknown
	}
}

func parseGuardRuleType(s string) GuardRuleType {
	switch s {
	case "GUARD_RULE_TYPE_TOKEN_BUCKET":
		return GuardRuleTypeTokenBucket
	case "GUARD_RULE_TYPE_FIXED_WINDOW":
		return GuardRuleTypeFixedWindow
	case "GUARD_RULE_TYPE_SLIDING_WINDOW":
		return GuardRuleTypeSlidingWindow
	case "GUARD_RULE_TYPE_PROMPT_INJECTION":
		return GuardRuleTypePromptInjection
	case "GUARD_RULE_TYPE_MODERATE_CONTENT":
		return GuardRuleTypeModerateContent
	case "GUARD_RULE_TYPE_ALLOWED_STRING_VALUES":
		return GuardRuleTypeAllowedStringValues
	case "GUARD_RULE_TYPE_DENIED_STRING_VALUES":
		return GuardRuleTypeDeniedStringValues
	case "GUARD_RULE_TYPE_STRING_LENGTH":
		return GuardRuleTypeStringLength
	case "GUARD_RULE_TYPE_STRING_LIST_MEMBERSHIP":
		return GuardRuleTypeStringListMembership
	case "GUARD_RULE_TYPE_LOCAL_SENSITIVE_INFO":
		return GuardRuleTypeLocalSensitiveInfo
	case "GUARD_RULE_TYPE_LOCAL_CUSTOM":
		return GuardRuleTypeLocalCustom
	case "GUARD_RULE_TYPE_SENSITIVE_INFO":
		return GuardRuleTypeSensitiveInfo
	case "GUARD_RULE_TYPE_IP_THREAT":
		return GuardRuleTypeIPThreat
	default:
		return GuardRuleType(s)
	}
}
