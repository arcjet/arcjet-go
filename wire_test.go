package arcjet

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	decidev1 "github.com/arcjet/arcjet-go/internal/proto/decide/v1alpha1"
	decidev2 "github.com/arcjet/arcjet-go/internal/proto/decide/v2"
)

func TestParseReasonVariants(t *testing.T) {
	cases := []struct {
		raw  string
		want ReasonType
	}{
		{`{"botV2":{"allowed":["CATEGORY:SEARCH_ENGINE"],"verified":true}}`, ReasonBot},
		{`{"bot":{"verified":false}}`, ReasonBot},
		{`{"shield":{"shieldTriggered":true}}`, ReasonShield},
		{`{"email":{"types":["EMAIL_TYPE_INVALID"]}}`, ReasonEmail},
		{`{"sensitiveInfo":{"denied":[{"identifiedType":"EMAIL"}]}}`, ReasonSensitiveInfo},
		{`{"promptInjection":{"injectionDetected":true}}`, ReasonPromptInjection},
		{`{"filter":{"matchedExpressions":["true"]}}`, ReasonFilter},
		{`{"error":{"message":"bad"}}`, ReasonError},
	}
	for _, tc := range cases {
		got := parseReason(json.RawMessage(tc.raw))
		if got.Type != tc.want {
			t.Fatalf("parseReason(%s) = %q, want %q", tc.raw, got.Type, tc.want)
		}
	}
}

func TestGuardRuleResultVariants(t *testing.T) {
	cases := []guardRuleResultWire{
		{Type: "GUARD_RULE_TYPE_FIXED_WINDOW", FixedWindow: &GuardFixedWindowResult{Conclusion: "GUARD_CONCLUSION_DENY"}},
		{Type: "GUARD_RULE_TYPE_SLIDING_WINDOW", SlidingWindow: &GuardSlidingWindowResult{Conclusion: "GUARD_CONCLUSION_ALLOW"}},
		{Type: "GUARD_RULE_TYPE_PROMPT_INJECTION", PromptInjection: &GuardPromptResult{Conclusion: "GUARD_CONCLUSION_DENY"}},
		{Type: "GUARD_RULE_TYPE_MODERATE_CONTENT", ModerateContent: &GuardModerateContentResult{Conclusion: "GUARD_CONCLUSION_DENY"}},
		{Type: "GUARD_RULE_TYPE_LOCAL_CUSTOM", LocalCustom: &GuardLocalCustomResult{Conclusion: "GUARD_CONCLUSION_ALLOW"}},
		{Type: "GUARD_RULE_TYPE_TOKEN_BUCKET", Error: &ArcjetError{Message: "bad"}},
		{Type: "GUARD_RULE_TYPE_TOKEN_BUCKET", NotRun: map[string]any{}},
	}
	for _, tc := range cases {
		got := tc.toGuardRuleResult()
		if got.Type == "" {
			t.Fatalf("missing type for %#v", tc)
		}
		if got.Error != nil && !got.IsErrored() {
			t.Fatal("expected errored helper")
		}
	}
	if parseGuardReason("GUARD_REASON_RATE_LIMIT") != ReasonRateLimit ||
		parseGuardReason("GUARD_REASON_PROMPT_INJECTION") != ReasonPromptInjection ||
		parseGuardReason("GUARD_REASON_MODERATE_CONTENT") != ReasonModerateContent ||
		parseGuardReason("GUARD_REASON_CUSTOM") != ReasonCustom {
		t.Fatal("guard reason parsing failed")
	}

	// Content moderation results map to the moderate-content reason.
	mc := guardRuleResultWire{
		Type:            "GUARD_RULE_TYPE_MODERATE_CONTENT",
		ModerateContent: &GuardModerateContentResult{Conclusion: "GUARD_CONCLUSION_DENY"},
	}.toGuardRuleResult()
	if mc.Reason != ReasonModerateContent || mc.ModerateContent == nil {
		t.Fatalf("moderate content result mapped incorrectly: %#v", mc)
	}
}

func TestParseConclusionAllVariants(t *testing.T) {
	cases := []struct {
		in   string
		want Conclusion
	}{
		{"CONCLUSION_ALLOW", ConclusionAllow},
		{"ALLOW", ConclusionAllow},
		{"CONCLUSION_DENY", ConclusionDeny},
		{"DENY", ConclusionDeny},
		{"CONCLUSION_CHALLENGE", ConclusionChallenge},
		{"CHALLENGE", ConclusionChallenge},
		{"CONCLUSION_ERROR", ConclusionError},
		{"ERROR", ConclusionError},
		{"WHATEVER", Conclusion("WHATEVER")},
		{"", Conclusion("")},
	}
	for _, tc := range cases {
		if got := parseConclusion(tc.in); got != tc.want {
			t.Errorf("parseConclusion(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestParseReasonEdges(t *testing.T) {
	if got := parseReason(nil); got.Type != "" {
		t.Errorf("nil raw = %#v", got)
	}
	if got := parseReason(json.RawMessage("null")); got.Type != "" {
		t.Errorf("null raw = %#v", got)
	}
	if got := parseReason(json.RawMessage("not json")); got.Type != ReasonError {
		t.Errorf("invalid raw should be error, got %#v", got)
	}
	if got := parseReason(json.RawMessage(`{}`)); got.Type != "" {
		t.Errorf("empty envelope should be unknown, got %#v", got)
	}
	got := parseReason(json.RawMessage(`{"rateLimit":{"max":5,"remaining":2,"resetInSeconds":10,"windowInSeconds":60}}`))
	if got.Type != ReasonRateLimit || got.RateLimit == nil || got.RateLimit.Max != 5 {
		t.Fatalf("rate limit reason = %#v", got)
	}
}

func TestParseReasonMalformedInnerEnvelopeSurfacesError(t *testing.T) {
	// Outer envelope parses, but the inner reason body is broken JSON.
	// Previously this was silently swallowed; now it should surface as ReasonError.
	cases := []struct {
		name string
		raw  string
		tag  string
	}{
		{"rateLimit", `{"rateLimit":"not-an-object"}`, "rateLimit"},
		{"botV2", `{"botV2":42}`, "botV2"},
		{"shield", `{"shield":[]}`, "shield"},
		{"filter", `{"filter":"oops"}`, "filter"},
	}
	for _, tc := range cases {
		got := parseReason(json.RawMessage(tc.raw))
		if got.Type != ReasonError {
			t.Errorf("%s: expected ReasonError, got %q (%#v)", tc.name, got.Type, got)
			continue
		}
		if got.Message == "" || !contains(got.Message, tc.tag) {
			t.Errorf("%s: expected error message tagged with %q, got %q", tc.name, tc.tag, got.Message)
		}
	}
}

func TestDecisionFromProtoNilFailsToError(t *testing.T) {
	d := decisionFromProto(nil)
	if !d.IsErrored() {
		t.Error("nil proto should produce an error decision")
	}
	if d.IsAllowed() || d.IsDenied() {
		t.Error("ERROR conclusion should be neither allowed nor denied")
	}
}

func TestDecisionFromProtoThreatIntelligence(t *testing.T) {
	var populated decidev1.Decision
	if err := protojson.Unmarshal([]byte(`{"ipDetails":{"threat":{"riskLevel":"high","confidence":"medium","reputation":"malicious","isSafe":false,"networkTypes":["hosting"],"activities":["scanning"],"entities":["scanner"],"entityName":"example","service":"cloud","backgroundNoise":7}}}`), &populated); err != nil {
		t.Fatal(err)
	}
	got := decisionFromProto(&populated).IP.Threat
	if got == nil || got.RiskLevel != "high" || got.Confidence != "medium" || got.Reputation != "malicious" || len(got.Activities) != 1 {
		t.Fatalf("threat intelligence not preserved: %#v", got)
	}

	var empty decidev1.Decision
	if err := protojson.Unmarshal([]byte(`{"ipDetails":{"threat":{}}}`), &empty); err != nil {
		t.Fatal(err)
	}
	if got := decisionFromProto(&empty).IP.Threat; got == nil {
		t.Fatal("present empty threat intelligence should remain non-nil")
	}

	var missing decidev1.Decision
	if got := decisionFromProto(&missing).IP.Threat; got != nil {
		t.Fatalf("missing threat intelligence = %#v, want nil", got)
	}
}

func TestDecisionFromProtoBotIdentity(t *testing.T) {
	botDecision := func(identity *decidev1.BotIdentity) *decidev1.Decision {
		return &decidev1.Decision{
			Conclusion: decidev1.Conclusion_CONCLUSION_DENY,
			Reason: &decidev1.Reason{Reason: &decidev1.Reason_BotV2{
				BotV2: &decidev1.BotV2Reason{Denied: []string{"OPENAI_CRAWLER_USER"}, Identity: identity},
			}},
		}
	}

	got := decisionFromProto(botDecision(&decidev1.BotIdentity{
		Kind:     decidev1.BotKind_BOT_KIND_AI_AGENT,
		BotId:    "OPENAI_CRAWLER_USER",
		Operator: "chatgpt.com",
		Evidence: decidev1.BotEvidence_BOT_EVIDENCE_SIGNATURE,
	}))
	want := &BotIdentity{Kind: BotKindAIAgent, BotID: "OPENAI_CRAWLER_USER", Operator: "chatgpt.com", Evidence: BotEvidenceSignature}
	if got.Reason.Bot == nil || !reflect.DeepEqual(got.Reason.Bot.Identity, want) {
		t.Fatalf("identity = %#v, want %#v", got.Reason.Bot, want)
	}
	if !got.IsAIAgent() {
		t.Fatal("IsAIAgent() = false for an AI agent identity")
	}

	// A spoofed claim maps through, and is not an AI agent.
	spoofed := decisionFromProto(botDecision(&decidev1.BotIdentity{
		Kind:     decidev1.BotKind_BOT_KIND_AI_AGENT,
		BotId:    "OPENAI_CRAWLER_USER",
		Evidence: decidev1.BotEvidence_BOT_EVIDENCE_UNVERIFIED,
		Spoofed:  true,
	}))
	wantSpoofed := &BotIdentity{Kind: BotKindAIAgent, BotID: "OPENAI_CRAWLER_USER", Evidence: BotEvidenceUnverified, Spoofed: true}
	if spoofed.Reason.Bot == nil || !reflect.DeepEqual(spoofed.Reason.Bot.Identity, wantSpoofed) {
		t.Fatalf("spoofed identity = %#v, want %#v", spoofed.Reason.Bot, wantSpoofed)
	}
	if spoofed.IsAIAgent() {
		t.Fatal("IsAIAgent() = true for a spoofed AI agent identity")
	}

	// A delegated Personal Agent Protocol session maps through with a
	// signature.
	delegated := decisionFromProto(botDecision(&decidev1.BotIdentity{
		Kind:      decidev1.BotKind_BOT_KIND_AI_AGENT,
		BotId:     "OPENAI_CRAWLER_USER",
		Operator:  "chatgpt.com",
		Evidence:  decidev1.BotEvidence_BOT_EVIDENCE_SIGNATURE,
		Delegated: true,
	}))
	wantDelegated := &BotIdentity{Kind: BotKindAIAgent, BotID: "OPENAI_CRAWLER_USER", Operator: "chatgpt.com", Evidence: BotEvidenceSignature, Delegated: true}
	if delegated.Reason.Bot == nil || !reflect.DeepEqual(delegated.Reason.Bot.Identity, wantDelegated) {
		t.Fatalf("delegated identity = %#v, want %#v", delegated.Reason.Bot, wantDelegated)
	}
	if !delegated.IsAIAgent() {
		t.Fatal("IsAIAgent() = false for a delegated AI agent identity")
	}

	// Only a signature can prove a delegated session, so delegated with any
	// other evidence is dropped.
	for _, ev := range []decidev1.BotEvidence{
		decidev1.BotEvidence_BOT_EVIDENCE_UNVERIFIED,
		decidev1.BotEvidence_BOT_EVIDENCE_FINGERPRINT,
		decidev1.BotEvidence_BOT_EVIDENCE_IP,
	} {
		id := decisionFromProto(botDecision(&decidev1.BotIdentity{
			Kind:      decidev1.BotKind_BOT_KIND_AI_AGENT,
			BotId:     "OPENAI_CRAWLER_USER",
			Evidence:  ev,
			Delegated: true,
		})).Reason.Bot.Identity
		if id == nil || id.Delegated {
			t.Fatalf("evidence %v: identity = %#v, want Delegated false", ev, id)
		}
	}

	// A signed identity without the field is not delegated.
	if got.Reason.Bot.Identity.Delegated {
		t.Fatal("Delegated = true for an identity without the delegated field")
	}

	kinds := map[decidev1.BotKind]BotKind{
		decidev1.BotKind_BOT_KIND_AI_AGENT:   BotKindAIAgent,
		decidev1.BotKind_BOT_KIND_AI_CRAWLER: BotKindAICrawler,
		decidev1.BotKind_BOT_KIND_AUTOMATION: BotKindAutomation,
		decidev1.BotKind_BOT_KIND_OTHER:      BotKindOther,
	}
	for in, out := range kinds {
		id := decisionFromProto(botDecision(&decidev1.BotIdentity{Kind: in, Evidence: decidev1.BotEvidence_BOT_EVIDENCE_UNVERIFIED})).Reason.Bot.Identity
		if id == nil || id.Kind != out {
			t.Fatalf("kind %v = %#v, want %q", in, id, out)
		}
	}
	evidence := map[decidev1.BotEvidence]BotEvidence{
		decidev1.BotEvidence_BOT_EVIDENCE_UNVERIFIED:  BotEvidenceUnverified,
		decidev1.BotEvidence_BOT_EVIDENCE_FINGERPRINT: BotEvidenceFingerprint,
		decidev1.BotEvidence_BOT_EVIDENCE_IP:          BotEvidenceIP,
		decidev1.BotEvidence_BOT_EVIDENCE_SIGNATURE:   BotEvidenceSignature,
	}
	for in, out := range evidence {
		id := decisionFromProto(botDecision(&decidev1.BotIdentity{Kind: decidev1.BotKind_BOT_KIND_OTHER, Evidence: in})).Reason.Bot.Identity
		if id == nil || id.Evidence != out {
			t.Fatalf("evidence %v = %#v, want %q", in, id, out)
		}
	}

	// No identity, or an unspecified or unknown kind or evidence, all leave
	// Identity nil rather than inventing one.
	for name, identity := range map[string]*decidev1.BotIdentity{
		"unset":                nil,
		"unspecified":          {Kind: decidev1.BotKind_BOT_KIND_UNSPECIFIED, BotId: "OPENAI_CRAWLER_USER"},
		"unknown":              {Kind: decidev1.BotKind(999), BotId: "OPENAI_CRAWLER_USER", Evidence: decidev1.BotEvidence_BOT_EVIDENCE_IP},
		"unspecified evidence": {Kind: decidev1.BotKind_BOT_KIND_AI_AGENT, BotId: "OPENAI_CRAWLER_USER"},
		"unknown evidence":     {Kind: decidev1.BotKind_BOT_KIND_AI_AGENT, BotId: "OPENAI_CRAWLER_USER", Evidence: decidev1.BotEvidence(999)},
	} {
		got := decisionFromProto(botDecision(identity))
		if got.Reason.Type != ReasonBot || got.Reason.Bot == nil {
			t.Fatalf("%s: reason = %#v, want a bot reason", name, got.Reason)
		}
		if got.Reason.Bot.Identity != nil {
			t.Fatalf("%s: identity = %#v, want nil", name, got.Reason.Bot.Identity)
		}
		if !got.IsDenied() || got.IsAIAgent() {
			t.Fatalf("%s: decision = %#v", name, got)
		}
	}
}

func TestBotKindAndEvidenceUnmarshalJSON(t *testing.T) {
	kinds := map[string]BotKind{
		`"BOT_KIND_AI_AGENT"`:    BotKindAIAgent,
		`"AI_CRAWLER"`:           BotKindAICrawler,
		`"BOT_KIND_UNSPECIFIED"`: "",
		`"BOT_KIND_NEW"`:         "",
		`7`:                      "",
	}
	for raw, want := range kinds {
		var k BotKind
		if err := json.Unmarshal([]byte(raw), &k); err != nil || k != want {
			t.Fatalf("BotKind(%s) = %q, err = %v, want %q", raw, k, err, want)
		}
	}
	evidence := map[string]BotEvidence{
		`"BOT_EVIDENCE_IP"`:          BotEvidenceIP,
		`"SIGNATURE"`:                BotEvidenceSignature,
		`"BOT_EVIDENCE_UNSPECIFIED"`: "",
		`9`:                          "",
	}
	for raw, want := range evidence {
		var e BotEvidence
		if err := json.Unmarshal([]byte(raw), &e); err != nil || e != want {
			t.Fatalf("BotEvidence(%s) = %q, err = %v, want %q", raw, e, err, want)
		}
	}
	var k BotKind
	if err := json.Unmarshal([]byte(`{}`), &k); err == nil {
		t.Fatal("an object decoded as a bot kind")
	}

	// BotReason round-trips through its own JSON form.
	for _, in := range []BotReason{
		{Denied: []string{"X"}, Identity: &BotIdentity{Kind: BotKindAIAgent, BotID: "X", Evidence: BotEvidenceIP}},
		{Denied: []string{"X"}, Identity: &BotIdentity{Kind: BotKindAIAgent, BotID: "X", Evidence: BotEvidenceUnverified, Spoofed: true}},
		{Denied: []string{"X"}, Identity: &BotIdentity{Kind: BotKindAIAgent, BotID: "X", Operator: "chatgpt.com", Evidence: BotEvidenceSignature, Delegated: true}},
	} {
		data, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		var out BotReason
		if err := json.Unmarshal(data, &out); err != nil || !reflect.DeepEqual(in, out) {
			t.Fatalf("round trip = %#v, err = %v, want %#v", out, err, in)
		}
	}

	// The JSON wire form carries spoofed on the identity.
	r := parseReason(json.RawMessage(`{"botV2":{"identity":{"kind":"BOT_KIND_AI_AGENT","botId":"X","evidence":"BOT_EVIDENCE_UNVERIFIED","spoofed":true}}}`))
	if r.Bot == nil || r.Bot.Identity == nil || !r.Bot.Identity.Spoofed {
		t.Fatalf("JSON wire spoofed identity = %#v", r.Bot)
	}

	// The JSON wire form carries delegated, kept only with a signature.
	r = parseReason(json.RawMessage(`{"botV2":{"identity":{"kind":"BOT_KIND_AI_AGENT","botId":"X","operator":"chatgpt.com","evidence":"BOT_EVIDENCE_SIGNATURE","delegated":true}}}`))
	if r.Bot == nil || r.Bot.Identity == nil || !r.Bot.Identity.Delegated {
		t.Fatalf("JSON wire delegated identity = %#v", r.Bot)
	}
	r = parseReason(json.RawMessage(`{"botV2":{"identity":{"kind":"BOT_KIND_AI_AGENT","botId":"X","evidence":"BOT_EVIDENCE_IP","delegated":true}}}`))
	if r.Bot == nil || r.Bot.Identity == nil || r.Bot.Identity.Delegated {
		t.Fatalf("JSON wire delegated identity without a signature = %#v", r.Bot)
	}
	r = parseReason(json.RawMessage(`{"botV2":{"identity":{"kind":"BOT_KIND_AI_AGENT","botId":"X","evidence":"BOT_EVIDENCE_SIGNATURE"}}}`))
	if r.Bot == nil || r.Bot.Identity == nil || r.Bot.Identity.Delegated {
		t.Fatalf("JSON wire identity without delegated = %#v", r.Bot)
	}
}

func TestParseGuardRuleType(t *testing.T) {
	cases := map[string]GuardRuleType{
		"GUARD_RULE_TYPE_TOKEN_BUCKET":         GuardRuleTypeTokenBucket,
		"GUARD_RULE_TYPE_FIXED_WINDOW":         GuardRuleTypeFixedWindow,
		"GUARD_RULE_TYPE_SLIDING_WINDOW":       GuardRuleTypeSlidingWindow,
		"GUARD_RULE_TYPE_PROMPT_INJECTION":     GuardRuleTypePromptInjection,
		"GUARD_RULE_TYPE_MODERATE_CONTENT":     GuardRuleTypeModerateContent,
		"GUARD_RULE_TYPE_LOCAL_SENSITIVE_INFO": GuardRuleTypeLocalSensitiveInfo,
		"GUARD_RULE_TYPE_LOCAL_CUSTOM":         GuardRuleTypeLocalCustom,
		"GUARD_RULE_TYPE_SENSITIVE_INFO":       GuardRuleTypeSensitiveInfo,
		"GUARD_RULE_TYPE_IP_THREAT":            GuardRuleTypeIPThreat,
		"UNRECOGNISED":                         GuardRuleType("UNRECOGNISED"),
	}
	for in, want := range cases {
		if got := parseGuardRuleType(in); got != want {
			t.Errorf("parseGuardRuleType(%q) = %q want %q", in, got, want)
		}
	}
}

func TestParseGuardReasonEdges(t *testing.T) {
	for _, in := range []string{"", "WHATEVER", "GUARD_REASON_UNSPECIFIED"} {
		if got := parseGuardReason(in); got != ReasonUnknown {
			t.Errorf("parseGuardReason(%q) = %q want %q", in, got, ReasonUnknown)
		}
	}
	if got := parseGuardReason("GUARD_REASON_SENSITIVE_INFO"); got != ReasonSensitiveInfo {
		t.Errorf("sensitive-info = %q", got)
	}
	if got := parseGuardReason("GUARD_REASON_ERROR"); got != ReasonError {
		t.Errorf("error = %q", got)
	}
	if got := parseGuardReason("GUARD_REASON_NOT_RUN"); got != ReasonNotRun {
		t.Errorf("not-run = %q", got)
	}
	if got := parseGuardReason("GUARD_REASON_IP_THREAT"); got != ReasonIPThreat {
		t.Errorf("ip-threat = %q", got)
	}
}

func TestGuardDecisionFromProtoNilDenies(t *testing.T) {
	d := guardDecisionFromProto(nil)
	if !d.IsDenied() {
		t.Error("nil response must deny")
	}
	if d.HasFailedOpen() {
		t.Error("nil response must not fail open")
	}
	if len(d.ErrorResults()) != 1 {
		t.Error("nil response should surface one errored result")
	}
}

func TestGuardDecisionFromProtoBillingUsage(t *testing.T) {
	var populated decidev2.GuardResponse
	if err := protojson.Unmarshal([]byte(`{"decision":{"ruleResults":[{"type":"GUARD_RULE_TYPE_PROMPT_INJECTION","promptInjection":{"billing":{"unit":"tokens","count":"18446744073709551615"}}},{"type":"GUARD_RULE_TYPE_MODERATE_CONTENT","moderateContent":{"billing":{"unit":"text_units","count":"3"}}}]}}`), &populated); err != nil {
		t.Fatal(err)
	}
	results := guardDecisionFromProto(&populated).Results
	if len(results) != 2 || results[0].PromptInjection == nil || results[0].PromptInjection.Billing == nil || results[0].PromptInjection.Billing.Unit != "tokens" || results[0].PromptInjection.Billing.Count != ^uint64(0) {
		t.Fatalf("prompt billing not preserved: %#v", results)
	}
	if results[1].ModerateContent == nil || results[1].ModerateContent.Billing == nil || results[1].ModerateContent.Billing.Unit != "text_units" || results[1].ModerateContent.Billing.Count != 3 {
		t.Fatalf("moderation billing not preserved: %#v", results[1])
	}

	var empty decidev2.GuardResponse
	if err := protojson.Unmarshal([]byte(`{"decision":{"ruleResults":[{"type":"GUARD_RULE_TYPE_PROMPT_INJECTION","promptInjection":{"billing":{}}}]}}`), &empty); err != nil {
		t.Fatal(err)
	}
	if billing := guardDecisionFromProto(&empty).Results[0].PromptInjection.Billing; billing == nil || billing.Unit != "" || billing.Count != 0 {
		t.Fatalf("present empty billing not preserved: %#v", billing)
	}

	var missing decidev2.GuardResponse
	if err := protojson.Unmarshal([]byte(`{"decision":{"ruleResults":[{"type":"GUARD_RULE_TYPE_PROMPT_INJECTION","promptInjection":{}},{"type":"GUARD_RULE_TYPE_MODERATE_CONTENT","moderateContent":{}}]}}`), &missing); err != nil {
		t.Fatal(err)
	}
	results = guardDecisionFromProto(&missing).Results
	if results[0].PromptInjection.Billing != nil || results[1].ModerateContent.Billing != nil {
		t.Fatalf("missing billing should remain nil: %#v", results)
	}
}

func TestGuardDecisionErroredFromRuleResult(t *testing.T) {
	d := GuardDecision{Results: []GuardRuleResult{{Error: &ArcjetError{Message: "boom"}}}}
	if len(d.ErrorResults()) != 1 {
		t.Error("rule-level error not surfaced on decision")
	}
	if !(GuardRuleResult{Error: &ArcjetError{Message: "x"}}).IsErrored() {
		t.Error("rule errored helper failed")
	}
	if !(GuardRuleResult{Conclusion: ConclusionDeny}).IsDenied() {
		t.Error("rule denied helper failed")
	}
	if (GuardDecision{}).HasFailedOpen() {
		t.Error("empty decision should not be failed-open")
	}
}

func TestGuardDecisionWarningsSurfaceFromResponseErrors(t *testing.T) {
	resp := guardResponseWire{
		Decision: guardDecisionWire{
			ID:          "gdec_test",
			Conclusion:  "GUARD_CONCLUSION_ALLOW",
			Reason:      "GUARD_REASON_UNSPECIFIED",
			RuleResults: nil,
		},
		Warnings: []Warning{
			{Code: "AJ1001", Message: "invalid metadata key"},
			{Code: "AJ1002", Message: "invalid label"},
		},
	}
	d := resp.toGuardDecision()
	if len(d.Warnings) != 2 {
		t.Fatalf("expected 2 warnings, got %d", len(d.Warnings))
	}
	if d.Warnings[0].Code != "AJ1001" || d.Warnings[0].Message != "invalid metadata key" {
		t.Errorf("unexpected first warning: %+v", d.Warnings[0])
	}
	// A warning alone never makes a decision fail open.
	if d.HasFailedOpen() {
		t.Error("warnings should not make a decision fail open")
	}
	if len(d.ErrorResults()) != 0 {
		t.Error("warnings should not produce errored results")
	}
}

func TestGuardDecisionAllowWithErrorIsFailedOpen(t *testing.T) {
	resp := guardResponseWire{
		Decision: guardDecisionWire{
			ID:         "gdec_test",
			Conclusion: "GUARD_CONCLUSION_ALLOW",
			Reason:     "GUARD_REASON_UNSPECIFIED",
			RuleResults: []guardRuleResultWire{{
				ConfigID: "cfg_1",
				InputID:  "in_1",
				Type:     "GUARD_RULE_TYPE_TOKEN_BUCKET",
				Error:    &ArcjetError{Message: "boom", Code: "INTERNAL"},
			}},
		},
	}
	d := resp.toGuardDecision()
	if d.Conclusion != ConclusionAllow {
		t.Errorf("expected ALLOW, got %s", d.Conclusion)
	}
	if !d.HasFailedOpen() {
		t.Error("ALLOW with an errored rule should be failed-open")
	}
	errs := d.ErrorResults()
	if len(errs) != 1 || errs[0].Error.Code != "INTERNAL" {
		t.Errorf("expected one INTERNAL errored result, got %+v", errs)
	}
}

func TestGuardDecisionDenyWithErrorIsNotFailedOpen(t *testing.T) {
	// A DENY conclusion was reached despite an errored rule — the decision did
	// not fail open (it denied on purpose), but the errored rule is still
	// surfaced via ErrorResults().
	resp := guardResponseWire{
		Decision: guardDecisionWire{
			ID:         "gdec_test",
			Conclusion: "GUARD_CONCLUSION_DENY",
			Reason:     "GUARD_REASON_RATE_LIMIT",
			RuleResults: []guardRuleResultWire{{
				ConfigID: "cfg_1",
				InputID:  "in_1",
				Type:     "GUARD_RULE_TYPE_TOKEN_BUCKET",
				Error:    &ArcjetError{Message: "boom", Code: "INTERNAL"},
			}},
		},
	}
	d := resp.toGuardDecision()
	if d.Conclusion != ConclusionDeny {
		t.Errorf("expected DENY, got %s", d.Conclusion)
	}
	if d.HasFailedOpen() {
		t.Error("a DENY decision should not be failed-open")
	}
	if len(d.ErrorResults()) != 1 {
		t.Error("the errored rule should still surface via ErrorResults()")
	}
}

func TestGuardPolicyResultConversionAndSeparation(t *testing.T) {
	resp := &decidev2.GuardResponse{Decision: &decidev2.GuardDecision{
		Id:         "gdec_policy",
		Conclusion: decidev2.GuardConclusion_GUARD_CONCLUSION_ALLOW,
		PolicyEvaluation: &decidev2.GuardPolicyEvaluation{
			Revision: "rev-1",
			Status:   decidev2.GuardPolicyStatus_GUARD_POLICY_STATUS_APPLIED,
		},
		PolicyRuleResults: []*decidev2.GuardPolicyRuleResult{
			{
				ResultId:       "result-allowed",
				PolicyId:       "policy-id",
				PolicyRevision: "rev-1",
				RuleId:         "allowed-rule",
				Type:           decidev2.GuardRuleType_GUARD_RULE_TYPE_ALLOWED_STRING_VALUES,
				Mode:           decidev2.GuardRuleMode_GUARD_RULE_MODE_UNSPECIFIED,
				Execution:      decidev2.GuardRuleExecution_GUARD_RULE_EXECUTION_SERVER,
				Source:         decidev2.GuardRuleSource_GUARD_RULE_SOURCE_REMOTE,
				Result: &decidev2.GuardPolicyRuleResult_AllowedStringValues{AllowedStringValues: &decidev2.ResultStringConstraint{
					Conclusion: decidev2.GuardConclusion_GUARD_CONCLUSION_DENY,
				}},
			},
			{
				RuleId:    "length-rule",
				Type:      decidev2.GuardRuleType_GUARD_RULE_TYPE_STRING_LENGTH,
				Mode:      decidev2.GuardRuleMode(99),
				Execution: decidev2.GuardRuleExecution(99),
				Result: &decidev2.GuardPolicyRuleResult_StringLength{StringLength: &decidev2.ResultStringConstraint{
					Conclusion: decidev2.GuardConclusion(99),
				}},
			},
		},
	}}

	decision := guardDecisionFromProto(resp)
	if decision.ID != "gdec_policy" || len(decision.Results) != 0 || len(decision.PolicyResults) != 2 {
		t.Fatalf("decision separation = %#v", decision)
	}
	if decision.PolicyEvaluation == nil || decision.PolicyEvaluation.Status != GuardPolicyStatusApplied {
		t.Fatalf("policy evaluation = %#v", decision.PolicyEvaluation)
	}
	allowed := decision.PolicyResults[0]
	if allowed.Conclusion != ConclusionDeny || allowed.Reason != ReasonInputConstraint || allowed.Mode != ModeLive || allowed.Execution != GuardRuleExecutionServer || allowed.Source != GuardRuleSourceRemote {
		t.Fatalf("allowed-values result = %#v", allowed)
	}
	if allowed.AllowedStringValues == nil || allowed.AllowedStringValues.MatchOperator == nil || *allowed.AllowedStringValues.MatchOperator != GuardStringMatchOperatorExact {
		t.Fatalf("default match operator = %#v", allowed.AllowedStringValues)
	}
	length := decision.PolicyResults[1]
	if length.Conclusion != ConclusionAllow || length.Mode != ModeLive || length.Execution != GuardRuleExecutionUnknown {
		t.Fatalf("future enum fail-open result = %#v", length)
	}
	if length.StringLength == nil || length.StringLength.MatchOperator != nil {
		t.Fatalf("string-length match operator = %#v", length.StringLength)
	}
}

// A policy v2 states its rules as an expression, so policy_expression is the
// variant every Rego rule reports through. The type switch has no default and
// the result it fills starts at ConclusionAllow, so an unmatched variant read
// as an allowed rule with no detail — a denying rule reported as ALLOW. Both
// conclusions are asserted because only the DENY case shows the conclusion is
// taken from the message rather than left at its initial value.
func TestGuardPolicyExpressionResultConversion(t *testing.T) {
	for _, tc := range []struct {
		name  string
		proto decidev2.GuardConclusion
		want  Conclusion
	}{
		{"deny", decidev2.GuardConclusion_GUARD_CONCLUSION_DENY, ConclusionDeny},
		{"allow", decidev2.GuardConclusion_GUARD_CONCLUSION_ALLOW, ConclusionAllow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := policyResultFromProto(&decidev2.GuardPolicyRuleResult{
				ResultId:       "result-expression",
				PolicyId:       "policy-id",
				PolicyRevision: "rev-1",
				RuleId:         "deny-recipient",
				Type:           decidev2.GuardRuleType_GUARD_RULE_TYPE_POLICY_EXPRESSION,
				Mode:           decidev2.GuardRuleMode_GUARD_RULE_MODE_LIVE,
				Execution:      decidev2.GuardRuleExecution_GUARD_RULE_EXECUTION_SERVER,
				Source:         decidev2.GuardRuleSource_GUARD_RULE_SOURCE_REMOTE,
				Result: &decidev2.GuardPolicyRuleResult_PolicyExpression{
					PolicyExpression: &decidev2.ResultPolicyExpression{Conclusion: tc.proto},
				},
			})

			if got.Conclusion != tc.want {
				t.Errorf("conclusion = %q, want %q", got.Conclusion, tc.want)
			}
			if got.Reason != ReasonPolicyExpression {
				t.Errorf("reason = %q, want %q", got.Reason, ReasonPolicyExpression)
			}
			if got.Type != GuardRuleTypePolicyExpression {
				t.Errorf("type = %q, want %q", got.Type, GuardRuleTypePolicyExpression)
			}
			if got.PolicyExpression == nil {
				t.Fatal("PolicyExpression detail is nil")
			}
			if got.PolicyExpression.Conclusion != tc.want {
				t.Errorf("detail conclusion = %q, want %q", got.PolicyExpression.Conclusion, tc.want)
			}
			// The rule's identity still has to survive: it is what names the
			// rule in a log or an audit trail.
			if got.RuleID != "deny-recipient" || got.PolicyRevision != "rev-1" {
				t.Errorf("identity = %#v", got)
			}
		})
	}
}

// A server-side sensitive-information result means Arcjet saw the value, which
// is the one thing the proto keeps it separate from the local variant to say.
// Reporting it through LocalSensitiveInfo would tell a reader the value never
// left the process, so the test asserts the local field stays nil, and stays
// absent from the JSON form a caller might log.
func TestGuardPolicySensitiveInfoResultConversion(t *testing.T) {
	got := policyResultFromProto(&decidev2.GuardPolicyRuleResult{
		ResultId:       "result-si",
		PolicyId:       "policy-id",
		PolicyRevision: "rev-1",
		RuleId:         "no-pii",
		Type:           decidev2.GuardRuleType_GUARD_RULE_TYPE_SENSITIVE_INFO,
		Mode:           decidev2.GuardRuleMode_GUARD_RULE_MODE_LIVE,
		Execution:      decidev2.GuardRuleExecution_GUARD_RULE_EXECUTION_SERVER,
		Source:         decidev2.GuardRuleSource_GUARD_RULE_SOURCE_REMOTE,
		Result: &decidev2.GuardPolicyRuleResult_SensitiveInfo{SensitiveInfo: &decidev2.ResultSensitiveInfo{
			Conclusion:          decidev2.GuardConclusion_GUARD_CONCLUSION_DENY,
			Detected:            true,
			DetectedEntityTypes: []string{"EMAIL", "SURNAME"},
			DetectedEntities: []*decidev2.GuardSensitiveInfoEntity{
				{Type: "EMAIL", Start: 3, End: 20},
				{Type: "SURNAME", Start: 25, End: 30},
			},
			Billing: &decidev2.Billing{Unit: "text_units", Count: 2},
		}},
	})

	if got.Conclusion != ConclusionDeny || got.Reason != ReasonSensitiveInfo || got.Type != GuardRuleTypeSensitiveInfo {
		t.Fatalf("conclusion/reason/type = %q/%q/%q", got.Conclusion, got.Reason, got.Type)
	}
	if got.Execution != GuardRuleExecutionServer || got.Source != GuardRuleSourceRemote || got.Mode != ModeLive {
		t.Fatalf("execution/source/mode = %q/%q/%q", got.Execution, got.Source, got.Mode)
	}
	if got.LocalSensitiveInfo != nil {
		t.Fatalf("server detection reported as local: %#v", got.LocalSensitiveInfo)
	}
	si := got.SensitiveInfo
	if si == nil {
		t.Fatal("SensitiveInfo detail is nil")
	}
	if si.Conclusion != ConclusionDeny || !si.Detected {
		t.Errorf("detail = %#v", si)
	}
	if len(si.DetectedEntityTypes) != 2 || si.DetectedEntityTypes[0] != SensitiveInfoEmail || si.DetectedEntityTypes[1] != SensitiveInfoSurname {
		t.Errorf("entity types = %v", si.DetectedEntityTypes)
	}
	if si.Billing == nil || si.Billing.Unit != "text_units" || si.Billing.Count != 2 {
		t.Errorf("billing = %#v", si.Billing)
	}
	if got.RuleID != "no-pii" || got.PolicyRevision != "rev-1" || got.ResultID != "result-si" {
		t.Errorf("identity = %#v", got)
	}

	data, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	if _, ok := fields["localSensitiveInfo"]; ok {
		t.Errorf("JSON carries localSensitiveInfo for a server detection: %s", data)
	}
	if _, ok := fields["sensitiveInfo"]; !ok {
		t.Errorf("JSON lacks sensitiveInfo: %s", data)
	}
}

// An empty variant still selects the server result: it fails open to ALLOW
// with no detail invented.
func TestGuardPolicySensitiveInfoResultMinimal(t *testing.T) {
	got := policyResultFromProto(&decidev2.GuardPolicyRuleResult{
		Type:   decidev2.GuardRuleType_GUARD_RULE_TYPE_SENSITIVE_INFO,
		Result: &decidev2.GuardPolicyRuleResult_SensitiveInfo{SensitiveInfo: &decidev2.ResultSensitiveInfo{}},
	})
	if got.Conclusion != ConclusionAllow || got.Reason != ReasonSensitiveInfo || got.Type != GuardRuleTypeSensitiveInfo {
		t.Fatalf("conclusion/reason/type = %q/%q/%q", got.Conclusion, got.Reason, got.Type)
	}
	if got.LocalSensitiveInfo != nil {
		t.Fatalf("server detection reported as local: %#v", got.LocalSensitiveInfo)
	}
	si := got.SensitiveInfo
	if si == nil {
		t.Fatal("SensitiveInfo detail is nil")
	}
	if si.Conclusion != ConclusionAllow || si.Detected || len(si.DetectedEntityTypes) != 0 || si.Billing != nil {
		t.Errorf("detail = %#v", si)
	}
}

// The local variant must keep reporting through LocalSensitiveInfo, and never
// gains billing.
func TestGuardPolicyLocalSensitiveInfoStaysLocal(t *testing.T) {
	got := policyResultFromProto(&decidev2.GuardPolicyRuleResult{
		Type:      decidev2.GuardRuleType_GUARD_RULE_TYPE_LOCAL_SENSITIVE_INFO,
		Execution: decidev2.GuardRuleExecution_GUARD_RULE_EXECUTION_SDK,
		Result: &decidev2.GuardPolicyRuleResult_LocalSensitiveInfo{LocalSensitiveInfo: &decidev2.ResultLocalSensitiveInfo{
			Conclusion:          decidev2.GuardConclusion_GUARD_CONCLUSION_DENY,
			Detected:            true,
			DetectedEntityTypes: []string{"EMAIL"},
		}},
	})
	if got.SensitiveInfo != nil {
		t.Fatalf("local detection reported as server: %#v", got.SensitiveInfo)
	}
	if got.LocalSensitiveInfo == nil || got.LocalSensitiveInfo.Billing != nil || got.Execution != GuardRuleExecutionSDK || got.Type != GuardRuleTypeLocalSensitiveInfo {
		t.Fatalf("local result = %#v", got)
	}
}

func TestGuardPolicyIPThreatResultConversion(t *testing.T) {
	activities := []string{"malware", "botnet"}
	got := policyResultFromProto(&decidev2.GuardPolicyRuleResult{
		ResultId:       "result-ip",
		PolicyId:       "policy-id",
		PolicyRevision: "rev-2",
		RuleId:         "no-bad-destinations",
		Type:           decidev2.GuardRuleType_GUARD_RULE_TYPE_IP_THREAT,
		Mode:           decidev2.GuardRuleMode_GUARD_RULE_MODE_DRY_RUN,
		Execution:      decidev2.GuardRuleExecution_GUARD_RULE_EXECUTION_SERVER,
		Source:         decidev2.GuardRuleSource_GUARD_RULE_SOURCE_REMOTE,
		Result: &decidev2.GuardPolicyRuleResult_IpThreat{IpThreat: &decidev2.ResultIpThreat{
			Conclusion: decidev2.GuardConclusion_GUARD_CONCLUSION_DENY,
			Detected:   true,
			RiskLevel:  "critical",
			Reputation: "malicious",
			Activities: activities,
			Host:       "evil.example",
			Ip:         "203.0.113.7",
		}},
	})

	if got.Conclusion != ConclusionDeny || got.Reason != ReasonIPThreat || got.Type != GuardRuleTypeIPThreat {
		t.Fatalf("conclusion/reason/type = %q/%q/%q", got.Conclusion, got.Reason, got.Type)
	}
	if got.Execution != GuardRuleExecutionServer || got.Mode != ModeDryRun || got.RuleID != "no-bad-destinations" {
		t.Fatalf("result = %#v", got)
	}
	want := GuardIPThreatResult{
		Conclusion: ConclusionDeny,
		Detected:   true,
		RiskLevel:  "critical",
		Reputation: "malicious",
		Activities: []string{"malware", "botnet"},
		Host:       "evil.example",
		IP:         "203.0.113.7",
	}
	if got.IPThreat == nil {
		t.Fatal("IPThreat detail is nil")
	}
	if !reflect.DeepEqual(*got.IPThreat, want) {
		t.Errorf("IPThreat = %#v, want %#v", *got.IPThreat, want)
	}
	// The public result must not alias the protobuf message's slice.
	activities[0] = "changed"
	if got.IPThreat.Activities[0] != "malware" {
		t.Errorf("activities alias the proto slice: %v", got.IPThreat.Activities)
	}
}

// Nothing scored above none: no host, no activities, and an unset conclusion
// that fails open. A risk level this SDK does not know passes through as the
// string it is.
func TestGuardPolicyIPThreatResultMinimal(t *testing.T) {
	for _, risk := range []string{"", "none", "severe"} {
		t.Run(risk, func(t *testing.T) {
			got := policyResultFromProto(&decidev2.GuardPolicyRuleResult{
				Type: decidev2.GuardRuleType_GUARD_RULE_TYPE_IP_THREAT,
				Result: &decidev2.GuardPolicyRuleResult_IpThreat{IpThreat: &decidev2.ResultIpThreat{
					RiskLevel: risk,
				}},
			})
			if got.Conclusion != ConclusionAllow || got.Reason != ReasonIPThreat || got.Type != GuardRuleTypeIPThreat {
				t.Fatalf("conclusion/reason/type = %q/%q/%q", got.Conclusion, got.Reason, got.Type)
			}
			x := got.IPThreat
			if x == nil {
				t.Fatal("IPThreat detail is nil")
			}
			if x.Conclusion != ConclusionAllow || x.Detected || x.RiskLevel != risk || x.Reputation != "" || x.Activities == nil || len(x.Activities) != 0 || x.Host != "" || x.IP != "" {
				t.Errorf("detail = %#v", x)
			}
		})
	}
}

// The new variants also arrive through the full response path, where the
// decision reason is mapped from its proto name.
func TestGuardDecisionFromProtoServerDetectorResults(t *testing.T) {
	decision := guardDecisionFromProto(&decidev2.GuardResponse{Decision: &decidev2.GuardDecision{
		Id:               "gdec_detectors",
		Conclusion:       decidev2.GuardConclusion_GUARD_CONCLUSION_DENY,
		Reason:           decidev2.GuardReason_GUARD_REASON_IP_THREAT,
		PolicyEvaluation: &decidev2.GuardPolicyEvaluation{Status: decidev2.GuardPolicyStatus_GUARD_POLICY_STATUS_APPLIED},
		PolicyRuleResults: []*decidev2.GuardPolicyRuleResult{
			{
				Type:      decidev2.GuardRuleType_GUARD_RULE_TYPE_SENSITIVE_INFO,
				Execution: decidev2.GuardRuleExecution_GUARD_RULE_EXECUTION_SERVER,
				Result: &decidev2.GuardPolicyRuleResult_SensitiveInfo{SensitiveInfo: &decidev2.ResultSensitiveInfo{
					Conclusion: decidev2.GuardConclusion_GUARD_CONCLUSION_ALLOW,
				}},
			},
			{
				Type:      decidev2.GuardRuleType_GUARD_RULE_TYPE_IP_THREAT,
				Execution: decidev2.GuardRuleExecution_GUARD_RULE_EXECUTION_SERVER,
				Result: &decidev2.GuardPolicyRuleResult_IpThreat{IpThreat: &decidev2.ResultIpThreat{
					Conclusion: decidev2.GuardConclusion_GUARD_CONCLUSION_DENY,
					Detected:   true,
					RiskLevel:  "high",
				}},
			},
		},
	}})
	if decision.Reason != ReasonIPThreat || !decision.IsDenied() || decision.HasFailedOpen() {
		t.Fatalf("decision = %#v", decision)
	}
	if len(decision.PolicyResults) != 2 || decision.PolicyResults[0].SensitiveInfo == nil || decision.PolicyResults[1].IPThreat == nil {
		t.Fatalf("policy results = %#v", decision.PolicyResults)
	}
	denial := newGuardDenialResultAt(decision, time.Unix(0, 0))
	if denial.Reason != "IP_THREAT" || denial.Retryable {
		t.Fatalf("denial = %#v", denial)
	}
}

func TestPolicyRuleType(t *testing.T) {
	cases := map[decidev2.GuardRuleType]GuardRuleType{
		decidev2.GuardRuleType_GUARD_RULE_TYPE_PROMPT_INJECTION:       GuardRuleTypePromptInjection,
		decidev2.GuardRuleType_GUARD_RULE_TYPE_ALLOWED_STRING_VALUES:  GuardRuleTypeAllowedStringValues,
		decidev2.GuardRuleType_GUARD_RULE_TYPE_DENIED_STRING_VALUES:   GuardRuleTypeDeniedStringValues,
		decidev2.GuardRuleType_GUARD_RULE_TYPE_STRING_LENGTH:          GuardRuleTypeStringLength,
		decidev2.GuardRuleType_GUARD_RULE_TYPE_STRING_LIST_MEMBERSHIP: GuardRuleTypeStringListMembership,
		decidev2.GuardRuleType_GUARD_RULE_TYPE_LOCAL_SENSITIVE_INFO:   GuardRuleTypeLocalSensitiveInfo,
		decidev2.GuardRuleType_GUARD_RULE_TYPE_POLICY_EXPRESSION:      GuardRuleTypePolicyExpression,
		decidev2.GuardRuleType_GUARD_RULE_TYPE_SENSITIVE_INFO:         GuardRuleTypeSensitiveInfo,
		decidev2.GuardRuleType_GUARD_RULE_TYPE_IP_THREAT:              GuardRuleTypeIPThreat,
		decidev2.GuardRuleType_GUARD_RULE_TYPE_UNSPECIFIED:            GuardRuleTypeUnknown,
		decidev2.GuardRuleType(99):                                    GuardRuleTypeUnknown,
	}
	for in, want := range cases {
		if got := policyRuleType(in); got != want {
			t.Errorf("policyRuleType(%v) = %q want %q", in, got, want)
		}
	}
}

func TestGuardPolicyUnknownStatusAndUnavailableFailOpen(t *testing.T) {
	unknown := guardDecisionFromProto(&decidev2.GuardResponse{Decision: &decidev2.GuardDecision{
		Id:         "unknown",
		Conclusion: decidev2.GuardConclusion_GUARD_CONCLUSION_ALLOW,
		PolicyEvaluation: &decidev2.GuardPolicyEvaluation{
			Status: decidev2.GuardPolicyStatus(99),
		},
	}})
	if unknown.ID != "unknown" || unknown.PolicyEvaluation == nil || unknown.PolicyEvaluation.Status != GuardPolicyStatusUnknown || unknown.HasFailedOpen() {
		t.Fatalf("unknown policy status = %#v", unknown)
	}

	unavailable := GuardDecision{
		Conclusion:       ConclusionAllow,
		PolicyEvaluation: &GuardPolicyEvaluation{Status: GuardPolicyStatusUnavailable},
	}
	if !unavailable.HasFailedOpen() {
		t.Fatal("unavailable policy did not fail open")
	}
	errors := unavailable.ErrorResults()
	if len(errors) != 1 || errors[0].Error == nil || errors[0].Error.Code != "REMOTE_POLICY_UNAVAILABLE" {
		t.Fatalf("unavailable policy errors = %#v", errors)
	}
	if len(unavailable.Results) != 0 || len(unavailable.PolicyResults) != 0 {
		t.Fatal("synthetic policy error polluted public results")
	}
}

func TestGuardDecisionWarningAndErrorAreDistinctAxes(t *testing.T) {
	// A warning (processed correctly, fix it) and an error (could not
	// process) are independent: a warning does not make the decision fail
	// open, but an errored rule does.
	resp := guardResponseWire{
		Decision: guardDecisionWire{
			ID:         "gdec_test",
			Conclusion: "GUARD_CONCLUSION_ALLOW",
			Reason:     "GUARD_REASON_UNSPECIFIED",
			RuleResults: []guardRuleResultWire{{
				ConfigID: "cfg_1",
				InputID:  "in_1",
				Type:     "GUARD_RULE_TYPE_TOKEN_BUCKET",
				Error:    &ArcjetError{Message: "boom", Code: "INTERNAL"},
			}},
		},
		Warnings: []Warning{{Code: "AJ1002", Message: "stripped key"}},
	}
	d := resp.toGuardDecision()
	if len(d.Warnings) != 1 {
		t.Errorf("expected 1 warning, got %d", len(d.Warnings))
	}
	if len(d.ErrorResults()) != 1 {
		t.Errorf("expected 1 errored result, got %d", len(d.ErrorResults()))
	}
	// Failed open is driven by the error, not the warning.
	if !d.HasFailedOpen() {
		t.Error("ALLOW with an errored rule should be failed-open")
	}
}

func TestWarningsFromWirePreservesServerValues(t *testing.T) {
	// warningsFromWire copies exactly what the server sent — including empty
	// fields — rather than coercing, matching the JS and Python SDKs.
	got := warningsFromWire([]Warning{
		{Code: "AJ1001", Message: "invalid metadata key"},
		{Code: "", Message: "only a message"},
	})
	if len(got) != 2 {
		t.Fatalf("expected 2 warnings, got %d", len(got))
	}
	if got[0] != (Warning{Code: "AJ1001", Message: "invalid metadata key"}) {
		t.Errorf("first warning altered: %+v", got[0])
	}
	if got[1] != (Warning{Code: "", Message: "only a message"}) {
		t.Errorf("empty code should be preserved, got %+v", got[1])
	}
	// The result is a fresh slice, independent of the input.
	in := []Warning{{Code: "AJ1", Message: "m"}}
	out := warningsFromWire(in)
	out[0].Code = "mutated"
	if in[0].Code != "AJ1" {
		t.Error("warningsFromWire should not alias the input slice")
	}
	// Nil/empty input stays nil (not an empty slice).
	if warningsFromWire(nil) != nil {
		t.Error("nil input should produce nil warnings")
	}
}

func TestPolicyResultFromProtoKeepsPromptInjectionBilling(t *testing.T) {
	got := policyResultFromProto(&decidev2.GuardPolicyRuleResult{
		Type: decidev2.GuardRuleType_GUARD_RULE_TYPE_PROMPT_INJECTION,
		Result: &decidev2.GuardPolicyRuleResult_PromptInjection{PromptInjection: &decidev2.ResultPromptInjection{
			Conclusion: decidev2.GuardConclusion_GUARD_CONCLUSION_ALLOW,
			Billing:    &decidev2.Billing{Unit: "tokens", Count: 42},
		}},
	})
	if got.PromptInjection == nil || got.PromptInjection.Billing == nil || *got.PromptInjection.Billing != (GuardBillingUsage{Unit: "tokens", Count: 42}) {
		t.Fatalf("prompt injection = %#v", got.PromptInjection)
	}
}

// A server newer than the SDK can send enum values missing from its generated
// code. protojson writes those as numbers, and the decision must survive them:
// the conclusion still comes from the server, and only the unknown field reads
// as unknown.
func TestGuardDecisionFromProtoKeepsDenyWithUnknownEnumValues(t *testing.T) {
	const unknown = 999
	decision := guardDecisionFromProto(&decidev2.GuardResponse{Decision: &decidev2.GuardDecision{
		Id:         "gdec_unknown",
		Conclusion: decidev2.GuardConclusion_GUARD_CONCLUSION_DENY,
		Reason:     decidev2.GuardReason(unknown),
		RuleResults: []*decidev2.GuardRuleResult{
			{
				ResultId: "gres_1",
				Type:     decidev2.GuardRuleType(unknown),
				Result: &decidev2.GuardRuleResult_TokenBucket{TokenBucket: &decidev2.ResultTokenBucket{
					Conclusion: decidev2.GuardConclusion_GUARD_CONCLUSION_DENY,
				}},
			},
			{
				ResultId: "gres_2",
				Type:     decidev2.GuardRuleType_GUARD_RULE_TYPE_PROMPT_INJECTION,
				Result: &decidev2.GuardRuleResult_PromptInjection{PromptInjection: &decidev2.ResultPromptInjection{
					Conclusion: decidev2.GuardConclusion(unknown),
				}},
			},
		},
	}})
	if !decision.IsDenied() || decision.HasFailedOpen() {
		t.Fatalf("decision = %#v, want the server's DENY", decision)
	}
	if decision.ID != "gdec_unknown" || decision.Reason != ReasonUnknown {
		t.Fatalf("id = %q, reason = %q", decision.ID, decision.Reason)
	}
	if len(decision.Results) != 2 || decision.Results[0].Conclusion != ConclusionDeny || decision.Results[0].Type != GuardRuleType("999") {
		t.Fatalf("results = %#v", decision.Results)
	}
	if got := decision.Results[1].Conclusion; got != Conclusion("999") {
		t.Fatalf("unknown result conclusion = %q", got)
	}
}

func TestDecisionFromProtoKeepsDenyWithUnknownEnumValues(t *testing.T) {
	const unknown = 999
	decision := decisionFromProto(&decidev1.Decision{
		Id:         "req_unknown",
		Conclusion: decidev1.Conclusion_CONCLUSION_DENY,
		RuleResults: []*decidev1.RuleResult{{
			RuleId:     "rule_1",
			State:      decidev1.RuleState(unknown),
			Conclusion: decidev1.Conclusion(unknown),
		}},
	})
	if !decision.IsDenied() || decision.ID != "req_unknown" {
		t.Fatalf("decision = %#v, want the server's DENY", decision)
	}
	if len(decision.Results) != 1 || decision.Results[0].State != RuleState("999") || decision.Results[0].Conclusion != Conclusion("999") {
		t.Fatalf("results = %#v", decision.Results)
	}
}

func TestConclusionUnmarshalJSONAcceptsAnEnumNumber(t *testing.T) {
	var c Conclusion
	if err := json.Unmarshal([]byte(`7`), &c); err != nil || c != Conclusion("7") {
		t.Fatalf("Conclusion = %q, err = %v", c, err)
	}
	if err := json.Unmarshal([]byte(`"GUARD_CONCLUSION_DENY"`), &c); err != nil || c != ConclusionDeny {
		t.Fatalf("Conclusion = %q, err = %v", c, err)
	}
	if err := json.Unmarshal([]byte(`{}`), &c); err == nil {
		t.Fatal("an object decoded as a conclusion")
	}
}

func TestGuardDecisionFromProtoModerationCategories(t *testing.T) {
	var populated decidev2.GuardResponse
	if err := protojson.Unmarshal([]byte(`{"decision":{"ruleResults":[{"type":"GUARD_RULE_TYPE_MODERATE_CONTENT","moderateContent":{"conclusion":"GUARD_CONCLUSION_DENY","detected":true,"detectedCategories":["HATE_SPEECH","INSULTS","SOME_FUTURE_CATEGORY"]}}]}}`), &populated); err != nil {
		t.Fatal(err)
	}
	mc := guardDecisionFromProto(&populated).Results[0].ModerateContent
	if mc == nil || !mc.Detected {
		t.Fatalf("moderation result not decoded: %#v", mc)
	}
	want := []ModerationCategory{ModerationCategoryHateSpeech, ModerationCategoryInsults, "SOME_FUTURE_CATEGORY"}
	if !reflect.DeepEqual(mc.DetectedCategories, want) {
		t.Fatalf("categories = %v, want %v (order and unknown values preserved)", mc.DetectedCategories, want)
	}

	// An older server sends no categories even when it detected something:
	// Detected stays authoritative and the list is empty.
	var older decidev2.GuardResponse
	if err := protojson.Unmarshal([]byte(`{"decision":{"ruleResults":[{"type":"GUARD_RULE_TYPE_MODERATE_CONTENT","moderateContent":{"conclusion":"GUARD_CONCLUSION_DENY","detected":true}}]}}`), &older); err != nil {
		t.Fatal(err)
	}
	mc = guardDecisionFromProto(&older).Results[0].ModerateContent
	if mc == nil || !mc.Detected || len(mc.DetectedCategories) != 0 {
		t.Fatalf("missing categories should decode as empty with Detected kept: %#v", mc)
	}
}
