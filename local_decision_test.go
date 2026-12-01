package arcjet

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/arcjet/arcjet-go/internal/local/jsreq"
)

func TestLocalEvaluatorAllowsNonMatchingWasmRules(t *testing.T) {
	evaluator, err := newLocalEvaluator(context.Background(), []Rule{
		ValidateEmail(EmailOptions{Mode: ModeLive, Deny: []EmailType{EmailTypeInvalid}}),
		Filter(FilterOptions{Mode: ModeLive, Deny: []string{`http.host == "bad.example"`}}),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer evaluator.close(context.Background())

	emailDecision, err := evaluator.validateEmail(
		context.Background(),
		EmailOptions{Mode: ModeLive, Deny: []EmailType{EmailTypeInvalid}},
		ProtectDetails{Email: "user@example.com"},
		ProtectOptions{},
	)
	if err != nil {
		t.Fatal(err)
	}
	if emailDecision != nil {
		t.Fatalf("expected valid email to allow, got %#v", emailDecision)
	}

	filterDecision, err := evaluator.matchFilter(
		context.Background(),
		FilterOptions{Mode: ModeLive, Deny: []string{`http.host == "bad.example"`}},
		ProtectDetails{Host: "example.com"},
		ProtectOptions{},
	)
	if err != nil {
		t.Fatal(err)
	}
	if filterDecision != nil {
		t.Fatalf("expected non-matching filter to allow, got %#v", filterDecision)
	}
}

func TestLocalBotEmptyAllowBlocksDetectedBots(t *testing.T) {
	evaluator, err := newLocalEvaluator(context.Background(), []Rule{
		DetectBot(BotOptions{Mode: ModeLive, Allow: []string{}}),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer evaluator.close(context.Background())

	decision, err := evaluator.detectBot(
		context.Background(),
		BotOptions{Mode: ModeLive, Allow: []string{}},
		ProtectDetails{Headers: map[string]string{"user-agent": "curl/8.7.1"}},
	)
	if err != nil {
		t.Fatal(err)
	}
	if !decision.liveDeny() {
		t.Fatalf("expected detected bot to be denied by empty allow list, got %#v", decision)
	}
}

func TestLocalFilterMatchesFilterLocalFields(t *testing.T) {
	evaluator, err := newLocalEvaluator(context.Background(), []Rule{
		Filter(FilterOptions{Mode: ModeLive, Deny: []string{`local["plan"] == "free"`}}),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer evaluator.close(context.Background())

	decision, err := evaluator.matchFilter(
		context.Background(),
		FilterOptions{Mode: ModeLive, Deny: []string{`local["plan"] == "free"`}},
		ProtectDetails{},
		ProtectOptions{FilterLocal: map[string]string{"plan": "free"}},
	)
	if err != nil {
		t.Fatal(err)
	}
	if !decision.liveDeny() {
		t.Fatalf("expected filter local fields to deny, got %#v", decision)
	}
}

// TestLocalEvaluatorBotCategoryConstants checks that representative bot category
// constants name categories the analyzer actually knows. A typo or a category
// the wasm has never heard of would silently match nothing.
func TestLocalEvaluatorBotCategoryConstants(t *testing.T) {
	for _, tc := range []struct {
		category  string
		userAgent string
	}{
		{BotCategoryApple, "Applebot/0.1"},
		{BotCategoryWebhook, "Stripe/1.0"},
		{BotCategoryMonitor, "OsanoBot"},
		{BotCategoryAIAgent, "Claude-User (claude-code/2.1.308; +https://support.anthropic.com/)"},
		// Every AI agent is also in BotCategoryAI, so existing AI deny lists still deny it.
		{BotCategoryAI, "Claude-User (claude-code/2.1.308; +https://support.anthropic.com/)"},
	} {
		t.Run(tc.category, func(t *testing.T) {
			opts := BotOptions{Mode: ModeLive, Deny: []string{tc.category}}
			evaluator, err := newLocalEvaluator(context.Background(), []Rule{DetectBot(opts)}, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer evaluator.close(context.Background())

			decision, err := evaluator.detectBot(context.Background(), opts, ProtectDetails{
				IP:      "127.0.0.1",
				Headers: map[string]string{"user-agent": tc.userAgent},
			})
			if err != nil {
				t.Fatal(err)
			}
			if decision == nil {
				t.Fatalf("expected %s to deny %q", tc.category, tc.userAgent)
			}
			denied := decision.decision.GetReason().GetBotV2().GetDenied()
			if !slices.Contains(denied, tc.category) {
				t.Fatalf("expected %s in denied, got %v", tc.category, denied)
			}
		})
	}
}

// TestLocalEvaluatorDetectsBotsAddedInCatalog83616dc runs the vendored wasm
// with each new bot's User-Agent, so a wasm refreshed from an older catalog
// fails. Meta Muse, also new, has no User-Agent pattern: it is identified only
// by its signature, which Arcjet Cloud verifies.
func TestLocalEvaluatorDetectsBotsAddedInCatalog83616dc(t *testing.T) {
	for _, tc := range []struct {
		botID     string
		category  string
		userAgent string
	}{
		{
			"AI_MANAGED_AGENTS_AGENT", BotCategoryMonitor,
			"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36 AIManagedAgents-Agent/1.0 (+https://agents.needmomentum.com/)",
		},
		{"ENFILADE_CRAWLER", BotCategoryUnknown, "EnfiladeBot/1.0 (+https://enfilade.guide/en/about-our-crawler)"},
		{"FEEDER_ANDROID_FEEDFETCHER", BotCategoryFeedFetcher, "SpaceCowboys Android RSS Reader / 2.21.2(4040)"},
		{"READ_YOU_FEEDFETCHER", BotCategoryFeedFetcher, "ReadYou/0.16.2(47)"},
	} {
		t.Run(tc.botID, func(t *testing.T) {
			for _, entity := range []string{tc.botID, tc.category} {
				opts := BotOptions{Mode: ModeLive, Deny: []string{entity}}
				evaluator, err := newLocalEvaluator(context.Background(), []Rule{DetectBot(opts)}, nil)
				if err != nil {
					t.Fatal(err)
				}
				decision, err := evaluator.detectBot(context.Background(), opts, ProtectDetails{
					IP:      "127.0.0.1",
					Headers: map[string]string{"user-agent": tc.userAgent},
				})
				evaluator.close(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				if decision == nil || !decision.liveDeny() {
					t.Fatalf("expected a deny list of %s to deny %q, got %#v", entity, tc.userAgent, decision)
				}
				denied := decision.decision.GetReason().GetBotV2().GetDenied()
				if !slices.Contains(denied, tc.botID) {
					t.Fatalf("expected %s in denied, got %v", tc.botID, denied)
				}
			}
		})
	}
}

// TestLocalEvaluatorDetectsBotsAddedInCatalogc413909 checks each new bot
// against both its ID and category using the vendored wasm.
func TestLocalEvaluatorDetectsBotsAddedInCatalogc413909(t *testing.T) {
	evaluator := newLazyLocalEvaluator(nil)
	defer evaluator.close(context.Background())

	for _, tc := range []struct {
		botID     string
		category  string
		userAgent string
	}{
		{"AGENTDRIVES_AGENT", BotCategoryAI, "AgentDrivesAgent/1.0"},
		{"ANTHROPIC_CLAUDE_AGENT", BotCategoryAIAgent, "Claude-Agent/1.0"},
		{"DART_HTTP", BotCategoryProgrammatic, "Dart/3.0 (dart:io)"},
		{"ERLANG_HACKNEY", BotCategoryProgrammatic, "hackney/1.20"},
		{"GO_COLLY", BotCategoryProgrammatic, "gocolly/colly"},
		{"GO_RESTY", BotCategoryProgrammatic, "go-resty/2.0"},
		{"JAVA_HTTP_CLIENT", BotCategoryProgrammatic, "Java-http-client/21"},
		{"JAVA_URLCONNECTION", BotCategoryProgrammatic, "Java/21"},
		{"JAVASCRIPT_BUN", BotCategoryProgrammatic, "Bun/1.0"},
		{"JAVASCRIPT_DENO", BotCategoryProgrammatic, "Deno/2.0"},
		{"JAVASCRIPT_NEEDLE", BotCategoryProgrammatic, "Needle/3.0"},
		{"JAVASCRIPT_NODEJS_FETCH", BotCategoryProgrammatic, "node"},
		{"JAVASCRIPT_UNDICI", BotCategoryProgrammatic, "undici"},
		{"PERL_WWW_MECHANIZE", BotCategoryProgrammatic, "WWW-Mechanize/2.0"},
		{"PHP_GUZZLE", BotCategoryProgrammatic, "GuzzleHttp/7.0"},
		{"POWERSHELL", BotCategoryTool, "PowerShell/7.0"},
		{"PYTHON_HTTPLIB2", BotCategoryProgrammatic, "Python-httplib2/0.22"},
		{"PYTHON_PYCURL", BotCategoryProgrammatic, "PycURL/7.45"},
		{"PYTHON_URLLIB3", BotCategoryProgrammatic, "python-urllib3/2.0"},
		{"RUBY_FARADAY", BotCategoryProgrammatic, "Faraday v2.0"},
		{"RUBY_HTTP_RB", BotCategoryProgrammatic, "http.rb/5.0"},
		{"RUBY_MECHANIZE", BotCategoryProgrammatic, "sparklemotion/mechanize"},
		{"RUBY_NET_HTTP", BotCategoryProgrammatic, "Ruby"},
		{"RUBY_REST_CLIENT", BotCategoryProgrammatic, "rest-client/2.0"},
		{"RUBY_TYPHOEUS", BotCategoryProgrammatic, "typhoeus/typhoeus"},
	} {
		t.Run(tc.botID, func(t *testing.T) {
			for _, entity := range []string{tc.botID, tc.category} {
				opts := BotOptions{Mode: ModeLive, Deny: []string{entity}}
				decision, err := evaluator.detectBot(context.Background(), opts, ProtectDetails{
					IP:      "127.0.0.1",
					Headers: map[string]string{"user-agent": tc.userAgent},
				})
				if err != nil {
					t.Fatal(err)
				}
				if decision == nil || !decision.liveDeny() {
					t.Fatalf("expected a deny list of %s to deny %q, got %#v", entity, tc.userAgent, decision)
				}
				denied := decision.decision.GetReason().GetBotV2().GetDenied()
				if !slices.Contains(denied, tc.botID) {
					t.Fatalf("expected %s in denied, got %v", tc.botID, denied)
				}
			}
		})
	}
}

// TestLocalEvaluatorAIAgentAllowList checks that allowing BotCategoryAIAgent
// lets an AI agent through but still denies an AI crawler, which is in
// BotCategoryAI only.
func TestLocalEvaluatorAIAgentAllowList(t *testing.T) {
	opts := BotOptions{Mode: ModeLive, Allow: []string{BotCategoryAIAgent}}
	evaluator, err := newLocalEvaluator(context.Background(), []Rule{DetectBot(opts)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer evaluator.close(context.Background())

	detect := func(userAgent string) *localDecision {
		t.Helper()
		decision, err := evaluator.detectBot(context.Background(), opts, ProtectDetails{
			IP:      "127.0.0.1",
			Headers: map[string]string{"user-agent": userAgent},
		})
		if err != nil {
			t.Fatal(err)
		}
		return decision
	}

	if decision := detect("Claude-User (claude-code/2.1.308; +https://support.anthropic.com/)"); decision != nil && decision.liveDeny() {
		t.Fatalf("expected Claude Code to be allowed, got %#v", decision)
	}

	decision := detect("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.4; +https://openai.com/gptbot")
	if decision == nil || !decision.liveDeny() {
		t.Fatalf("expected GPTBot to be denied, got %#v", decision)
	}
	if denied := decision.decision.GetReason().GetBotV2().GetDenied(); !slices.Contains(denied, "OPENAI_CRAWLER") {
		t.Fatalf("expected OPENAI_CRAWLER in denied, got %v", denied)
	}
}

func TestLocalEvaluatorWarmsConfiguredWasmFactories(t *testing.T) {
	evaluator, err := newLocalEvaluator(context.Background(), []Rule{
		DetectBot(BotOptions{Mode: ModeLive, Deny: []string{"CURL"}}),
		ValidateEmail(EmailOptions{Mode: ModeLive, Deny: []EmailType{EmailTypeInvalid}}),
		Filter(FilterOptions{Mode: ModeLive, Deny: []string{`http.host == "example.com"`}}),
		SensitiveInfo(SensitiveInfoOptions{Mode: ModeLive, Deny: []EntityType{SensitiveInfoEmail}}),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer evaluator.close(context.Background())
	if evaluator.factory == nil {
		t.Fatal("expected the jsreq factory to be warmed when any local rule is configured")
	}
}

func TestLocalEvaluatorWarmsFactoryForFingerprintOnlyRules(t *testing.T) {
	evaluator, err := newLocalEvaluator(context.Background(), []Rule{
		// PromptInjection has no local kind, but the per-rule cache still
		// fingerprints it via WASM (see Client.ruleFingerprints), so the
		// factory must warm at construction to keep the cold compile off
		// the first Protect's hot path.
		DetectPromptInjection(PromptInjectionOptions{Mode: ModeLive}),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer evaluator.close(context.Background())
	if evaluator.factory == nil {
		t.Fatal("expected the jsreq factory to warm for any configured rule")
	}
}

// TestScanSensitiveInfoReturnsGuestError checks that a failed guest call
// reaches the caller as an error rather than a panic. The detect callback
// panics on one token; wazero turns a panic in a host function into an error
// from the guest call.
func TestScanSensitiveInfoReturnsGuestError(t *testing.T) {
	detect := func(_ context.Context, tokens []string) []EntityType {
		if slices.Contains(tokens, "boom") {
			panic("detect callback failed")
		}
		return make([]EntityType, len(tokens))
	}
	evaluator, err := newLocalEvaluator(context.Background(), []Rule{
		SensitiveInfo(SensitiveInfoOptions{Mode: ModeLive, Deny: []EntityType{SensitiveInfoEmail}}),
	}, detect)
	if err != nil {
		t.Fatal(err)
	}
	defer evaluator.close(context.Background())

	if _, err := evaluator.scanSensitiveInfo(context.Background(), "boom", nil, []EntityType{SensitiveInfoEmail}, nil, 0); err == nil {
		t.Fatal("scanSensitiveInfo with a failing guest call: err = nil, want an error")
	}
	// Each scan runs on its own instance, so the failure leaves later scans working.
	outcome, err := evaluator.scanSensitiveInfo(context.Background(), "reach me at test@example.com", nil, []EntityType{SensitiveInfoEmail}, nil, 0)
	if err != nil {
		t.Fatalf("scanSensitiveInfo after a failed scan: %v", err)
	}
	if len(outcome.Denied) != 1 {
		t.Fatalf("Denied = %v, want one email", outcome.Denied)
	}
}

func TestLocalEvaluatorSkipsFactoryWhenNoRules(t *testing.T) {
	evaluator, err := newLocalEvaluator(context.Background(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer evaluator.close(context.Background())
	if evaluator.factory != nil {
		t.Fatal("expected factory to stay nil when no rules are configured")
	}
}

func TestLocalEvaluatorSupportsConcurrentWasmEvaluations(t *testing.T) {
	evaluator, err := newLocalEvaluator(context.Background(), []Rule{
		DetectBot(BotOptions{Mode: ModeLive, Deny: []string{"CURL"}}),
		ValidateEmail(EmailOptions{Mode: ModeLive, Deny: []EmailType{EmailTypeInvalid}}),
		Filter(FilterOptions{Mode: ModeLive, Deny: []string{`http.host == "example.com"`}}),
		SensitiveInfo(SensitiveInfoOptions{Mode: ModeLive, Deny: []EntityType{SensitiveInfoEmail}}),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer evaluator.close(context.Background())

	var wg sync.WaitGroup
	errs := make(chan error, 120)
	for range 30 {
		wg.Add(4)
		go func() {
			defer wg.Done()
			decision, err := evaluator.validateEmail(context.Background(), EmailOptions{Mode: ModeLive, Deny: []EmailType{EmailTypeInvalid}}, ProtectDetails{Email: "invalid-email@//example-com"}, ProtectOptions{})
			if err != nil {
				errs <- err
				return
			}
			if !decision.liveDeny() {
				errs <- errExpectedLocalDeny("email")
			}
		}()
		go func() {
			defer wg.Done()
			decision, err := evaluator.detectBot(context.Background(), BotOptions{Mode: ModeLive, Deny: []string{"CURL"}}, ProtectDetails{Headers: map[string]string{"user-agent": "curl/8.7.1"}})
			if err != nil {
				errs <- err
				return
			}
			if !decision.liveDeny() {
				errs <- errExpectedLocalDeny("bot")
			}
		}()
		go func() {
			defer wg.Done()
			decision, err := evaluator.matchFilter(context.Background(), FilterOptions{Mode: ModeLive, Deny: []string{`http.host == "example.com"`}}, ProtectDetails{Host: "example.com"}, ProtectOptions{})
			if err != nil {
				errs <- err
				return
			}
			if !decision.liveDeny() {
				errs <- errExpectedLocalDeny("filter")
			}
		}()
		go func() {
			defer wg.Done()
			decision, err := evaluator.detectSensitiveInfo(
				context.Background(),
				SensitiveInfoOptions{Mode: ModeLive, Deny: []EntityType{SensitiveInfoEmail}},
				ProtectDetails{},
				ProtectOptions{SensitiveInfoValue: "Reach me at customer@example.com please."},
			)
			if err != nil {
				errs <- err
				return
			}
			if !decision.liveDeny() {
				errs <- errExpectedLocalDeny("sensitive_info")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func TestLocalSensitiveInfoDeniesConfiguredEntityType(t *testing.T) {
	evaluator, err := newLocalEvaluator(context.Background(), []Rule{
		SensitiveInfo(SensitiveInfoOptions{Mode: ModeLive, Deny: []EntityType{SensitiveInfoEmail}}),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer evaluator.close(context.Background())

	decision, err := evaluator.detectSensitiveInfo(
		context.Background(),
		SensitiveInfoOptions{Mode: ModeLive, Deny: []EntityType{SensitiveInfoEmail}},
		ProtectDetails{},
		ProtectOptions{SensitiveInfoValue: "Please contact alice@example.com."},
	)
	if err != nil {
		t.Fatal(err)
	}
	if !decision.liveDeny() {
		t.Fatalf("expected sensitive-info deny for email entity, got %#v", decision)
	}
	reason := decision.decision.GetReason().GetSensitiveInfo()
	if reason == nil {
		t.Fatal("expected SensitiveInfoReason on decision")
	}
	if len(reason.GetDenied()) == 0 || reason.GetDenied()[0].GetIdentifiedType() != string(SensitiveInfoEmail) {
		t.Fatalf("expected denied EMAIL entity, got %#v", reason.GetDenied())
	}
}

func TestLocalSensitiveInfoAllowsWhenNoMatch(t *testing.T) {
	evaluator, err := newLocalEvaluator(context.Background(), []Rule{
		SensitiveInfo(SensitiveInfoOptions{Mode: ModeLive, Deny: []EntityType{SensitiveInfoEmail}}),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer evaluator.close(context.Background())

	decision, err := evaluator.detectSensitiveInfo(
		context.Background(),
		SensitiveInfoOptions{Mode: ModeLive, Deny: []EntityType{SensitiveInfoEmail}},
		ProtectDetails{},
		ProtectOptions{SensitiveInfoValue: "Hello world."},
	)
	if err != nil {
		t.Fatal(err)
	}
	if decision != nil {
		t.Fatalf("expected nil decision when no sensitive info matched, got %#v", decision)
	}
}

func TestLocalSensitiveInfoAllowListDeniesUnlistedTypes(t *testing.T) {
	evaluator, err := newLocalEvaluator(context.Background(), []Rule{
		SensitiveInfo(SensitiveInfoOptions{Mode: ModeLive, Allow: []EntityType{SensitiveInfoCreditCardNumber}}),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer evaluator.close(context.Background())

	decision, err := evaluator.detectSensitiveInfo(
		context.Background(),
		SensitiveInfoOptions{Mode: ModeLive, Allow: []EntityType{SensitiveInfoCreditCardNumber}},
		ProtectDetails{},
		ProtectOptions{SensitiveInfoValue: "Reach me at alice@example.com please."},
	)
	if err != nil {
		t.Fatal(err)
	}
	if !decision.liveDeny() {
		t.Fatalf("expected sensitive-info deny when EMAIL is outside the allow list, got %#v", decision)
	}
}

func TestLocalSensitiveInfoSkipsWhenValueEmpty(t *testing.T) {
	evaluator, err := newLocalEvaluator(context.Background(), []Rule{
		SensitiveInfo(SensitiveInfoOptions{Mode: ModeLive, Deny: []EntityType{SensitiveInfoEmail}}),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer evaluator.close(context.Background())

	decision, err := evaluator.detectSensitiveInfo(
		context.Background(),
		SensitiveInfoOptions{Mode: ModeLive, Deny: []EntityType{SensitiveInfoEmail}},
		ProtectDetails{},
		ProtectOptions{},
	)
	if err != nil {
		t.Fatal(err)
	}
	if decision != nil {
		t.Fatalf("expected nil decision when WithSensitiveInfoValue is unset, got %#v", decision)
	}
}

func TestSensitiveInfoDetectCallbackClassifiesCustomTokens(t *testing.T) {
	// The user callback should fire for tokens the bundled analyzer
	// didn't classify. We pick a deliberately uncommon label ("API_KEY")
	// so the analyzer's built-in detectors stay out of the way.
	const customLabel EntityType = "API_KEY"
	const text = "service token sk_test_internal_key_12345 in the request body"

	detect := func(_ context.Context, tokens []string) []EntityType {
		out := make([]EntityType, len(tokens))
		for i, tok := range tokens {
			if strings.HasPrefix(tok, "sk_test_") {
				out[i] = customLabel
			}
		}
		return out
	}
	evaluator, err := newLocalEvaluator(context.Background(), []Rule{
		SensitiveInfo(SensitiveInfoOptions{Mode: ModeLive, Deny: []EntityType{customLabel}}),
	}, detect)
	if err != nil {
		t.Fatal(err)
	}
	defer evaluator.close(context.Background())

	decision, err := evaluator.detectSensitiveInfo(
		context.Background(),
		SensitiveInfoOptions{Mode: ModeLive, Deny: []EntityType{customLabel}},
		ProtectDetails{},
		ProtectOptions{SensitiveInfoValue: text},
	)
	if err != nil {
		t.Fatal(err)
	}
	if !decision.liveDeny() {
		t.Fatalf("expected deny for custom-label match, got %#v", decision)
	}
	denied := decision.decision.GetReason().GetSensitiveInfo().GetDenied()
	if len(denied) == 0 || denied[0].GetIdentifiedType() != string(customLabel) {
		t.Fatalf("expected custom-label denied entity, got %#v", denied)
	}
}

func TestSensitiveInfoDetectCallbackAbsentSkipsCustomDetect(t *testing.T) {
	evaluator, err := newLocalEvaluator(context.Background(), []Rule{
		SensitiveInfo(SensitiveInfoOptions{Mode: ModeLive, Deny: []EntityType{SensitiveInfoEmail}}),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer evaluator.close(context.Background())
	if evaluator.hasCustomDetect() {
		t.Fatal("expected no custom detect when callback unset")
	}
	cfg := sensitiveInfoConfig(nil, []EntityType{SensitiveInfoEmail}, evaluator.hasCustomDetect(), 0)
	if !cfg.SkipCustomDetect {
		t.Fatal("SkipCustomDetect should be true with no callback")
	}
}

func TestSensitiveInfoDetectCallbackPresentRunsCustomDetect(t *testing.T) {
	evaluator, err := newLocalEvaluator(context.Background(), []Rule{
		SensitiveInfo(SensitiveInfoOptions{Mode: ModeLive, Deny: []EntityType{SensitiveInfoEmail}}),
	}, func(context.Context, []string) []EntityType { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer evaluator.close(context.Background())
	if !evaluator.hasCustomDetect() {
		t.Fatal("expected custom detect to be reported when callback set")
	}
	cfg := sensitiveInfoConfig(nil, nil, evaluator.hasCustomDetect(), 0)
	if cfg.SkipCustomDetect {
		t.Fatal("SkipCustomDetect should be false when callback is configured")
	}
}

func TestSensitiveInfoConfigContextWindowSize(t *testing.T) {
	cfg := sensitiveInfoConfig(nil, nil, false, 3)
	if cfg.ContextWindowSize == nil || *cfg.ContextWindowSize != 3 {
		t.Fatalf("window = %v, want 3", cfg.ContextWindowSize)
	}
	cfg = sensitiveInfoConfig(nil, nil, false, 0)
	if cfg.ContextWindowSize == nil || *cfg.ContextWindowSize != 1 {
		t.Fatalf("default window = %v, want 1", cfg.ContextWindowSize)
	}
	cfg = sensitiveInfoConfig(nil, nil, false, -1)
	if cfg.ContextWindowSize == nil || *cfg.ContextWindowSize != 1 {
		t.Fatalf("negative window = %v, want 1", cfg.ContextWindowSize)
	}
}

func TestSensitiveInfoContextWindowSizePassedToDetect(t *testing.T) {
	var seen []int
	detect := func(_ context.Context, tokens []string) []EntityType {
		seen = append(seen, len(tokens))
		return make([]EntityType, len(tokens))
	}
	evaluator, err := newLocalEvaluator(context.Background(), []Rule{
		SensitiveInfo(SensitiveInfoOptions{Mode: ModeLive, ContextWindowSize: 3}),
	}, detect)
	if err != nil {
		t.Fatal(err)
	}
	defer evaluator.close(context.Background())

	_, err = evaluator.detectSensitiveInfo(
		context.Background(),
		SensitiveInfoOptions{Mode: ModeLive, ContextWindowSize: 3, Deny: []EntityType{"API_KEY"}},
		ProtectDetails{},
		ProtectOptions{SensitiveInfoValue: "alpha beta gamma delta epsilon"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(seen, 3) {
		t.Fatalf("expected a 3-token detect window, got lengths %v", seen)
	}
}

func TestLocalDryRunDecisionDoesNotShortCircuit(t *testing.T) {
	reason := localDeny("local_test", ModeDryRun, 60, nil)
	if reason.liveDeny() {
		t.Fatal("dry-run local decision must not short-circuit")
	}
	if got := reason.decision.GetRuleResults()[0].GetState(); got.String() != "RULE_STATE_DRY_RUN" {
		t.Fatalf("state = %s", got)
	}
}

func errExpectedLocalDeny(kind string) error {
	return fmt.Errorf("expected local %s deny", kind)
}

func TestCleanMapAnyDropsEmptyStringsAndMaps(t *testing.T) {
	out := cleanMapAny(map[string]any{
		"ip":    "1.2.3.4",
		"host":  "",
		"extra": map[string]string{},
		"kept":  map[string]string{"a": "b"},
	})
	if _, ok := out["host"]; ok {
		t.Error("empty string not dropped")
	}
	if _, ok := out["extra"]; ok {
		t.Error("empty map not dropped")
	}
	if out["ip"] != "1.2.3.4" || out["kept"] == nil {
		t.Errorf("expected entries kept, got %#v", out)
	}
}

func TestSensitiveInfoEntityWireRoundtrip(t *testing.T) {
	cases := []struct {
		in   EntityType
		want jsreq.SensitiveInfoEntity
	}{
		{SensitiveInfoEmail, jsreq.SensitiveInfoEntityEmail{}},
		{SensitiveInfoPhoneNumber, jsreq.SensitiveInfoEntityPhoneNumber{}},
		{SensitiveInfoIPAddress, jsreq.SensitiveInfoEntityIpAddress{}},
		{SensitiveInfoCreditCardNumber, jsreq.SensitiveInfoEntityCreditCardNumber{}},
		{EntityType("MY_LABEL"), jsreq.SensitiveInfoEntityCustom{Value: "MY_LABEL"}},
	}
	for _, c := range cases {
		got := sensitiveInfoEntityWire(c.in)
		if got != c.want {
			t.Errorf("sensitiveInfoEntityWire(%q) = %#v, want %#v", c.in, got, c.want)
		}
		if back := identifiedEntityType(got); back != string(c.in) {
			t.Errorf("identifiedEntityType(%#v) = %q, want %q", got, back, c.in)
		}
	}
}

// Protect computes a fingerprint on every call, inside a wasm call that the
// context deadline cannot interrupt. Duplicate detection in the request parser
// must stay subquadratic in the number of cookies and headers, or a large
// Cookie header alone runs Protect past its deadline and it fails open.
func TestLocalFingerprintScalesWithCookieAndHeaderCount(t *testing.T) {
	ctx := context.Background()
	evaluator, err := newLocalEvaluator(ctx, []Rule{Shield(ShieldOptions{})}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer evaluator.close(ctx)

	const n = 16000
	cookies := make([]string, n)
	headers := make(map[string]string, n+1)
	headers["user-agent"] = "go-test"
	for i := range n {
		cookies[i] = fmt.Sprintf("c%d=1", i)
		headers[fmt.Sprintf("x-h%d", i)] = "1"
	}
	details := ProtectDetails{
		IP:       "203.0.113.10",
		Method:   "GET",
		Protocol: "HTTP/1.1",
		Host:     "example.com",
		Path:     "/",
		Headers:  headers,
		Cookies:  strings.Join(cookies, "; "),
	}

	start := time.Now()
	fingerprint, err := evaluator.fingerprint(ctx, details, []string{"ip.src"})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if fingerprint == "" {
		t.Fatal("fingerprint is empty")
	}
	if elapsed > time.Second {
		t.Fatalf("fingerprint of %d cookies and %d headers took %v, want under 1s", n, n, elapsed)
	}
}

// TestScanSensitiveInfoInvalidUTF8 covers text that is not valid UTF-8, which
// the guest refuses: the scan transcodes the invalid bytes and reports offsets
// into the caller's original text.
func TestScanSensitiveInfoInvalidUTF8(t *testing.T) {
	evaluator, err := newLocalEvaluator(context.Background(), []Rule{
		SensitiveInfo(SensitiveInfoOptions{Mode: ModeLive, Deny: []EntityType{SensitiveInfoEmail}}),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer evaluator.close(context.Background())

	tests := []struct {
		name string
		text string
		want []string
	}{
		{"invalid byte after the entity", "reach me at alice@example.com \xff", []string{"alice@example.com"}},
		{"invalid byte before the entity", "\xffreach me at alice@example.com", []string{"alice@example.com"}},
		{"valid multi-byte runes beside an invalid byte", "é\xff日本 alice@example.com", []string{"alice@example.com"}},
		{"entities on both sides of invalid bytes", "bob@example.com \xfe\xff\x80 é alice@example.com", []string{"bob@example.com", "alice@example.com"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			outcome, err := evaluator.scanSensitiveInfo(context.Background(), tt.text, nil, []EntityType{SensitiveInfoEmail}, nil, 0)
			if err != nil {
				t.Fatalf("scanSensitiveInfo: %v", err)
			}
			got := make([]string, 0, len(outcome.Denied))
			for _, e := range outcome.Denied {
				if e.Start > e.End || int(e.End) > len(tt.text) {
					t.Fatalf("entity span [%d, %d) is outside the %d-byte text", e.Start, e.End, len(tt.text))
				}
				got = append(got, tt.text[e.Start:e.End])
			}
			if !slices.Equal(got, tt.want) {
				t.Fatalf("denied entities sliced from the original text = %q, want %q", got, tt.want)
			}
		})
	}
}

// Only the bytes that are not valid UTF-8 are transcoded: valid runes reach
// the guest unchanged, and the guest sees exactly as many characters as
// utf8.RuneCountInString counts, which is what the scan limit counts.
func TestTranscodeInvalidBytes(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"plain ascii", "plain ascii"},
		{"café 😀", "café 😀"},
		{"\xff", "ÿ"},
		{"café\xff😀\x80é", "caféÿ😀\u0080é"},
		{"\xe2\x82", "â\u0082"}, // a truncated three-byte sequence
		{"\xef\xbf\xbd", "�"},   // a valid encoding of U+FFFD stays
	}
	for _, tt := range tests {
		got := transcodeInvalidBytes(tt.in)
		if got != tt.want {
			t.Errorf("transcodeInvalidBytes(%q) = %q, want %q", tt.in, got, tt.want)
		}
		if !utf8.ValidString(got) {
			t.Errorf("transcodeInvalidBytes(%q) = %q is not valid UTF-8", tt.in, got)
		}
		if g, w := utf8.RuneCountInString(got), utf8.RuneCountInString(tt.in); g != w {
			t.Errorf("transcodeInvalidBytes(%q) has %d runes, want %d", tt.in, g, w)
		}
	}
}

// A custom detect callback sees valid non-ASCII tokens as the caller wrote
// them when other bytes in the text are not valid UTF-8, and the entity it
// flags is reported at its byte span in the original text.
func TestScanSensitiveInfoMixedEncodingCustomToken(t *testing.T) {
	const label EntityType = "DRINK"
	var seen []string
	detect := func(_ context.Context, tokens []string) []EntityType {
		out := make([]EntityType, len(tokens))
		for i, tok := range tokens {
			seen = append(seen, tok)
			if tok == "café" {
				out[i] = label
			}
		}
		return out
	}
	evaluator, err := newLocalEvaluator(context.Background(), []Rule{
		SensitiveInfo(SensitiveInfoOptions{Mode: ModeLive, Deny: []EntityType{label}}),
	}, detect)
	if err != nil {
		t.Fatal(err)
	}
	defer evaluator.close(context.Background())

	text := "\xff order a café \xfe now"
	outcome, err := evaluator.scanSensitiveInfo(context.Background(), text, nil, []EntityType{label}, nil, 0)
	if err != nil {
		t.Fatalf("scanSensitiveInfo: %v", err)
	}
	if len(outcome.Denied) != 1 {
		t.Fatalf("denied = %#v, want one entity; tokens seen = %q", outcome.Denied, seen)
	}
	e := outcome.Denied[0]
	if got := text[e.Start:e.End]; got != "café" || e.IdentifiedType != label {
		t.Fatalf("denied %s at %q, want %s at \"café\"", e.IdentifiedType, got, label)
	}
}

// Only sensitive-info scans run on the cancellable factory: a done context
// stops a scan, while the fingerprint every Protect computes runs to
// completion without the per-loop cancellation checks.
func TestLocalEvaluatorCancelsOnlySensitiveInfoScans(t *testing.T) {
	evaluator, err := newLocalEvaluator(context.Background(), []Rule{
		SensitiveInfo(SensitiveInfoOptions{Mode: ModeLive, Deny: []EntityType{SensitiveInfoEmail}}),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer evaluator.close(context.Background())

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := evaluator.scanSensitiveInfo(ctx, "reach me at test@example.com", nil, []EntityType{SensitiveInfoEmail}, nil, 0); err == nil {
		t.Fatal("scanSensitiveInfo with a done context: err = nil, want an error")
	}
	fingerprint, err := evaluator.fingerprint(ctx, ProtectDetails{IP: "203.0.113.10", Method: "GET", Host: "example.com", Path: "/"}, []string{"ip.src"})
	if err != nil {
		t.Fatalf("fingerprint with a done context: %v", err)
	}
	if fingerprint == "" {
		t.Fatal("fingerprint is empty")
	}
}

// The scan factory is compiled at construction only when a SensitiveInfo rule
// scans with the guest, so a client without one doesn't compile the guest
// twice.
func TestLocalEvaluatorWarmsScanFactoryForSensitiveInfoRules(t *testing.T) {
	for name, tc := range map[string]struct {
		rule     Rule
		wantScan bool
	}{
		"sensitive info": {SensitiveInfo(SensitiveInfoOptions{Mode: ModeLive, Deny: []EntityType{SensitiveInfoEmail}}), true},
		// A backend scans the text itself, so the guest never does.
		"sensitive info with a backend": {SensitiveInfo(SensitiveInfoOptions{Mode: ModeLive, Deny: []EntityType{SensitiveInfoEmail}, Backend: &mockBackend{}}), false},
		"bot detection":                 {DetectBot(BotOptions{Mode: ModeLive, Deny: []string{"CURL"}}), false},
	} {
		t.Run(name, func(t *testing.T) {
			evaluator, err := newLocalEvaluator(context.Background(), []Rule{tc.rule}, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer evaluator.close(context.Background())
			if evaluator.factory == nil {
				t.Fatal("expected the request-rule factory to be warmed")
			}
			if got := evaluator.scanFactory != nil; got != tc.wantScan {
				t.Fatalf("scan factory warmed = %v, want %v", got, tc.wantScan)
			}
		})
	}
}
