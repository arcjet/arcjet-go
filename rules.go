package arcjet

import (
	"context"
	"fmt"
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Rule is a request protection rule evaluated by Client.Protect.
type Rule interface {
	requestRule() (map[string]any, error)
	evaluateLocal(context.Context, ProtectDetails, ProtectOptions, *localEvaluator) (*localDecision, error)
	localKind() localKind
	// ruleID returns a stable cache-key namespace derived from the rule's
	// type and configuration. Mirrors arcjet-js: each rule's hash changes
	// whenever its config changes, so cache entries for stale rules are
	// effectively invalidated without touching unrelated entries.
	ruleID() string
	// ruleCharacteristics returns the characteristics this rule uses to
	// derive its cache fingerprint, or nil to fall back to the client-level
	// characteristics. Only rate-limit rules override this: arcjet-js
	// recomputes the fingerprint from each rate-limit rule's own
	// characteristics (so a limit keyed on userId caches per user), while
	// every other rule uses the single global fingerprint.
	ruleCharacteristics() []string
	// evalPriority is the local-evaluation order, matching arcjet-js's
	// sortRule table. Lower runs first; the first live DENY short-circuits.
	evalPriority() int
}

// evalPriority values match arcjet-js's sortRule table. Sensitive-info-first
// is a privacy property: it denies before another rule's path forwards a
// payload. The first live DENY short-circuits, so this order decides which
// rule's reason, TTL, and Report payload the caller sees.
const (
	evalPrioritySensitiveInfo   = 1
	evalPriorityFilter          = 2
	evalPriorityShield          = 3
	evalPriorityRateLimit       = 4
	evalPriorityBot             = 5
	evalPriorityEmail           = 6
	evalPriorityPromptInjection = 7
	evalPriorityUnknown         = 99
)

type ruleFunc struct {
	build func() (map[string]any, error)
	local func(context.Context, ProtectDetails, ProtectOptions, *localEvaluator) (*localDecision, error)
	kind  localKind
	// scansWithGuest marks a SensitiveInfo rule without a backend, which
	// scans text with the bundled guest; see ruleScansWithGuest.
	scansWithGuest  bool
	id              string
	characteristics []string
	priority        int
}

func (f ruleFunc) requestRule() (map[string]any, error) {
	return f.build()
}

func (f ruleFunc) evaluateLocal(ctx context.Context, details ProtectDetails, opts ProtectOptions, evaluator *localEvaluator) (*localDecision, error) {
	if f.local == nil {
		return nil, nil
	}
	return f.local(ctx, details, opts, evaluator)
}

func (f ruleFunc) localKind() localKind {
	return f.kind
}

// ruleScansWithGuest reports whether rule scans text with the bundled guest,
// so the client compiles the cancellable scan factory at construction.
func ruleScansWithGuest(rule Rule) bool {
	f, ok := rule.(ruleFunc)
	return ok && f.scansWithGuest
}

func (f ruleFunc) ruleID() string {
	return f.id
}

func (f ruleFunc) ruleCharacteristics() []string {
	return f.characteristics
}

func (f ruleFunc) evalPriority() int {
	if f.priority == 0 {
		return evalPriorityUnknown
	}
	return f.priority
}

// sortRulesByPriority returns a stable copy of rules ordered by the JS
// evaluation table. Same-priority rules keep their declaration order.
func sortRulesByPriority(rules []Rule) []Rule {
	out := append([]Rule(nil), rules...)
	slices.SortStableFunc(out, func(a, b Rule) int {
		return ruleEvalPriority(a) - ruleEvalPriority(b)
	})
	return out
}

func ruleEvalPriority(r Rule) int {
	if r == nil {
		return evalPriorityUnknown
	}
	return r.evalPriority()
}

// TokenBucketOptions configures a token bucket rate limit rule.
type TokenBucketOptions struct {
	// Mode controls whether the rule enforces denials or only reports them.
	Mode Mode
	// Characteristics are rate-limit keys such as "userId".
	Characteristics []string
	// RefillRate is the number of tokens added per interval.
	RefillRate int
	// Interval is the token refill interval.
	Interval time.Duration
	// Capacity is the maximum bucket size.
	Capacity int
}

// TokenBucket creates a token bucket rate limit rule.
//
// Token buckets are useful for AI token budgets because callers can pass the
// consumed token count with WithRequested.
func TokenBucket(opts TokenBucketOptions) Rule {
	return ruleFunc{
		build: func() (map[string]any, error) {
			if err := validateMode(opts.Mode); err != nil {
				return nil, err
			}
			if opts.RefillRate <= 0 || opts.Interval <= 0 || opts.Capacity <= 0 {
				return nil, fmt.Errorf("arcjet: token bucket requires positive refill rate, interval, and capacity: %w", ErrInvalidRateLimit)
			}
			return map[string]any{"rateLimit": cleanMap(map[string]any{
				"mode":            requestMode(opts.Mode),
				"characteristics": opts.Characteristics,
				"algorithm":       "RATE_LIMIT_ALGORITHM_TOKEN_BUCKET",
				"refillRate":      safeUint32(opts.RefillRate),
				"interval":        seconds(opts.Interval),
				"capacity":        safeUint32(opts.Capacity),
			})}, nil
		},
		id: hashKey(
			"token_bucket", "1",
			string(opts.Mode),
			joinSortedRuleParts(opts.Characteristics),
			strconv.Itoa(opts.RefillRate),
			opts.Interval.String(),
			strconv.Itoa(opts.Capacity),
		),
		characteristics: opts.Characteristics,
		priority:        evalPriorityRateLimit,
	}
}

// FixedWindowOptions configures a fixed window rate limit rule.
type FixedWindowOptions struct {
	// Mode controls whether the rule enforces denials or only reports them.
	Mode Mode
	// Characteristics are rate-limit keys such as "userId".
	Characteristics []string
	// Window is the fixed window duration.
	Window time.Duration
	// MaxRequests is the maximum number of requests per window.
	MaxRequests int
}

// FixedWindow creates a fixed window rate limit rule.
func FixedWindow(opts FixedWindowOptions) Rule {
	return ruleFunc{
		build: func() (map[string]any, error) {
			if err := validateMode(opts.Mode); err != nil {
				return nil, err
			}
			if opts.Window <= 0 || opts.MaxRequests <= 0 {
				return nil, fmt.Errorf("arcjet: fixed window requires positive window and max requests: %w", ErrInvalidRateLimit)
			}
			return map[string]any{"rateLimit": cleanMap(map[string]any{
				"mode":            requestMode(opts.Mode),
				"characteristics": opts.Characteristics,
				"algorithm":       "RATE_LIMIT_ALGORITHM_FIXED_WINDOW",
				"windowInSeconds": seconds(opts.Window),
				"max":             safeUint32(opts.MaxRequests),
			})}, nil
		},
		id: hashKey(
			"fixed_window", "1",
			string(opts.Mode),
			joinSortedRuleParts(opts.Characteristics),
			opts.Window.String(),
			strconv.Itoa(opts.MaxRequests),
		),
		characteristics: opts.Characteristics,
		priority:        evalPriorityRateLimit,
	}
}

// SlidingWindowOptions configures a sliding window rate limit rule.
type SlidingWindowOptions struct {
	// Mode controls whether the rule enforces denials or only reports them.
	Mode Mode
	// Characteristics are rate-limit keys such as "userId".
	Characteristics []string
	// Interval is the sliding window interval.
	Interval time.Duration
	// MaxRequests is the maximum number of requests per interval.
	MaxRequests int
}

// SlidingWindow creates a sliding window rate limit rule.
func SlidingWindow(opts SlidingWindowOptions) Rule {
	return ruleFunc{
		build: func() (map[string]any, error) {
			if err := validateMode(opts.Mode); err != nil {
				return nil, err
			}
			if opts.Interval <= 0 || opts.MaxRequests <= 0 {
				return nil, fmt.Errorf("arcjet: sliding window requires positive interval and max requests: %w", ErrInvalidRateLimit)
			}
			return map[string]any{"rateLimit": cleanMap(map[string]any{
				"mode":            requestMode(opts.Mode),
				"characteristics": opts.Characteristics,
				"algorithm":       "RATE_LIMIT_ALGORITHM_SLIDING_WINDOW",
				"interval":        seconds(opts.Interval),
				"max":             safeUint32(opts.MaxRequests),
			})}, nil
		},
		id: hashKey(
			"sliding_window", "1",
			string(opts.Mode),
			joinSortedRuleParts(opts.Characteristics),
			opts.Interval.String(),
			strconv.Itoa(opts.MaxRequests),
		),
		characteristics: opts.Characteristics,
		priority:        evalPriorityRateLimit,
	}
}

// ShieldOptions configures Arcjet Shield.
type ShieldOptions struct {
	// Mode controls whether the rule enforces denials or only reports them.
	Mode Mode
	// Characteristics are optional keys associated with Shield evaluation.
	Characteristics []string
}

// Shield creates a rule that protects against common web attacks.
func Shield(opts ShieldOptions) Rule {
	return ruleFunc{
		build: func() (map[string]any, error) {
			if err := validateMode(opts.Mode); err != nil {
				return nil, err
			}
			return map[string]any{"shield": cleanMap(map[string]any{
				"mode":            requestMode(opts.Mode),
				"characteristics": opts.Characteristics,
			})}, nil
		},
		id: hashKey(
			"shield", "1",
			string(opts.Mode),
			joinSortedRuleParts(opts.Characteristics),
		),
		priority: evalPriorityShield,
	}
}

// BotOptions configures bot detection.
//
// Allow and Deny are mutually exclusive. An empty Allow list blocks all detected
// bots. Known signed bots use their catalog identifiers (for example,
// "CHATGPT_AGENT"). Custom signing bots use
// "SIGNED_BOT:https://bot.example.com/.well-known/http-message-signatures-directory".
// Arcjet Cloud verifies signatures for these bots.
type BotOptions struct {
	// Mode controls whether the rule enforces denials or only reports them.
	Mode Mode
	// Allow lists allowed bot categories or identifiers.
	Allow []string
	// Deny lists denied bot categories or identifiers.
	Deny []string
}

// DetectBot creates a bot detection rule.
func DetectBot(opts BotOptions) Rule {
	return ruleFunc{
		build: func() (map[string]any, error) {
			if err := validateBotOptions(opts); err != nil {
				return nil, err
			}
			return map[string]any{"botV2": cleanMap(map[string]any{
				"mode":  requestMode(opts.Mode),
				"allow": opts.Allow,
				"deny":  opts.Deny,
			})}, nil
		},
		local: func(ctx context.Context, details ProtectDetails, _ ProtectOptions, evaluator *localEvaluator) (*localDecision, error) {
			if err := validateBotOptions(opts); err != nil {
				return nil, err
			}
			return evaluator.detectBot(ctx, opts, details)
		},
		kind: localKindBot,
		id: hashKey(
			"bot", "1",
			string(opts.Mode),
			joinSortedRuleParts(opts.Allow),
			joinSortedRuleParts(opts.Deny),
		),
		priority: evalPriorityBot,
	}
}

// EmailOptions configures email validation.
type EmailOptions struct {
	// Mode controls whether the rule enforces denials or only reports them.
	Mode Mode
	// Allow lists allowed email types.
	Allow []EmailType
	// Deny lists denied email types.
	Deny []EmailType
	// RequireTopLevelDomain requires a top-level domain in the address when true.
	RequireTopLevelDomain *bool
	// AllowDomainLiteral allows domain literals such as user@[192.0.2.1] when true.
	AllowDomainLiteral *bool
}

// ValidateEmail creates an email validation rule.
func ValidateEmail(opts EmailOptions) Rule {
	return ruleFunc{
		build: func() (map[string]any, error) {
			if err := validateEmailOptions(opts); err != nil {
				return nil, err
			}
			return map[string]any{"email": cleanMap(map[string]any{
				"mode":                  requestMode(opts.Mode),
				"allow":                 emailEnums(opts.Allow),
				"deny":                  emailEnums(opts.Deny),
				"requireTopLevelDomain": opts.RequireTopLevelDomain,
				"allowDomainLiteral":    opts.AllowDomainLiteral,
			})}, nil
		},
		local: func(ctx context.Context, details ProtectDetails, options ProtectOptions, evaluator *localEvaluator) (*localDecision, error) {
			if err := validateEmailOptions(opts); err != nil {
				return nil, err
			}
			return evaluator.validateEmail(ctx, opts, details, options)
		},
		kind: localKindEmail,
		id: hashKey(
			"email", "1",
			string(opts.Mode),
			joinSortedRuleParts(opts.Allow),
			joinSortedRuleParts(opts.Deny),
			boolPtrPart(opts.RequireTopLevelDomain),
			boolPtrPart(opts.AllowDomainLiteral),
		),
		priority: evalPriorityEmail,
	}
}

// SensitiveInfoOptions configures request sensitive information detection.
//
// Allow and Deny are mutually exclusive. Pass text for each request with
// WithSensitiveInfoValue.
type SensitiveInfoOptions struct {
	// Mode controls whether the rule enforces denials or only reports them.
	Mode Mode
	// Allow lists entity types allowed in scanned text.
	//
	// A name in Allow or Deny that is not built in but looks like a built-in
	// type is rejected, even with Detect or a backend that declares it: equal
	// to one with case and punctuation ignored or, at five or more letters and
	// digits, a prefix of one or one edit away ("EMAILS", "credit-card",
	// "STREET"). Rename an intentional lookalike in both this list and the
	// detector or backend that reports it.
	Allow []EntityType
	// Deny lists entity types denied in scanned text. Names are checked as for
	// Allow.
	Deny []EntityType
	// Backend is the detection engine for this rule. Set it to a backend from
	// github.com/arcjet/arcjet-go/sensitiveinfo/rampart (created once with
	// rampart.New and shared), the recommended configuration; it detects
	// every entity type the SDK defines. Without a backend, only
	// [SensitiveInfoEmail], [SensitiveInfoPhoneNumber], [SensitiveInfoIPAddress],
	// and [SensitiveInfoCreditCardNumber] are detected.
	//
	// When the backend declares a scan limit ([SensitiveInfoBackendLimiter]),
	// or without a backend, where the limit is
	// [BundledSensitiveInfoMaxInputChars], a value with more characters than
	// the limit is denied without being scanned. The rule result has conclusion DENY and an error reason that
	// gives the character count and the limit, so [Decision.IsDenied] and
	// [Decision.IsErrored] both report true and Reason.IsSensitiveInfo
	// reports false. In DRY_RUN mode the rule logs a warning and doesn't deny.
	Backend SensitiveInfoBackend
	// ContextWindowSize is the number of adjacent tokens passed to a custom
	// [SensitiveInfoDetect] callback at a time. Defaults to 1 when zero or
	// negative, matching [github.com/arcjet/arcjet-go/redact.Options] and the
	// JavaScript / Python SDKs.
	ContextWindowSize int
}

// SensitiveInfo creates a sensitive information detection rule. The text
// to scan comes from [WithSensitiveInfoValue] on each Protect call.
//
// Set [SensitiveInfoOptions.Backend] to the on-device Rampart backend
// (github.com/arcjet/arcjet-go/sensitiveinfo/rampart). Detection runs
// in-process – the text never leaves the SDK.
//
// A scan that the Protect call's context stops before it finishes is denied,
// with an error reason naming the context error, rather than skipped: the
// text never reaches Arcjet, so a skipped rule would let it through
// unchecked. In DRY_RUN mode the rule logs a warning and doesn't deny.
func SensitiveInfo(opts SensitiveInfoOptions) Rule {
	return ruleFunc{
		build: func() (map[string]any, error) {
			if err := validateSensitiveInfoOptions(opts); err != nil {
				return nil, err
			}
			return map[string]any{"sensitiveInfo": cleanMap(map[string]any{
				"mode":  requestMode(opts.Mode),
				"allow": stringSlice(opts.Allow),
				"deny":  stringSlice(opts.Deny),
			})}, nil
		},
		local: func(ctx context.Context, details ProtectDetails, options ProtectOptions, evaluator *localEvaluator) (*localDecision, error) {
			if err := validateSensitiveInfoOptions(opts); err != nil {
				return nil, err
			}
			if err := validateSensitiveInfoEntities(opts.Allow, opts.Deny, opts.Backend, evaluator.hasCustomDetect()); err != nil {
				return nil, &sensitiveInfoScanError{mode: opts.Mode, err: err}
			}
			decision, err := evaluator.detectSensitiveInfo(ctx, opts, details, options)
			if err != nil {
				return nil, &sensitiveInfoScanError{mode: opts.Mode, err: err}
			}
			return decision, nil
		},
		kind:           localKindSensitiveInfo,
		scansWithGuest: opts.Backend == nil,
		id: hashKey(
			"sensitive_info", "1",
			string(opts.Mode),
			joinSortedRuleParts(opts.Allow),
			joinSortedRuleParts(opts.Deny),
			strconv.Itoa(contextWindowSize(opts.ContextWindowSize)),
		),
		priority: evalPrioritySensitiveInfo,
	}
}

func validateSensitiveInfoOptions(opts SensitiveInfoOptions) error {
	if err := validateMode(opts.Mode); err != nil {
		return err
	}
	if len(opts.Allow) > 0 && len(opts.Deny) > 0 {
		return fmt.Errorf("arcjet: sensitive info: %w", ErrAllowDenyConflict)
	}
	return validateSensitiveInfoLookalikes(opts.Allow, opts.Deny)
}

// PromptInjectionOptions configures prompt injection detection.
//
// Arcjet no longer exposes a prompt injection threshold; use Mode to enforce or
// dry-run the rule.
type PromptInjectionOptions struct {
	// Mode controls whether the rule enforces denials or only reports them.
	Mode Mode
}

// DetectPromptInjection creates a prompt injection detection rule.
func DetectPromptInjection(opts PromptInjectionOptions) Rule {
	return ruleFunc{
		build: func() (map[string]any, error) {
			if err := validateMode(opts.Mode); err != nil {
				return nil, err
			}
			return map[string]any{"promptInjectionDetection": map[string]any{
				"mode": requestMode(opts.Mode),
			}}, nil
		},
		id:       hashKey("prompt_injection", "1", string(opts.Mode)),
		kind:     localKindPromptInjection,
		priority: evalPriorityPromptInjection,
	}
}

// FilterOptions configures request filters.
//
// Allow and Deny expressions are mutually exclusive.
type FilterOptions struct {
	// Mode controls whether the rule enforces denials or only reports them.
	Mode Mode
	// Allow expressions allow matching requests and deny non-matching requests.
	Allow []string
	// Deny expressions deny matching requests.
	Deny []string
}

// Filter creates a request filter rule.
//
// Local filter values passed with WithFilterLocal are available to expressions
// as local["name"].
func Filter(opts FilterOptions) Rule {
	return ruleFunc{
		build: func() (map[string]any, error) {
			if err := validateFilterOptions(opts); err != nil {
				return nil, err
			}
			return map[string]any{"filter": cleanMap(map[string]any{
				"mode":  requestMode(opts.Mode),
				"allow": opts.Allow,
				"deny":  opts.Deny,
			})}, nil
		},
		local: func(ctx context.Context, details ProtectDetails, options ProtectOptions, evaluator *localEvaluator) (*localDecision, error) {
			if err := validateFilterOptions(opts); err != nil {
				return nil, err
			}
			return evaluator.matchFilter(ctx, opts, details, options)
		},
		kind: localKindFilter,
		id: hashKey(
			"filter", "1",
			string(opts.Mode),
			joinSortedRuleParts(opts.Allow),
			joinSortedRuleParts(opts.Deny),
		),
		priority: evalPriorityFilter,
	}
}

// ProtectSignupOptions configures the ProtectSignup composite rule.
type ProtectSignupOptions struct {
	// RateLimit configures the sliding-window rate limit applied to the signup
	// form, typically keyed on the source IP.
	RateLimit SlidingWindowOptions
	// Bots configures bot detection for the signup form.
	Bots BotOptions
	// Email configures validation of the submitted email address.
	Email EmailOptions
}

// ProtectSignup bundles the rules commonly used to protect a signup form: a
// sliding-window rate limit, bot detection, and email validation. It is sugar
// over SlidingWindow, DetectBot, and ValidateEmail; the returned rules can be
// passed directly to Client.Protect alongside any others. Mirrors
// protectSignup in arcjet-js.
func ProtectSignup(opts ProtectSignupOptions) []Rule {
	return []Rule{
		SlidingWindow(opts.RateLimit),
		DetectBot(opts.Bots),
		ValidateEmail(opts.Email),
	}
}

func validateBotOptions(opts BotOptions) error {
	if err := validateMode(opts.Mode); err != nil {
		return err
	}
	if len(opts.Allow) > 0 && len(opts.Deny) > 0 {
		return fmt.Errorf("arcjet: bot rule: %w", ErrAllowDenyConflict)
	}
	for _, entities := range [][]string{opts.Allow, opts.Deny} {
		for _, entity := range entities {
			// The bare name has no directory to verify against and is invalid.
			if entity == "SIGNED_BOT" || strings.HasPrefix(entity, "SIGNED_BOT:") {
				if !validSignedBotDirectory(strings.TrimPrefix(entity, "SIGNED_BOT:")) {
					return fmt.Errorf("arcjet: bot rule: invalid signed bot directory %q", entity)
				}
			}
		}
	}
	return nil
}

// validSignedBotDirectory checks URL syntax only. Arcjet Cloud applies the
// directory fetch safety policy before looking up keys.
func validSignedBotDirectory(directory string) bool {
	u, err := url.Parse(directory)
	return err == nil && strings.EqualFold(u.Scheme, "https") && u.Host != "" &&
		u.Opaque == "" && u.EscapedPath() == "/.well-known/http-message-signatures-directory" &&
		u.RawQuery == "" && u.Fragment == ""
}

func validateEmailOptions(opts EmailOptions) error {
	if err := validateMode(opts.Mode); err != nil {
		return err
	}
	if len(opts.Allow) > 0 && len(opts.Deny) > 0 {
		return fmt.Errorf("arcjet: email rule: %w", ErrAllowDenyConflict)
	}
	return nil
}

func validateFilterOptions(opts FilterOptions) error {
	if err := validateMode(opts.Mode); err != nil {
		return err
	}
	if len(opts.Allow) > 0 && len(opts.Deny) > 0 {
		return fmt.Errorf("arcjet: filter rule: %w", ErrAllowDenyConflict)
	}
	return nil
}

// contextWindowSize returns n, or 1 when n is zero or negative — the same
// default as redact.Options and the JavaScript / Python SDKs.
func contextWindowSize(n int) int {
	if n <= 0 {
		return 1
	}
	return n
}

func seconds(d time.Duration) uint32 {
	if d < time.Second {
		return 1
	}
	return safeUint32(int(d.Round(time.Second) / time.Second))
}

// safeUint32 converts a non-negative int to uint32, clamping at MaxUint32.
// Negative values become 0. Used at boundaries that must produce a uint32
// from user-validated (already > 0) configuration or computed time deltas.
func safeUint32(n int) uint32 {
	switch {
	case n < 0:
		return 0
	case n > math.MaxUint32:
		return math.MaxUint32
	default:
		return uint32(n)
	}
}

// safeUint64FromInt64 converts a non-negative int64 to uint64. Negative values
// (e.g. from a backwards monotonic delta) become 0.
func safeUint64FromInt64(n int64) uint64 {
	if n < 0 {
		return 0
	}
	return uint64(n)
}

func cleanMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		switch t := v.(type) {
		case nil:
			continue
		case []string:
			if len(t) == 0 {
				continue
			}
		case *bool:
			if t == nil {
				continue
			}
			out[k] = *t
			continue
		}
		out[k] = v
	}
	return out
}

// joinSortedRuleParts canonicalises a typed string slice for ruleID
// hashing. Sort makes the result order-independent (so {"a","b"} and
// {"b","a"} hash the same); join with a comma keeps the result a single
// string field within the larger hashKey composition.
func joinSortedRuleParts[T ~string](values []T) string {
	if len(values) == 0 {
		return ""
	}
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = string(v)
	}
	slices.Sort(out)
	return strings.Join(out, ",")
}

// boolPtrPart renders a *bool as "true", "false", or "" (unset). Using
// three distinct strings keeps unset distinguishable from explicit false
// in the rule's hash.
func boolPtrPart(b *bool) string {
	if b == nil {
		return ""
	}
	if *b {
		return "true"
	}
	return "false"
}

func emailEnums(values []EmailType) []string {
	if len(values) == 0 {
		return nil
	}
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = "EMAIL_TYPE_" + string(v)
	}
	return out
}
