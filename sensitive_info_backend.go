package arcjet

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"unicode/utf8"

	"github.com/arcjet/arcjet-go/internal/entityname"
)

// SensitiveInfoBackend is the engine for sensitive-information detection. Pass
// one to a [SensitiveInfo] rule (via [SensitiveInfoOptions.Backend]) or a Guard
// sensitive-info rule (via [GuardSensitiveInfoOptions.Backend]).
//
// A backend runs entirely in-process: the scanned text is never sent to the
// Arcjet service. The recommended implementation is the module
// github.com/arcjet/arcjet-go/sensitiveinfo/rampart, an on-device NER model
// that detects every entity type the SDK defines.
//
// Implementations must be safe for concurrent use; a single backend is shared
// across every request the rule evaluates.
type SensitiveInfoBackend interface {
	// Detect scans value and buckets every entity it finds into Allowed or
	// Denied according to entities. It must not send value anywhere off-process.
	Detect(
		ctx context.Context,
		bctx SensitiveInfoBackendContext,
		value string,
		entities SensitiveInfoEntities,
		opts *SensitiveInfoBackendOptions,
	) (SensitiveInfoResult, error)
}

// SensitiveInfoEntities describes the entity types a detection call is
// configured with. It mirrors the Allow/Deny options of the rule: when Deny is
// true, Entities is a deny-list (those types are denied, everything else
// allowed); when Deny is false, Entities is an allow-list (those types are
// allowed, everything else denied).
type SensitiveInfoEntities struct {
	// Deny reports whether Entities is a deny-list (true) or an allow-list
	// (false).
	Deny bool
	// Entities is the configured list of entity types.
	Entities []EntityType
}

// DetectedSensitiveInfoEntity is a single entity a backend located in the
// scanned text. Start and End are byte offsets into the value passed to Detect.
type DetectedSensitiveInfoEntity struct {
	Start int
	End   int
	Type  EntityType
}

// SensitiveInfoResult is what a [SensitiveInfoBackend] returns: every detected
// entity, partitioned into those the configuration allows and those it denies.
type SensitiveInfoResult struct {
	Allowed []DetectedSensitiveInfoEntity
	Denied  []DetectedSensitiveInfoEntity
}

// SensitiveInfoIncompleteScanError is returned by a [SensitiveInfoBackend] when
// part of its scan failed, carrying what it denied from the rest.
//
// The failure is always reported. With entities in Denied, the [SensitiveInfo]
// rule and the Guard sensitive-info rule still deny them, the former with the
// error as the reason; with none, the error is handled like any other backend
// error.
//
// A [SensitiveInfo] rule that fails to scan, for any reason, never yields a
// clean allow from [Client.Protect]: the value is not sent to Arcjet, so the
// decision fails open as ERROR and [Decision.IsErrored] reports it.
type SensitiveInfoIncompleteScanError struct {
	// Denied holds the entities denied by the part of the scan that completed.
	Denied []DetectedSensitiveInfoEntity
	// Err is the failure that left the scan incomplete.
	Err error
}

// Error implements error.
func (e *SensitiveInfoIncompleteScanError) Error() string {
	if e.Err == nil {
		return "sensitive info scan incomplete"
	}
	return "sensitive info scan incomplete: " + e.Err.Error()
}

// Unwrap returns the failure that left the scan incomplete.
func (e *SensitiveInfoIncompleteScanError) Unwrap() error { return e.Err }

// SensitiveInfoBackendContext carries per-call context to a backend.
type SensitiveInfoBackendContext struct {
	// Log is a logger the backend may use for diagnostics (for example when it
	// truncates over-long input). Never nil: the SDK substitutes
	// [slog.Default] when it has no logger of its own.
	Log *slog.Logger
}

// SensitiveInfoBackendOptions carries optional per-call configuration to a
// backend.
type SensitiveInfoBackendOptions struct {
	// Detect is the rule's custom token-classification callback, if any. It is
	// passed through for backends that can use it; the Rampart backend works on
	// character spans rather than tokens and ignores it.
	Detect SensitiveInfoDetect
}

// SensitiveInfoBackendEntitySupporter is an optional interface a
// [SensitiveInfoBackend] may implement to declare which entity types it can
// detect. When a backend implements it, the SDK validates a rule's Allow/Deny
// lists against this set and rejects a type the backend cannot produce (which
// would otherwise be silently ignored, never matching). Backends that do not
// implement it are trusted to handle any listed type. Either way, a listed
// name that looks like a built-in type is rejected before this set is
// consulted, so a backend label close to a built-in one (such as
// "credit-card") must be renamed in both the backend and the rule.
type SensitiveInfoBackendEntitySupporter interface {
	// SupportedEntities returns every entity type the backend can detect.
	SupportedEntities() []EntityType
}

// SensitiveInfoBackendLimiter is an optional interface a [SensitiveInfoBackend]
// may implement to declare that it scans at most a fixed number of characters
// per call. When a backend implements it, the [SensitiveInfo] and
// [GuardSensitiveInfo] rules count the input's characters (Unicode code
// points, as [utf8.RuneCountInString] does) before calling Detect, and deny
// input over the limit without scanning it. The text past the limit would
// otherwise go unscanned while the decision still allowed it. Backends that do
// not implement it are passed input of any length.
type SensitiveInfoBackendLimiter interface {
	// MaxInputChars returns the most characters the backend scans in one call.
	MaxInputChars() int
}

// BundledSensitiveInfoMaxInputChars is the most characters (Unicode code
// points, as [utf8.RuneCountInString] counts them, with each byte that is not
// valid UTF-8 counted as one) the bundled analyzer scans in one call. Without a
// [SensitiveInfoBackend], the [SensitiveInfo] and [GuardSensitiveInfo] rules
// deny longer input without scanning it, as they do for a backend that
// implements [SensitiveInfoBackendLimiter].
//
// A scan that its context stops before it finishes is denied, so this limit
// keeps a scan of the densest text measured, one-character words separated by
// spaces, under half of Protect's two-second default deadline on a current
// laptop CPU. The analyzer's memory cap alone would allow about sixteen times
// as many characters.
const BundledSensitiveInfoMaxInputChars = 1 << 20

// sensitiveInfoOversize describes input longer than the limit of a backend or
// of the bundled analyzer. It holds only the counts, never the text.
type sensitiveInfoOversize struct {
	chars   int
	limit   int
	bundled bool
}

// message is the error-reason text for an oversize denial. It does not include
// the input.
func (o sensitiveInfoOversize) message() string {
	if o.bundled {
		return fmt.Sprintf("sensitive info input of %d characters exceeds the bundled analyzer's limit of %d", o.chars, o.limit)
	}
	return fmt.Sprintf("sensitive info input of %d characters exceeds the backend limit of %d", o.chars, o.limit)
}

// checkSensitiveInfoLimit reports whether text is longer than the scan limit,
// logging one warning with the counts (never the text) to log when it is.
// Without a backend the limit is [BundledSensitiveInfoMaxInputChars]. A
// backend that does not implement [SensitiveInfoBackendLimiter] has no limit.
func checkSensitiveInfoLimit(log *slog.Logger, backend SensitiveInfoBackend, text string) (sensitiveInfoOversize, bool) {
	var limit int
	bundled := backend == nil
	if bundled {
		limit = BundledSensitiveInfoMaxInputChars
	} else {
		limiter, ok := backend.(SensitiveInfoBackendLimiter)
		if !ok {
			return sensitiveInfoOversize{}, false
		}
		limit = limiter.MaxInputChars()
	}
	// A string has at least as many bytes as code points, so text no longer
	// than the limit in bytes cannot exceed it.
	if len(text) <= limit {
		return sensitiveInfoOversize{}, false
	}
	chars := utf8.RuneCountInString(text)
	if chars <= limit {
		return sensitiveInfoOversize{}, false
	}
	if bundled {
		log.Warn("arcjet: sensitive info input exceeds the bundled analyzer's limit; denying without scanning",
			"characters", chars, "limit", limit)
	} else {
		log.Warn("arcjet: sensitive info input exceeds the backend limit; denying without scanning",
			"characters", chars, "limit", limit)
	}
	return sensitiveInfoOversize{chars: chars, limit: limit, bundled: bundled}, true
}

// checkSensitiveInfoScanStopped reports whether a scan error means the scan's
// context ended before the scan finished, logging one warning to log when it
// did. The returned message names only the context error, never the text.
//
// The sensitive-info rules deny such a scan rather than skip it: the text
// never reaches Decide, so a skipped rule would let the request through
// unchecked. A scan's other errors are not covered.
func checkSensitiveInfoScanStopped(log *slog.Logger, err error) (string, bool) {
	var cause error
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		cause = context.DeadlineExceeded
	case errors.Is(err, context.Canceled):
		cause = context.Canceled
	default:
		return "", false
	}
	log.Warn("arcjet: sensitive info scan did not finish before its context ended; denying", "cause", cause.Error())
	return "sensitive info scan did not finish: " + cause.Error(), true
}

// nativeSensitiveInfoTypes is the set of entity types the bundled WebAssembly
// analyzer detects without a backend.
var nativeSensitiveInfoTypes = map[EntityType]struct{}{
	SensitiveInfoEmail:            {},
	SensitiveInfoPhoneNumber:      {},
	SensitiveInfoIPAddress:        {},
	SensitiveInfoCreditCardNumber: {},
}

// validateSensitiveInfoEntities rejects a configuration that lists an entity
// type nothing can detect, surfacing the misconfiguration rather than silently
// ignoring it (mirroring arcjet-js and arcjet-py). A custom Detect callback can
// classify anything, so it disables the check. With a backend, the listed types
// are validated against the backend's declared set when it implements
// [SensitiveInfoBackendEntitySupporter]; otherwise the backend is trusted.
// Without either, only the bundled analyzer's native types are allowed.
func validateSensitiveInfoEntities(allow, deny []EntityType, backend SensitiveInfoBackend, hasDetect bool) error {
	if err := validateSensitiveInfoLookalikes(allow, deny); err != nil {
		return err
	}

	if hasDetect {
		return nil
	}

	supported, ok := sensitiveInfoSupportedTypes(backend)
	if backend != nil && !ok {
		// Backend that does not declare its entities: trust it to handle any
		// listed type.
		return nil
	}

	for _, list := range [][]EntityType{allow, deny} {
		for _, t := range list {
			if _, allowed := supported[t]; allowed {
				continue
			}
			if backend != nil {
				return fmt.Errorf("arcjet: sensitive info: %w: %q is not detected "+
					"by the configured backend", ErrUnsupportedEntityType, string(t))
			}
			return fmt.Errorf("arcjet: sensitive info: %w: %q requires a backend "+
				"(github.com/arcjet/arcjet-go/sensitiveinfo/rampart) or a custom Detect",
				ErrUnsupportedEntityType, string(t))
		}
	}
	return nil
}

// validateSensitiveInfoLookalikes rejects a listed name that looks like a
// built-in type: it is almost always a typo for it, and a custom Detect or a
// backend would never report it. It depends on neither, so rules run it when
// they are built.
func validateSensitiveInfoLookalikes(allow, deny []EntityType) error {
	for _, list := range [][]EntityType{allow, deny} {
		for _, t := range list {
			if meant := entityname.LookalikeBuiltin(string(t), builtinEntityNames); meant != "" {
				return fmt.Errorf("arcjet: sensitive info: %w: %q looks like the built-in "+
					"type %q; use %q, or give a custom type a name that is not close to a built-in one",
					ErrUnsupportedEntityType, string(t), meant, meant)
			}
		}
	}
	return nil
}

// builtinEntityNames lists every built-in entity type, for the lookalike check.
var builtinEntityNames = func() []string {
	names := make([]string, 0, len(guardPolicyEntityTypes))
	for t := range guardPolicyEntityTypes {
		names = append(names, string(t))
	}
	return names
}()

// sensitiveInfoSupportedTypes returns the set of entity types considered
// detectable for validation. With no backend it is the bundled analyzer's
// native types. With a backend that declares its entities it is that declared
// set; ok is false for a backend that does not declare (the caller then trusts
// it).
func sensitiveInfoSupportedTypes(backend SensitiveInfoBackend) (set map[EntityType]struct{}, ok bool) {
	if backend == nil {
		return nativeSensitiveInfoTypes, true
	}
	supporter, ok := backend.(SensitiveInfoBackendEntitySupporter)
	if !ok {
		return nil, false
	}
	declared := supporter.SupportedEntities()
	set = make(map[EntityType]struct{}, len(declared))
	for _, t := range declared {
		set[t] = struct{}{}
	}
	return set, true
}

// backendContext returns the context passed to a backend, defaulting the
// logger to [slog.Default].
func backendContext() SensitiveInfoBackendContext {
	return SensitiveInfoBackendContext{Log: slog.Default()}
}

// backendEntities projects a rule's Allow/Deny lists into the
// [SensitiveInfoEntities] a backend receives.
func backendEntities(allow, deny []EntityType) SensitiveInfoEntities {
	if len(allow) > 0 {
		return SensitiveInfoEntities{Deny: false, Entities: allow}
	}
	return SensitiveInfoEntities{Deny: true, Entities: deny}
}
