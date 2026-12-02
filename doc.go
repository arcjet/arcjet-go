// Package arcjet provides the Go SDK for Arcjet, the runtime security platform
// for AI code.
//
// Use NewClient for request protection in net/http handlers and any router
// that exposes *http.Request. Always include Shield as a base rule, then
// layer route-specific rules with Client.WithRule, which returns a copy of
// the client without mutating the base. WithRule validates and pre-builds
// the rule's wire form, so it returns an error if the rule is misconfigured;
// keep the call near startup rather than on the hot path. Call Protect
// inside each handler — once per request — not in generic middleware that
// runs on every path.
//
// Use NewGuardClient for non-HTTP entry points: AI agent tool calls, MCP
// servers, queue consumers, and background jobs. Create the GuardClient and
// each rule once at package scope so per-rule result accessors have a stable
// reference. Call GuardClient.Guard at the specific operation with a
// hardcoded Label such as "tools.get-weather" — never an interpolated string
// like fmt.Sprintf("tools.%s", name), which defeats dashboard grouping. Each
// rate-limit rule needs an explicit Key at call time; when there is no user
// context (e.g. a stdio MCP server), pick a stable identifier such as the
// deployment name rather than an empty string. Call GuardClient.Capture to
// record what the application did; it is best-effort visibility and never
// changes a Guard or Protect decision. Call Flush during graceful shutdown.
//
// Use GuardAction to run a function only if policy allows it. It fails
// closed by default when policy cannot be evaluated, and is the helper to
// prefer for a consequential effect such as a tool call or a job.
//
// Protect is designed to fail open: if the service is unavailable, it
// returns an error together with a usable ERROR-conclusion Decision. That
// decision is neither allowed nor denied (IsErrored is true; IsAllowed and
// IsDenied are false), so a caller that blocks only when IsDenied is true
// continues serving. Guard fails closed: when it cannot obtain a verdict for
// a live rule, it returns DENY with reason ERROR, together with the error
// when the call to Arcjet failed.
//
// Protect applies a 2s deadline when the incoming context has none (4s when
// an email rule is configured). A caller-supplied deadline is never shortened.
package arcjet
