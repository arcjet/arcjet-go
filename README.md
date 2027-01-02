<a href="https://arcjet.com" target="_arcjet-home"> <picture> <source
  media="(prefers-color-scheme: dark)"
    srcset="https://arcjet.com/logo/arcjet-dark-lockup-voyage-horizontal.svg">
<img src="https://arcjet.com/logo/arcjet-light-lockup-voyage-horizontal.svg"
  alt="Arcjet Logo" height="128" width="auto"> </picture> </a>

# Arcjet - Go SDK

[Arcjet](https://arcjet.com) is the runtime security platform that ships in your AI code. Detect prompt injection, authorize agent tool calls, redact sensitive data, and block bots and abuse. Real-time security building blocks you call inside your app, before an action happens.

This is the Go SDK for [Arcjet](https://arcjet.com) — use `arcjet.NewClient` for
**request protection** in `net/http` handlers (and any router that exposes
`*http.Request`) and `arcjet.NewGuardClient` for **guard protection** (AI agent
tool calls, MCP servers, background jobs, queue workers).

## Why Arcjet?

Your app's AI features and agents take real actions, calling tools, reading data, hitting APIs. Arcjet runs inside that code and lets you enforce security on each action in real time, then audit what happened.

## Getting started

### Install the Arcjet CLI

The CLI is used to log in, manage site keys, and install protection skills.

**Homebrew (macOS and Linux):**

```sh
brew install arcjet/tap/arcjet
```

**npx (Node.js)** — run any command without installing:

```sh
npx @arcjet/cli <command>
```

**Or [download a binary](https://github.com/arcjet/arcjet-cli/releases)** for
macOS (Apple Silicon, Intel), Linux (x86_64, arm64), and Windows (x86_64,
arm64).

> Examples below use the `arcjet` binary. If you installed via npx, replace
> `arcjet` with `npx @arcjet/cli`.

### Quick setup with an AI agent

1. Log in with the CLI:
   ```sh
   arcjet auth login
   ```
2. Install the protection skill:
   ```sh
   npx skills add arcjet/skills
   ```
3. Tell your agent what to protect — it handles the rest.

### Manual setup

1. **Log in** with the CLI (or at [`app.arcjet.com`](https://app.arcjet.com)):
   ```sh
   arcjet auth login
   ```
2. `go get github.com/arcjet/arcjet-go`
3. **Get your site key:**
   ```sh
   arcjet sites get-key
   ```
   Or copy it from the [Arcjet dashboard](https://app.arcjet.com).
4. Set `ARCJET_KEY=ajkey_yourkey` in your environment. Use an actor (site) key, which
   starts with `ajkey_`, not a project key (`aj_prj_key_`).
5. Protect a handler — see the [AI protection example](#quick-start) or
   individual [feature examples](#features) below.

### Get help

[Join our Discord server](https://arcjet.com/discord) or [reach out for
support](https://docs.arcjet.com/support).

## Quick start

> **Note:** Create the client once at package scope and reuse it across
> handlers. For larger projects, move it into its own package
> (e.g. `internal/security/arcjet.go`) so handlers can import a single shared
> instance.

Protect an AI chat endpoint with prompt injection detection, token budget
rate limiting, and bot protection:

```go
// main.go
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/arcjet/arcjet-go"
)

var arcjetKey = func() string {
	key := os.Getenv("ARCJET_KEY")
	if key == "" {
		log.Fatal("ARCJET_KEY is required. Get one with: arcjet sites get-key" +
			" or from https://app.arcjet.com")
	}
	return key
}()

// Create a single Arcjet client and reuse it across requests.
var aj = must(arcjet.NewClient(arcjet.Config{
	Key: arcjetKey,
	Rules: []arcjet.Rule{
		// Detect and block prompt injection attacks in user messages.
		arcjet.DetectPromptInjection(arcjet.PromptInjectionOptions{
			Mode: arcjet.ModeLive,
		}),
		// Rate limit by token budget — refill 100 tokens every 60 seconds.
		arcjet.TokenBucket(arcjet.TokenBucketOptions{
			Mode:            arcjet.ModeLive,
			Characteristics: []string{"userId"},
			RefillRate:      100,
			Interval:        time.Minute,
			Capacity:        1000,
		}),
		// Block automated clients and scrapers from your AI endpoints.
		arcjet.DetectBot(arcjet.BotOptions{
			Mode:  arcjet.ModeLive,
			Allow: []string{}, // empty = block all bots
		}),
		// Protect against common web attacks (SQLi, XSS, etc.).
		arcjet.Shield(arcjet.ShieldOptions{Mode: arcjet.ModeLive}),
	},
}))

type chatRequest struct {
	Message string `json:"message"`
}

func chat(w http.ResponseWriter, r *http.Request) {
	var body chatRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	userID := "user_123" // replace with real user ID from session

	decision, err := aj.Protect(
		r.Context(),
		r,
		arcjet.WithRequested(5), // tokens consumed per request
		arcjet.WithCharacteristics(map[string]string{"userId": userID}),
		arcjet.WithDetectPromptInjectionMessage(body.Message), // scan for prompt injection
	)
	if err != nil {
		// Arcjet fails open — log and continue serving.
		log.Printf("arcjet: %v", err)
	} else if decision.IsDenied() {
		status := http.StatusForbidden
		if decision.Reason.IsRateLimit() {
			status = http.StatusTooManyRequests
		}
		http.Error(w, "denied", status)
		return
	}

	// Safe to pass body.Message to your LLM.
	_ = json.NewEncoder(w).Encode(map[string]string{"reply": "..."})
}

func main() {
	http.HandleFunc("/chat", chat)
	log.Fatal(http.ListenAndServe(":3000", nil))
}

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}
```

Pass `r.Context()` to `Protect` (as the example does) so the call honors
client disconnects.

Call `aj.Protect` inside each handler — once per request. Avoid wrapping it in
generic `net/http` middleware that runs on every path (including static
assets); you lose the ability to apply per-route rules and risk
double-counting traffic.

## Features

| Feature | Request (`NewClient`) | Guard (`NewGuardClient`) |
| --- | :---: | :---: |
| Rate Limiting | ✅ | ✅ |
| Prompt Injection Detection | ✅ | ✅ |
| Content Moderation | — | ✅ |
| Sensitive Information Detection | ✅ | ✅ |
| Bot Protection | ✅ | — |
| Shield WAF | ✅ | — |
| Email Validation | ✅ | — |
| Request Filters | ✅ | — |
| IP Analysis | ✅ | — |
| Custom Rules | — | ✅ |

- 🔒 [Prompt Injection Detection](#prompt-injection-detection) — detect and block
  prompt injection attacks before they reach your LLM.
- 🤖 [Bot Protection](#bot-protection) — stop scrapers, credential stuffers, and
  AI crawlers from abusing your endpoints.
- 🛑 [Rate Limiting](#rate-limiting) — token bucket, fixed window, and sliding
  window algorithms; model AI token budgets per user.
- 🛡️ [Shield WAF](#shield-waf) — protect against SQL injection, XSS, and other
  common web attacks.
- 📧 [Email Validation](#email-validation) — block disposable, invalid, and
  undeliverable addresses at signup.
- 🎯 [Request Filters](#request-filters) — expression-based rules on IP, path,
  headers, and custom fields.
- 🌐 [IP Analysis](#ip-analysis) — geolocation, ASN, VPN, proxy, Tor, and hosting
  detection included with every request.
- 🧩 [Arcjet Guard](#arcjet-guard) — lower-level API for AI agent tool calls and
  background tasks where there is no HTTP request.

### Which features do I need?

| If your app has...      | Recommended features                                                                                                  |
| ----------------------- | --------------------------------------------------------------------------------------------------------------------- |
| LLM / AI chat endpoints | Prompt injection + token bucket rate limit + bot protection + shield                                                  |
| AI agent tool calls     | [Arcjet Guard](#arcjet-guard) — rate limiting + prompt injection + content moderation + custom rules                   |
| MCP servers             | [Arcjet Guard](#arcjet-guard) — tool calls run over stdio/SSE, not HTTP, so use guard rules at each tool call site    |
| Background jobs/workers | [Arcjet Guard](#arcjet-guard) — no HTTP request at the protection site                                                |
| Public API              | Rate limiting + bot protection + shield                                                                               |
| Signup / login forms    | Email validation + bot protection + rate limiting (or [signup protection](https://docs.arcjet.com/signup-protection)) |
| Internal / admin routes | Shield + request filters (country, VPN/proxy blocking)                                                                |
| Any web application     | Shield + bot protection (good baseline for all apps)                                                                  |

All features can be combined in a single Arcjet client. Rules are evaluated
together — if **any** rule denies the request, `decision.IsDenied()` returns
`true`. Use `arcjet.ModeDryRun` on individual rules to test them before
enforcing.

## Installation

> [!WARNING]
> Outside supported hosting platforms, Arcjet first uses a public address from
> `Request.RemoteAddr`. When the direct peer matches `Config.Proxies`, it walks
> `X-Forwarded-For` from right to left and skips configured proxy hops. If
> `RemoteAddr` is missing or non-public, Arcjet may use a public address from a
> common forwarding header so protection can still run; that result has
> `Provenance == "unverified-header"` and `Verified == false`. Client-IP
> selection is logged at debug level with the `client_ip_provenance` facet, and
> the fallback produces one warning for the lifetime of each Arcjet client.
>
> In production, make the application reachable only through the configured
> proxies and ensure they overwrite or safely append `X-Forwarded-For`.
> Configure the actual direct proxy and every trusted hop in `Config.Proxies`.
> On a supported hosting platform, use `Config.Platform` when automatic
> platform detection is unavailable. If your application determines the client
> IP itself, pass it with `WithIPSrc`; `NewClient` rejects blank or malformed
> proxy entries, and `Protect` rejects blank or malformed manual IPs.
> `0.0.0.0/0` and `::/0` produce a warning because they trust an entire address
> family (the exact addresses `0.0.0.0` and `::` do not). Call
> `client.ClientIPDetails(request)` to inspect `IP`, `Provenance`, `Verified`,
> and `Header` without protecting the request.

```sh
go get github.com/arcjet/arcjet-go
```

The SDK requires Go 1.26 or later.

## Prompt injection detection

Detect and block prompt injection attacks — attempts by users to hijack your
LLM's behavior through crafted input — before they reach your model.

```go
aj, err := arcjet.NewClient(arcjet.Config{
	Key: arcjetKey,
	Rules: []arcjet.Rule{
		arcjet.DetectPromptInjection(arcjet.PromptInjectionOptions{
			Mode: arcjet.ModeLive,
		}),
	},
})
if err != nil {
	return err
}

decision, err := aj.Protect(
	r.Context(),
	r,
	arcjet.WithDetectPromptInjectionMessage(body.Message),
)
if err != nil {
	// Fails open — log and continue.
	return err
}

if decision.IsDenied() {
	http.Error(w, "Prompt injection detected", http.StatusBadRequest)
	return
}

// Safe to pass body.Message to your LLM.
```

See the [Prompt Injection docs](https://docs.arcjet.com/prompt-injection) for
more details.

## Bot protection

Manage traffic from automated clients. Block scrapers, credential stuffers, and
AI crawlers, while allowing legitimate bots like search engines and monitors.

```go
aj, err := arcjet.NewClient(arcjet.Config{
	Key: arcjetKey,
	Rules: []arcjet.Rule{
		arcjet.DetectBot(arcjet.BotOptions{
			Mode: arcjet.ModeLive,
			Allow: []string{
				arcjet.BotCategorySearchEngine, // Google, Bing, etc.
				// arcjet.BotCategoryMonitor,    // Uptime monitoring
				// arcjet.BotCategoryPreview,    // Link previews (Slack, Discord)
				// "OPENAI_CRAWLER_SEARCH",      // Allow a specific bot by name
			},
		}),
	},
})
if err != nil {
	return err
}

decision, err := aj.Protect(r.Context(), r)
if err != nil {
	return err
}

if decision.IsDenied() {
	http.Error(w, "Bot detected", http.StatusForbidden)
	return
}

if decision.IsSpoofedBot() {
	http.Error(w, "Spoofed bot", http.StatusForbidden)
	return
}
```

### Bot categories

Configure rules using
[categories](https://docs.arcjet.com/bot-protection/identifying-bots#bot-categories)
or [specific bot identifiers](https://github.com/arcjet/well-known-bots):

```go
arcjet.DetectBot(arcjet.BotOptions{
	Mode: arcjet.ModeLive,
	Allow: []string{
		arcjet.BotCategorySearchEngine,
		"OPENAI_CRAWLER_SEARCH",
	},
})
```

Exported constants cover all built-in categories: `arcjet.BotCategoryAcademic`,
`BotCategoryAdvertising`, `BotCategoryAI`, `BotCategoryAIAgent`,
`BotCategoryAmazon`, `BotCategoryApple`, `BotCategoryArchive`, `BotCategoryBotnet`,
`BotCategoryFeedFetcher`, `BotCategoryGoogle`, `BotCategoryMeta`,
`BotCategoryMicrosoft`, `BotCategoryMonitor`, `BotCategoryOptimizer`,
`BotCategoryPreview`, `BotCategoryProgrammatic`, `BotCategorySearchEngine`,
`BotCategorySecurityScanner`, `BotCategorySlack`,
`BotCategorySocial`, `BotCategoryTool`, `BotCategoryUnknown`,
`BotCategoryVercel`, `BotCategoryWebhook`, `BotCategoryYahoo`. Plain strings still work (e.g.
`"CATEGORY:AI"` or `"OPENAI_CRAWLER_SEARCH"` for [specific bots by
name](https://arcjet.com/bot-list)) — the constants exist for autocomplete and
to catch typos at compile time.

`BotCategoryAIAgent` is the part of `BotCategoryAI` that fetches a page on
demand for a person, such as ChatGPT-User, Claude-User, or a coding agent. To
block AI crawlers but let AI agents through, allow `BotCategoryAIAgent` instead
of denying `BotCategoryAI`, because denying `BotCategoryAI` also blocks agents.

If you specify an allow list, all other bots are denied. An empty allow list
blocks all bots. The reverse applies for deny lists.

### Signed bots

Use the [bot catalog identifiers](https://docs.arcjet.com/bot-protection/identifying-bots)
for signing operators, such as `CHATGPT_AGENT`, `BROWSERBASE`,
`YOU_CRAWLER`, and `OSANO_BOT`:

```go
arcjet.DetectBot(arcjet.BotOptions{
	Mode: arcjet.ModeLive,
	Allow: []string{"CHATGPT_AGENT", "BROWSERBASE", "YOU_CRAWLER"},
})
```

For a custom signing bot, use its public HTTPS Web Bot Auth directory:

```go
arcjet.DetectBot(arcjet.BotOptions{
	Mode:  arcjet.ModeLive,
	Allow: []string{"SIGNED_BOT:https://bot.example.com/.well-known/http-message-signatures-directory"},
})
```

Arcjet Cloud verifies request signatures against those directories. The Go SDK
forwards the signature headers and, when `Protect` receives an original
origin-form request target, its unchanged path for signatures covering `@path`.
When calling `ProtectDetails` directly, set `RawPath` only from the original
request target; leave it empty if only a parsed URL is available. The SDK
checks custom directory URL syntax; Arcjet Cloud enforces fetch safety.

Arcjet Cloud also verifies Personal Agent Protocol sessions, such as those from
`META_MUSE`. Forward the original `Poppy-Session` and `Poppy-Version` headers.

### Verified vs. spoofed bots

Bots claiming to be well-known crawlers (e.g. Googlebot) are verified against
their known IP ranges. Use `decision.IsSpoofedBot()` to check:

```go
if decision.IsSpoofedBot() {
	http.Error(w, "Spoofed bot", http.StatusForbidden)
	return
}
```

`decision.IsVerifiedBot()` reports the opposite — a crawler whose IP matched
its published ranges — which you may want to allow even when other signals
would deny. `decision.IsMissingUserAgent()` reports a request a bot rule denied
for having no `User-Agent` header, a common sign of an automated client.

### Bot identity

When Arcjet Cloud detects a bot, the bot reason carries the primary bot it
found in `Reason.Bot.Identity`: the one with the strongest evidence when a
request matches several. `Identity.Kind` is `arcjet.BotKindAIAgent`,
`BotKindAICrawler`, `BotKindAutomation` (browser automation found by Arcjet
Signals with no named bot), or `BotKindOther`. `Identity.Evidence` is
`arcjet.BotEvidenceUnverified`, `BotEvidenceFingerprint`, `BotEvidenceIP`, or
`BotEvidenceSignature`, from weakest to strongest. `Identity.Operator` is the
operator's hostname, set only when a verified signature proves it.
`Identity.Delegated` is true when the agent presented a verified Personal Agent
Protocol session, so it acts for a user who delegated access to it. It is set
only with `BotEvidenceSignature`, and the user is never identified.

`decision.IsAIAgent()` reports an AI product fetching on demand for a person,
such as ChatGPT-User or Claude-User:

```go
if decision.IsAIAgent() {
	// Serve a lighter, agent-friendly response.
}
```

`Identity` is nil when no bot was detected and on decisions the SDK makes
locally, so `IsAIAgent()` relies on Arcjet Cloud results. `Identity.Spoofed` is
true when a bot was claimed but IP or reverse DNS verification showed the
request did not come from its operator; `IsAIAgent()` is false for such an
identity.

A bot identity is not authorization:

- `BotEvidenceUnverified` is only what the User-Agent claims.
- `BotEvidenceSignature` identifies the operator of the signing key directory,
  which can be a hosted-browser platform such as Browserbase. It does not
  identify the end user or what they intend.
- `BotEvidenceIP` is only as reliable as the client IP the SDK resolves. Set
  `Config.Proxies` when your application runs behind a proxy or load balancer.

See the [Bot Protection docs](https://docs.arcjet.com/bot-protection) for more
details.

## Rate limiting

Limit request rates per IP, user, or any custom characteristic. Arcjet supports
token bucket, fixed window, and sliding window algorithms. Token buckets are
ideal for controlling AI token budgets — set `Capacity` to the max tokens a
user can spend, `RefillRate` to how many tokens are restored per `Interval`,
and deduct tokens per request via `arcjet.WithRequested(n)`. The `Interval`
accepts a `time.Duration`. Use `Characteristics` to track limits per user
instead of per IP.

### Token bucket (recommended for AI)

Rate limits track by IP address by default. To track per user, declare the key
name in `Characteristics` on the rule, then pass the actual value via
`arcjet.WithCharacteristics` at call time:

```go
aj, err := arcjet.NewClient(arcjet.Config{
	Key: arcjetKey,
	Rules: []arcjet.Rule{
		arcjet.TokenBucket(arcjet.TokenBucketOptions{
			Mode:            arcjet.ModeLive,
			Characteristics: []string{"userId"}, // or omit for IP-based
			RefillRate:      100,                // tokens added per interval
			Interval:        time.Minute,        // interval duration
			Capacity:        1000,               // maximum tokens per bucket
		}),
	},
})

decision, err := aj.Protect(
	r.Context(),
	r,
	arcjet.WithRequested(5), // tokens consumed by this request
	arcjet.WithCharacteristics(map[string]string{"userId": "user_123"}),
)

if decision.IsDenied() {
	http.Error(w, "Rate limited", http.StatusTooManyRequests)
	return
}
```

Put `Characteristics` on the specific rate-limit rule that needs it, not on the
global client — that way different rules can key by different things.

### Fixed window

```go
arcjet.FixedWindow(arcjet.FixedWindowOptions{
	Mode:        arcjet.ModeLive,
	Window:      time.Minute,
	MaxRequests: 100,
})
```

### Sliding window

```go
arcjet.SlidingWindow(arcjet.SlidingWindowOptions{
	Mode:        arcjet.ModeLive,
	Interval:    time.Minute,
	MaxRequests: 100,
})
```

See the [Rate Limiting docs](https://docs.arcjet.com/rate-limiting) for more
details.

### Rate limit response headers

Call `arcjet.SetRateLimitHeaders(w, decision)` to advertise the limit to
clients using the IETF [RateLimit header fields for HTTP][ratelimit-draft]
(`RateLimit` and `RateLimit-Policy`). It is a no-op when the decision carries
no rate limit, so you can call it unconditionally:

```go
decision, _ := aj.Protect(r.Context(), r)
arcjet.SetRateLimitHeaders(w, decision)
if decision.IsDenied() {
	http.Error(w, "Rate limited", http.StatusTooManyRequests)
	return
}
```

[ratelimit-draft]: https://ietf-wg-httpapi.github.io/ratelimit-headers/draft-ietf-httpapi-ratelimit-headers.html

## Protecting a signup form

`arcjet.ProtectSignup` bundles the rules commonly used on a signup form — a
sliding-window rate limit, bot detection, and email validation — into one
slice you can hand to `Config.Rules`:

```go
aj, err := arcjet.NewClient(arcjet.Config{
	Key: arcjetKey,
	Rules: arcjet.ProtectSignup(arcjet.ProtectSignupOptions{
		RateLimit: arcjet.SlidingWindowOptions{Mode: arcjet.ModeLive, Interval: time.Hour, MaxRequests: 5},
		Bots:      arcjet.BotOptions{Mode: arcjet.ModeLive, Allow: nil}, // block all bots
		Email:     arcjet.EmailOptions{Mode: arcjet.ModeLive, Deny: []arcjet.EmailType{arcjet.EmailTypeDisposable, arcjet.EmailTypeInvalid, arcjet.EmailTypeNoMXRecords}},
	}),
})
```

The returned rules can be combined with others using `append`.

## Sensitive information detection

Detect and block personally identifiable information – names, emails, phone
numbers, addresses, SSNs, credit card numbers, tax and government IDs, and more
– in text you pass to `Protect`. Detection runs **on-device** with the
[`github.com/arcjet/arcjet-go/sensitiveinfo/rampart`](./sensitiveinfo/rampart)
backend: a quantized BERT named-entity-recognition model **embedded in the
binary**. It runs entirely in-process, so the scanned text never leaves the SDK
and nothing is fetched at runtime.

Add it to your Arcjet application. It is a separate module so applications that
don't need it don't ship the ~15 MB of model weights:

```
go get github.com/arcjet/arcjet-go/sensitiveinfo/rampart
```

Create the backend **once at startup** — loading dequantizes the weights and is
relatively expensive — then share it across requests (it is safe for concurrent
use):

```go
package main

import (
	"log"
	"net/http"

	arcjet "github.com/arcjet/arcjet-go"
	"github.com/arcjet/arcjet-go/sensitiveinfo/rampart"
)

func main() {
	// Load the on-device model once. Reuse `backend` for every request.
	backend, err := rampart.New(rampart.Options{
		// Optional: lower the per-request character limit (default 100,000)
		// to deny long input at once. Longer input is denied without being
		// scanned — see the performance note below.
		// MaxInputChars: 16384,
	})
	if err != nil {
		log.Fatal(err)
	}

	aj, err := arcjet.NewClient(arcjet.Config{
		Key: arcjetKey,
		Rules: []arcjet.Rule{
			arcjet.SensitiveInfo(arcjet.SensitiveInfoOptions{
				Mode: arcjet.ModeLive,
				// Block names, emails, and US SSNs. Use rampart.Entities() to
				// deny every type the backend can detect.
				Deny: []arcjet.EntityType{
					arcjet.SensitiveInfoGivenName,
					arcjet.SensitiveInfoSurname,
					arcjet.SensitiveInfoEmail,
					arcjet.SensitiveInfoSSN,
				},
				Backend: backend,
			}),
		},
	})
	if err != nil {
		log.Fatal(err)
	}

	http.HandleFunc("/message", func(w http.ResponseWriter, r *http.Request) {
		message := r.FormValue("message")

		decision, err := aj.Protect(r.Context(), r,
			arcjet.WithSensitiveInfoValue(message))
		if err != nil {
			// Fail open (or closed) per your risk tolerance.
			log.Printf("arcjet: %v", err)
		}

		if decision.IsDenied() {
			if decision.Reason.IsError() {
				// Longer than the backend's MaxInputChars, so denied without
				// being scanned.
				http.Error(w, "Message too long", http.StatusRequestEntityTooLarge)
				return
			}
			// Inspect exactly what was found and where (byte offsets into the
			// scanned text).
			if si := decision.Reason.SensitiveInfo; si != nil {
				for _, e := range si.Denied {
					log.Printf("blocked %s at [%d:%d] = %q",
						e.Type, e.Start, e.End, message[e.Start:e.End])
				}
			}
			http.Error(w, "Please remove personal information", http.StatusBadRequest)
			return
		}

		w.Write([]byte("ok"))
	})

	log.Fatal(http.ListenAndServe(":8080", nil))
}
```

Pass the text to scan with `arcjet.WithSensitiveInfoValue`. `Allow` and `Deny`
are mutually exclusive: `Deny` blocks the listed entity types, while `Allow`
blocks every type _except_ those listed.

A name in `Allow` or `Deny` that is not built in but looks like a built-in
type is rejected, even with `Detect` or a backend that declares it in
`SupportedEntities`: equal to one with case and punctuation ignored or, at five
or more letters and digits, a prefix of one or one edit away (`EMAILS`,
`EMIAL`, `credit-card`, `STREET`). Use the exact built-in name, or rename an
intentional lookalike in both the rule and the detector or backend that
reports it. `SensitiveInfo` and `GuardSensitiveInfo` behave the same way.

The Rampart backend detects these entity types (pass any of them to
`Allow`/`Deny`, or use `rampart.Entities()` for the whole set):

| Constant | Value | Detected by |
| --- | --- | --- |
| `SensitiveInfoEmail` | `EMAIL` | recognizer + model |
| `SensitiveInfoPhoneNumber` | `PHONE_NUMBER` | model |
| `SensitiveInfoIPAddress` | `IP_ADDRESS` | recognizer |
| `SensitiveInfoCreditCardNumber` | `CREDIT_CARD_NUMBER` | Arcjet card detection (`arcjet.DetectCardNumbers`) |
| `SensitiveInfoURL` | `URL` | recognizer + model |
| `SensitiveInfoSSN` | `SSN` | recognizer |
| `SensitiveInfoGivenName` | `GIVEN_NAME` | model |
| `SensitiveInfoSurname` | `SURNAME` | model |
| `SensitiveInfoTaxID` | `TAX_ID` | model |
| `SensitiveInfoBankAccount` | `BANK_ACCOUNT` | model |
| `SensitiveInfoRoutingNumber` | `ROUTING_NUMBER` | model |
| `SensitiveInfoGovernmentID` | `GOVERNMENT_ID` | model |
| `SensitiveInfoPassport` | `PASSPORT` | model |
| `SensitiveInfoDriversLicense` | `DRIVERS_LICENSE` | model |
| `SensitiveInfoBuildingNumber` | `BUILDING_NUMBER` | model |
| `SensitiveInfoStreetName` | `STREET_NAME` | model |
| `SensitiveInfoSecondaryAddress` | `SECONDARY_ADDRESS` | model |
| `SensitiveInfoCity` | `CITY` | model |
| `SensitiveInfoState` | `STATE` | model |
| `SensitiveInfoZipCode` | `ZIP_CODE` | model |

Deterministic recognizers (email, URL, IP, SSN) run alongside the NER model and
take precedence on overlapping text. Phone numbers are left to the model
because their digit shape overlaps with financial and government identifiers.
Card numbers come from Arcjet's card detection (`arcjet.DetectCardNumbers`), the
same definition the bundled analyzer and the Arcjet server use, whatever
recognizers are configured; a recognizer's or the model's card labels are
ignored. An empty `Recognizers` slice disables the recognizers, not card
detection or the model. If card detection fails, `Detect` returns a
`*arcjet.SensitiveInfoIncompleteScanError` carrying what the rest of the scan
denied. The rule still denies those, with the error as the reason. With
nothing denied, `Protect` fails open with an `ERROR` decision, so
`Decision.IsErrored` reports the failure rather than a clean allow.

> **Performance:** inference runs on the request path. Cost scales with input
> length: text is scanned in 480-character windows, and each window takes one
> full model pass, or up to four when its text expands to more tokens than the
> model takes at once, as spaced Korean text can. Two mechanisms bound
> worst-case cost so a large input cannot become a denial-of-service vector.
> `Options.MaxInputChars` is a hard character limit, 100,000 characters by
> default, as in the JavaScript and Python SDKs. Scanning that much takes
> seconds: on an Apple M-series laptop, prose took about 0.4 s at 4,096
> characters and 9.5 s at 100,000. Separately, `Detect` honors context
> cancellation between passes, so the incoming request's context deadline also
> caps total inference; under `Protect`'s two-second default deadline that is
> about 20,000 characters of prose on that laptop, and the rules deny a scan the
> deadline stops. Lower `MaxInputChars` to deny longer input at once, without
> scanning it.
>
> The `SensitiveInfo` and `GuardSensitiveInfo` rules deny input longer than
> `MaxInputChars` (counted in Unicode code points) without scanning it, so
> personal information can't be hidden past the limit. With `SensitiveInfo`,
> the denial has an error reason, so `decision.IsDenied()` and
> `decision.Reason.IsError()` are both true and
> `decision.Reason.IsSensitiveInfo()` is false. With `GuardSensitiveInfo`, the
> rule's result is a denial with no detected entity types. A `LOCAL` input to
> an agent guard policy is denied the same way. In `DRY_RUN` mode the rule
> doesn't deny: `SensitiveInfo` logs a warning, and `GuardSensitiveInfo` sends
> the denial to Arcjet, which records it without enforcing it.
>
> For longer text, or to detect PHI, send the text as a `SERVER` input to the
> server-side sensitive information detector in an
> [agent guard policy](https://docs.arcjet.com/guards/remote-policies#detectors).
> It screens values up to about 100 KB, and only it detects the
> [PHI types](https://docs.arcjet.com/sensitive-info/phi), such as medical
> record numbers. It allows up to 3 seconds to screen a value over 2 KB, and a
> live rule fails closed if the scan doesn't finish. Give the Guard call a
> context deadline longer than 3 seconds (without one, the SDK applies
> 2 seconds) so the client doesn't stop waiting first, and deny when
> `decision.HasFailedOpen()` is true. Each `Guard` call screens up to two
> `SERVER` inputs longer than 2 KB, so to screen text longer than about 100 KB,
> split it into parts and screen each part in its own call.

Without a backend, the SDK's bundled analyzer detects emails, phone numbers, IP
addresses and credit card numbers. It scans at most
`arcjet.BundledSensitiveInfoMaxInputChars` (1,048,576) characters, and the
`SensitiveInfo` and `GuardSensitiveInfo` rules deny longer input without
scanning it, as described above for `MaxInputChars`. Each byte that is not valid
UTF-8 counts as one character.

A bundled scan stops when the call's context ends: at the caller's deadline or
cancellation, or at Protect's default deadline when the context has none (two
seconds, or four with an email rule). The rules deny a scan that stops before
it finishes, as they deny text over the limit, so text that takes too long to
scan is not let through. `SensitiveInfo` returns that denial from `Protect`
itself, with an error reason naming the context error. `GuardSensitiveInfo`
submits it as a computed `DENY`, but a context that ended also stops `Guard`'s
call to Arcjet, so `Guard` returns `DENY` with reason `ERROR` and the call's
error instead, as for any failed call.

See the [module README](./sensitiveinfo/rampart/README.md) for the full entity
list and details.

The same backend works with Arcjet Guard: set it on
`GuardSensitiveInfoOptions.Backend`, and on `GuardConfig.SensitiveInfoBackend`
so sensitive-info rules from remote policies use it too. See
[Guard sensitive information detection](#guard-sensitive-information-detection).

To redact rather than block sensitive information, see
[Redacting sensitive information](#redacting-sensitive-information) below.

See the [Sensitive Information docs](https://docs.arcjet.com/sensitive-info)
for more details.

## Redacting sensitive information

> [!WARNING]
> The `redact` package is deprecated and no longer maintained. Existing
> versions keep working, but they will not receive fixes, including security
> fixes, and the package will be removed in a future release.

The `github.com/arcjet/arcjet-go/redact` package detects and redacts sensitive
information — emails, phone numbers, IP addresses, credit card numbers, and
custom entities — entirely in-process. The text is never sent to Arcjet, which
makes it suitable for scrubbing prompts before they reach a third-party LLM and
restoring the values in the response. It runs the same WebAssembly component as
`@arcjet/redact`, so both redact identically.

```go
import "github.com/arcjet/arcjet-go/redact"

r, err := redact.New(ctx, redact.Options{})
if err != nil {
	log.Fatal(err)
}
defer r.Close(ctx)

redacted, unredact, err := r.Redact(ctx, "Contact me at test@example.com")
if err != nil && !errors.Is(err, redact.ErrNotReversible) {
	log.Fatal(err)
}
// redacted == "Contact me at <Redacted email #0>"

// ...send `redacted` to the model, then restore the originals in the reply.
// With redact.ErrNotReversible, `redacted` is still redacted but unredact is
// nil, so the reply cannot be restored.
answer := modelResponse
if unredact != nil {
	answer = unredact(modelResponse)
}
```

`redact.New` compiles the component once; reuse the `Redactor` across calls.
Use `Options.Entities` to limit which entity types are redacted, and
`Options.Detect` / `Options.Replace` to plug in custom detection and
replacement logic. `redact.New` returns an error for an entity name that is
not built in unless `Options.Detect` is set, and for a name that looks like a
built-in one even when it is. `Redact` returns `redact.ErrNotReversible`, with
the redacted text and a nil `unredact`, when `unredact` could not restore the
text reliably: the text already contains a replacement `Redact` would produce,
or one replacement stands for different values.

Each `Redact` call numbers its placeholders from `#0`; they do not identify
which call created them. Two calls that redact different emails can both
produce `<Redacted email #0>`. Applying one call's `unredact` to the other
call's output silently inserts the wrong email. This mix-up is not detected.

For a chat conversation, redact the whole text sent to the model in one call
and use only its paired `unredact` on the reply. If you redact turns
separately, keep each redacted turn and its `unredact` together; do not apply
one turn's function to a combined reply containing other turns' placeholders.
To restore a reply containing placeholders from multiple calls, use
`Options.Replace` to give every call a distinct namespace and every detected
entity a non-empty replacement unique within that call. Do not fall back to
the default placeholders for any entity. Keep each function with its namespace
and apply it only to text containing that call's replacements. See the
[Redaction docs](https://docs.arcjet.com/redact) for more details.

## Shield WAF

Protect against common web attacks including SQL injection, XSS, path
traversal, and other OWASP Top 10 threats. No additional configuration
needed — Shield analyzes request patterns automatically.

```go
arcjet.Shield(arcjet.ShieldOptions{Mode: arcjet.ModeLive})
```

Always include `Shield` on the shared client as a base rule — it costs nothing
to add and protects every route.

See the [Shield docs](https://docs.arcjet.com/shield) for more details.

## Email validation

Prevent users from signing up with disposable, invalid, or undeliverable email
addresses. Deny types: `DISPOSABLE`, `FREE`, `INVALID`, `NO_MX_RECORDS`,
`NO_GRAVATAR`.

```go
aj, err := arcjet.NewClient(arcjet.Config{
	Key: arcjetKey,
	Rules: []arcjet.Rule{
		arcjet.ValidateEmail(arcjet.EmailOptions{
			Mode: arcjet.ModeLive,
			Deny: []arcjet.EmailType{
				arcjet.EmailTypeDisposable,
				arcjet.EmailTypeInvalid,
				arcjet.EmailTypeNoMXRecords,
			},
		}),
	},
})

// Pass the email with each Protect call.
decision, err := aj.Protect(
	r.Context(),
	r,
	arcjet.WithEmail("user@example.com"),
)
```

See the [Email Validation docs](https://docs.arcjet.com/email-validation) for
more details.

## Request filters

Filter requests using expression-based rules against request properties (IP
address, headers, path, HTTP method, and custom local fields).

### Block by country

Restrict access to specific countries — useful for licensing, compliance, or
regional rollouts. The `Allow` list denies all countries not listed:

```go
aj, err := arcjet.NewClient(arcjet.Config{
	Key: arcjetKey,
	Rules: []arcjet.Rule{
		// Allow only US traffic — all other countries are denied.
		arcjet.Filter(arcjet.FilterOptions{
			Mode:  arcjet.ModeLive,
			Allow: []string{`ip.src.country == "US"`},
		}),
	},
})

decision, err := aj.Protect(r.Context(), r)
if decision.IsDenied() {
	http.Error(w, "Access restricted in your region", http.StatusForbidden)
	return
}
```

To restrict to a specific state or province, combine country and region:

```go
arcjet.Filter(arcjet.FilterOptions{
	Mode: arcjet.ModeLive,
	// Allow only California — useful for state-level compliance e.g. CCPA testing.
	Allow: []string{`ip.src.country == "US" && ip.src.region == "California"`},
})
```

### Block VPN and proxy traffic

Prevent anonymized traffic from accessing sensitive endpoints — useful for
fraud prevention, enforcing geo-restrictions, and reducing abuse:

```go
arcjet.Filter(arcjet.FilterOptions{
	Mode: arcjet.ModeLive,
	Deny: []string{
		"ip.src.vpn",   // VPN services
		"ip.src.proxy", // Open proxies
		"ip.src.tor",   // Tor exit nodes
	},
})
```

For cases where you want to allow some anonymized traffic (e.g. Apple Private
Relay) but still log or handle it differently, use `decision.IP` helpers after
calling `Protect`:

```go
decision, err := aj.Protect(r.Context(), r)
if err != nil {
	return err
}

if decision.IP.IsVPN || decision.IP.IsTor {
	http.Error(w, "VPN traffic not allowed", http.StatusForbidden)
	return
}
if decision.IP.IsRelay {
	// Privacy relay (e.g. Apple Private Relay) — lower risk than a VPN.
	// Allow through with custom handling.
}
```

### Custom local fields

Pass arbitrary values from your application for use in filter expressions:

```go
decision, err := aj.Protect(
	r.Context(),
	r,
	arcjet.WithFilterLocal(map[string]string{
		"userId": currentUser.ID,
		"plan":   currentUser.Plan,
	}),
)
```

These are then available as `local["userId"]` and `local["plan"]` in
expressions:

```go
arcjet.Filter(arcjet.FilterOptions{
	Mode: arcjet.ModeLive,
	Deny: []string{`local["plan"] == "free" && ip.src.country != "US"`},
})
```

`WithFilterLocal` values stay local — they are evaluated by the embedded
WebAssembly runtime and are never sent to Arcjet Cloud.

See the [Request Filters docs](https://docs.arcjet.com/filters),
[IP Geolocation blueprint](https://docs.arcjet.com/blueprints/ip-geolocation),
and [VPN/Proxy Detection
blueprint](https://docs.arcjet.com/blueprints/vpn-proxy-detection) for more
details.

## IP analysis

Arcjet returns IP metadata with every decision — no extra API calls needed.

```go
if decision.IP.IsHosting {
	// Likely a cloud/hosting provider — often suspicious for bots.
	http.Error(w, "Hosting IP blocked", http.StatusForbidden)
	return
}

if decision.IP.IsVPN || decision.IP.IsProxy || decision.IP.IsTor {
	// Apply your policy for anonymized traffic.
}

ip := decision.IP
log.Println(ip.City, ip.CountryName) // geolocation
log.Println(ip.ASN, ip.ASNName)      // ASN / network
log.Println(ip.IsVPN, ip.IsHosting)  // reputation

// Threat is optional because threat intelligence may not be available.
if ip.Threat != nil {
	threat := ip.Threat
	log.Println(threat.RiskLevel, threat.Confidence, threat.Reputation)
	log.Println(threat.IsSafe, threat.NetworkTypes, threat.Activities)
	log.Println(threat.Entities, threat.EntityName, threat.Service)
}
```

Available fields include geolocation (`Latitude`, `Longitude`, `City`,
`Region`, `Country`, `Continent`), network (`ASN`, `ASNName`, `ASNDomain`,
`ASNType`, `ASNCountry`), and reputation (`IsVPN`, `IsProxy`, `IsTor`,
`IsHosting`, `IsRelay`). `Threat`, when present, provides `RiskLevel`,
`Confidence`, `Reputation`, `IsSafe`, `NetworkTypes`, `Activities`, `Entities`,
`EntityName`, and `Service`.

## Arcjet Guard

`arcjet.NewGuardClient` is a lower-level API designed for AI agent tool calls
and background tasks where there is no HTTP request object. It gives you
fine-grained, per-call control over rate limiting, prompt injection detection,
content moderation (via `GuardModerateContent`), sensitive information
detection (via `GuardSensitiveInfo`), and custom rules.
Use `Capture` to record what the application did after a Guard call — visibility
data, never a security decision.

### Migrating to fail-closed Guard

This is a breaking behavior change for direct `Guard` callers. A timeout,
unavailable response, or missing or invalid live-rule verdict now returns
`ConclusionDeny` with `ReasonError`. A missing result could previously look
like an ordinary allow. Inspect `decision.ErrorResults()` and handle any RPC
error alongside the decision.

`GuardAction` blocks by default. Set `OnGuardError: arcjet.OnGuardErrorAllow`
on an individual action to proceed after an eligible availability failure.
A Guard service denial or a known live-rule denial still blocks. HTTP
`Protect` retains its existing failure behavior.

### How it differs from `NewClient`

| | `NewClient` (request protection) | `NewGuardClient` (guard) |
| --- | --- | --- |
| **Designed for** | HTTP request protection | AI agent tool calls, background jobs |
| **Request object** | Required (`Protect(ctx, r, ...)`) | Not needed |
| **Rule binding** | Rules configured once, input via `Protect` options | Rules configured once, bound with input per invocation |
| **Rate limit key** | IP or `WithCharacteristics` | Explicit key string (SHA-256 hashed before sending) |
| **Custom rules** | Not supported | `GuardCustom` |

### Installation

Guard is part of the same `github.com/arcjet/arcjet-go` module — no extra
install required.

### Quick start

Declare the guard client and each rule once at package scope. Call `guard.Guard`
at each specific operation with a **hardcoded** `Label` so the dashboard groups
calls by what they actually are.

```go
package agent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/arcjet/arcjet-go"
)

// Single guard client — reused across calls.
var guard = must(arcjet.NewGuardClient(arcjet.GuardConfig{
	Key: os.Getenv("ARCJET_KEY"),
}))

// Rules configured once. Each rule's Bucket groups its counters server-side.
var (
	userLimit = must(arcjet.GuardTokenBucket(arcjet.GuardTokenBucketOptions{
		Mode:       arcjet.ModeLive,
		RefillRate: 100,
		Interval:   time.Minute,
		Capacity:   1000,
		Bucket:     "agent.user-tokens", // distinct from any Label
	}))
	promptScan = must(arcjet.GuardPromptInjection(arcjet.GuardPromptInjectionOptions{Mode: arcjet.ModeLive}))
)

// GetWeather is an agent tool. Guard at the tool function (or at the
// dispatch arm right before calling it) — never in a generic
// handleToolCall(name, args) wrapper with an interpolated label.
func GetWeather(ctx context.Context, userID, message string) error {
	decision, err := guard.Guard(ctx, arcjet.GuardRequest{
		Label: "tools.get-weather", // hardcoded string, not fmt.Sprintf
		Metadata: arcjet.Metadata{
			"user": map[string]any{"id": userID},
		},
		Rules: []arcjet.GuardRuleInput{
			userLimit.Key(userID, 1),
			promptScan.Text(message),
		},
	})
	if err != nil {
		return fmt.Errorf("guard could not evaluate request: %w", err)
	}
	if decision.IsDenied() {
		// Use the per-rule accessor to recover details — rate limit reset
		// time, prompt injection signal — so the caller knows WHY.
		if r := userLimit.DeniedResult(decision); r != nil {
			return fmt.Errorf("rate limited — resets at unix %d", r.ResetAtUnixSeconds)
		}
		if promptScan.DeniedResult(decision) != nil {
			return errors.New("input flagged as prompt injection")
		}
		return errors.New("blocked")
	}

	// ... do the work.
	return nil
}
```

> **Note:** The `Label` argument should be a hardcoded string like
> `"tools.get-weather"`, not `fmt.Sprintf("tools.%s", name)`. Hardcoded labels
> stay greppable, and the dashboard groups by them. Interpolation produces a
> sea of distinct-looking entries instead of one bucket per operation.

Direct `Guard()` denies when a required evaluation is incomplete. A transport
failure returns `ConclusionDeny`, `ReasonError`, and the original RPC error.
For older clients, `HasFailedOpen()` identifies signaled failed-open results.

An incomplete remote policy or a missing or malformed required verdict also
returns an error denial. Handle the returned error for transport and setup
failures, and execute the action only when the decision allows it.

`Guard()` bounds the service call with a two-second deadline when the context
carries none. Set a deadline on the context to control how long the RPC can
run. An expired RPC returns `DENY` with reason `ERROR` and a non-nil
`*connect.Error` reporting `deadline_exceeded: context deadline exceeded`.

Test it with `connect.CodeOf(err) == connect.CodeDeadlineExceeded`, not with
`errors.Is(err, context.DeadlineExceeded)`. Whether the error unwraps to that
sentinel depends on which side of the RPC observes the expiry first: connect
wraps the sentinel when it builds the error from the local context, and loses
it when it decodes a `deadline_exceeded` status off the wire. The code is set
on both paths. `GuardAction` passes the same error through as the `Err` of a
`*GuardUnavailableError`, so the code check keeps working through the wrapper.

A real `DENY` is a completed policy decision and is distinct from an
unavailable evaluation. Applications commonly alert or retry when
`HasFailedOpen()` is true, while handling a real denial without retrying the
action.

### Remote Guard policies

Remote policies let a Guard label be governed from Arcjet without requiring
every rule to be compiled into the application. Supply an authenticated actor
and explicitly typed inputs with each call; `Rules` may be empty for a
policy-only evaluation.

```go
actor := authenticatedUser.ID // derive from trusted server-side state
decision, err := guard.Guard(ctx, arcjet.GuardRequest{
	Label: "email.sent",
	Actor: &actor,
	Inputs: map[string]arcjet.GuardPolicyInput{
		"recipient": arcjet.GuardPolicyServerString(recipient),
		"allowedRecipients": arcjet.GuardPolicyServerStringList(
			allowedRecipients,
		),
		"body": arcjet.GuardPolicyLocalString(body),
	},
})
```

Server inputs are sent to Arcjet as their declared type. Local strings remain
in process: the SDK sends a domain-separated SHA-256 digest and, when required
by the policy, locally computed sensitive-information evidence containing only
entity types and offsets. The digest supports correlation; it is not
anonymization and low-entropy values may still be guessable.

Remote rule results are exposed through `decision.PolicyResults`, separately
from positional SDK rule `decision.Results`. An incomplete or unavailable
required remote policy blocks the action by default.

A policy that uses a server-side detector reports it on the `GuardPolicyResult`
with `Execution` set to `arcjet.GuardRuleExecutionServer`:

- `SensitiveInfo` (type `GuardRuleTypeSensitiveInfo`, reason
  `ReasonSensitiveInfo`) is a sensitive-information detection that Arcjet ran,
  so Arcjet received the value. It has the same shape as `LocalSensitiveInfo`,
  which reports a detection that ran in your process, plus optional `Billing`
  in `text_units`.
- `IPThreat` (type `GuardRuleTypeIPThreat`, reason `ReasonIPThreat`) is the IP
  threat assessment of the destinations the call would contact. It carries
  `Detected` (the worst destination scored high or critical), `RiskLevel`,
  `Reputation`, `Activities`, `Host` and `IP`. `Host` is empty when nothing
  scored above `"none"`.

```go
for _, result := range decision.PolicyResults {
	switch {
	case result.SensitiveInfo != nil:
		log.Printf("server sensitive info detected=%v types=%v",
			result.SensitiveInfo.Detected,
			result.SensitiveInfo.DetectedEntityTypes)
	case result.IPThreat != nil:
		log.Printf("destination %s (%s) risk=%s",
			result.IPThreat.Host, result.IPThreat.IP, result.IPThreat.RiskLevel)
	}
}
```

### Rate limiting

Token bucket, fixed window, and sliding window algorithms are available.
Configure the rule once, then call `.Key(key, requested)` with a key and
optional requested count for each invocation.

Every guard rate-limit rule requires an explicit `Key` at call time. There is
no IP fallback — guard runs where there is no HTTP context. When there is no
per-user context (e.g. a stdio MCP server or a single-tenant worker), pick a
stable identifier such as the deployment name or `"default"` and add a comment
explaining why.

#### Token bucket

```go
userLimit, err := arcjet.GuardTokenBucket(arcjet.GuardTokenBucketOptions{
	Mode:       arcjet.ModeLive,
	RefillRate: 100,         // tokens added per interval
	Interval:   time.Minute, // refill interval
	Capacity:   1000,        // maximum bucket capacity
	Bucket:     "agent.user-tokens",
})

// At call time:
decision, err := guard.Guard(ctx, arcjet.GuardRequest{
	Label: "tools.get-weather",
	Rules: []arcjet.GuardRuleInput{userLimit.Key(userID, 5)},
})
```

#### Fixed window

```go
teamLimit, err := arcjet.GuardFixedWindow(arcjet.GuardFixedWindowOptions{
	Mode:        arcjet.ModeLive,
	Window:      time.Hour,
	MaxRequests: 1000,
	Bucket:      "api.search",
})

decision, err := guard.Guard(ctx, arcjet.GuardRequest{
	Label: "api.search",
	Rules: []arcjet.GuardRuleInput{teamLimit.Key(teamID, 1)},
})
```

#### Sliding window

```go
apiLimit, err := arcjet.GuardSlidingWindow(arcjet.GuardSlidingWindowOptions{
	Mode:        arcjet.ModeLive,
	Interval:    time.Minute,
	MaxRequests: 500,
	Bucket:      "api.query",
})

decision, err := guard.Guard(ctx, arcjet.GuardRequest{
	Label: "api.query",
	Rules: []arcjet.GuardRuleInput{apiLimit.Key(userID, 1)},
})
```

### Prompt injection detection

Use on any untrusted text before it reaches a model or tool argument — and on
tool call *results* when the tool fetches content from untrusted sources.

```go
promptScan, err := arcjet.GuardPromptInjection(arcjet.GuardPromptInjectionOptions{Mode: arcjet.ModeLive})

decision, err := guard.Guard(ctx, arcjet.GuardRequest{
	Label: "tools.get-weather",
	Rules: []arcjet.GuardRuleInput{promptScan.Text(userMessage)},
})

if err != nil {
	log.Printf("arcjet guard: %v", err)
}
if decision.HasFailedOpen() {
	return errors.New("guard unavailable; refusing to send input to the model")
}
if err != nil {
	return fmt.Errorf("guard could not evaluate request: %w", err)
}
if decision.IsDenied() && decision.Reason == arcjet.ReasonPromptInjection {
	return errors.New("prompt injection detected")
}

// Billing is optional. Prompt injection usage is measured in tokens.
if result := promptScan.Result(decision); result != nil && result.Billing != nil {
	fmt.Printf("charged %d %s\n", result.Billing.Count, result.Billing.Unit)
}
```

Guard prompt injection billing uses the `tokens` unit. Billing is a pointer and
can be nil when usage data is not returned; check it before reading `Unit` or
`Count`.

### Content moderation

Use on untrusted text to detect and block disallowed content before it reaches a
model, tool, or user-facing output.

```go
moderation, err := arcjet.GuardModerateContent(arcjet.GuardModerateContentOptions{Mode: arcjet.ModeLive})

decision, err := guard.Guard(ctx, arcjet.GuardRequest{
	Label: "tools.generate",
	Rules: []arcjet.GuardRuleInput{moderation.Text(userMessage)},
})

if decision.IsDenied() && decision.Reason == arcjet.ReasonModerateContent {
	return errors.New("content flagged by moderation")
}

// Billing is optional. Content moderation usage is measured in text_units.
if result := moderation.Result(decision); result != nil && result.Billing != nil {
	fmt.Printf("charged %d %s\n", result.Billing.Count, result.Billing.Unit)
}
```

The result is a binary `Detected` verdict plus optional `Billing` in
`text_units`. Billing is a pointer and can be nil when usage data is not
returned; check it before reading `Unit` or `Count`.

### Guard sensitive information detection

Use on text an agent is about to send or store – a tool argument, an outgoing
message, a model response – to block personal information. Detection runs
on-device with the
[Rampart backend](#sensitive-information-detection); only a SHA-256 hash of the
text and the locally computed result are sent to Arcjet. Create the backend once
at startup and pass it to both the client (for remote policies) and the rule:

```go
backend, err := rampart.New(rampart.Options{})
if err != nil {
	log.Fatal(err)
}

guard, err := arcjet.NewGuardClient(arcjet.GuardConfig{
	Key:                  arcjetKey,
	SensitiveInfoBackend: backend,
})

piiScan, err := arcjet.GuardSensitiveInfo(arcjet.GuardSensitiveInfoOptions{
	Mode:    arcjet.ModeLive,
	Deny:    rampart.Entities(),
	Backend: backend,
})

decision, err := guard.Guard(ctx, arcjet.GuardRequest{
	Label: "tools.send-email",
	Rules: []arcjet.GuardRuleInput{piiScan.Text(emailBody)},
})

if decision.IsDenied() && decision.Reason == arcjet.ReasonSensitiveInfo {
	if result := piiScan.Result(decision); result != nil {
		return fmt.Errorf("remove personal information: %v", result.DetectedEntityTypes)
	}
}
```

### Custom rules

Define custom local rules with `GuardCustom`. The evaluation function runs in
your process — Arcjet never executes it. The `Input` map you pass at call time
is submitted to Arcjet alongside the function's `Conclusion` and any opaque
`Data`, so the dashboard can show what the rule saw. Do not pass raw secrets
or unhashed PII through `Input`; hash or redact first if the inputs are
sensitive.

```go
topicRule, err := arcjet.GuardCustom(arcjet.GuardCustomOptions{
	Mode:   arcjet.ModeLive,
	Config: map[string]string{"blocked_topic": "weapons"},
	Func: func(ctx context.Context, input map[string]string) (arcjet.GuardCustomResult, error) {
		if input["topic"] == "weapons" {
			return arcjet.GuardCustomResult{
				Conclusion: arcjet.ConclusionDeny,
				Data:       map[string]string{"matched": input["topic"]},
			}, nil
		}
		return arcjet.GuardCustomResult{Conclusion: arcjet.ConclusionAllow}, nil
	},
})

decision, err := guard.Guard(ctx, arcjet.GuardRequest{
	Label: "content",
	Rules: []arcjet.GuardRuleInput{
		topicRule.Input(map[string]string{"topic": userTopic}),
	},
})
```

### Per-rule results

`decision.Results` contains one entry per rule invocation, with typed result
details for inspection:

```go
for _, result := range decision.Results {
	switch {
	case result.TokenBucket != nil:
		log.Printf("rate limit: %d / %d remaining; resets at %d",
			result.TokenBucket.RemainingTokens,
			result.TokenBucket.MaxTokens,
			result.TokenBucket.ResetAtUnixSeconds)
	case result.PromptInjection != nil:
		log.Printf("prompt injection detected=%v", result.PromptInjection.Detected)
	case result.ModerateContent != nil:
		// Detected is authoritative; DetectedCategories (such as
		// arcjet.ModerationCategoryHateSpeech) can be empty, for example
		// from an older server. Scores are never returned.
		log.Printf("content moderation detected=%v categories=%v",
			result.ModerateContent.Detected,
			result.ModerateContent.DetectedCategories)
	case result.LocalSensitiveInfo != nil:
		log.Printf("sensitive info detected=%v types=%v",
			result.LocalSensitiveInfo.Detected,
			result.LocalSensitiveInfo.DetectedEntityTypes)
	}
	if result.IsDenied() {
		log.Printf("denied by %s", result.Reason)
	}
}
```

### Decision API

```go
decision, err := guard.Guard(ctx, arcjet.GuardRequest{
	Label: "tools.get-weather",
	Rules: []arcjet.GuardRuleInput{userLimit.Key(userID, 5)},
})

// Layer 1: conclusion and reason.
decision.Conclusion // arcjet.ConclusionAllow or arcjet.ConclusionDeny
decision.Reason     // arcjet.ReasonRateLimit, ReasonPromptInjection, etc.

// Layer 2: error/warning detection.
decision.HasFailedOpen() // true if ALLOW only because a rule/decision could not be processed (fail-closed gate)
decision.ErrorResults()  // results that errored (rules or the decision that could not be processed)
decision.Warnings        // decision-level diagnostics (e.g. an invalid metadata key that was stripped)

// Layer 3: per-rule results (see "Per-rule results" above).
for _, result := range decision.Results {
	log.Println(result.Type, result.Conclusion)
}
```

### Errors and warnings

Guard distinguishes two kinds of out-of-band signal on a decision: **errors**
(a rule or the decision could not be processed — the security signal is
degraded) and **warnings** (the decision was processed correctly but something
should be fixed, e.g. an invalid metadata key that was stripped).

On a transport failure, `Guard` returns `DENY` with reason `ERROR`, a
synthetic errored result, and the RPC error. Invalid API usage can return the
zero decision and an error, so handle `err` before acting on the decision.
`HasFailedOpen()` remains available to recognize older fail-open decisions.

`GuardAction` blocks on incomplete required checks by default. To continue on
eligible availability failures, explicitly set `OnGuardErrorAllow` for the
action. Service denials and known live-rule denials still block.

#### `ErrorResults()` — inspect what errored

Returns the results that could not be processed, each carrying an `*ArcjetError`
with a `Code` and `Message`. Empty when nothing errored:

```go
for _, r := range decision.ErrorResults() {
	log.Printf("rule errored (config %s): [%s] %s",
		r.ConfigID, r.Error.Code, r.Error.Message)
}
```

`decision.Err()` is a shortcut that returns the first errored result's
underlying `ArcjetError` (or nil). Match a specific code with `errors.Is`:

```go
if errors.Is(decision.Err(), arcjet.ArcjetError{Code: "TRANSPORT_ERROR"}) {
	// the Decide service was unreachable
}
```

#### `Warnings` — request-validation diagnostics

Informational; the decision is still valid and warnings never change the
conclusion. Log them so the configuration gets fixed, but don't block on them:

```go
for _, w := range decision.Warnings {
	log.Printf("arcjet guard warning: [%s] %s", w.Code, w.Message)
}
```

### Agent helpers

`GuardAction` runs a function only if policy allows it. It is the Go
counterpart of `guardAction` in `@arcjet/guard` and `guard_action` in
`arcjet.guard`.

```go
out, err := arcjet.GuardAction(ctx, guard, arcjet.GuardActionPolicy{
	Action: "refund.issued", // hardcoded label, also the capture name
	Actor:  userID,
	Rules:  []arcjet.GuardRuleInput{refundLimit.Key(userID, 1)},
	Metadata: arcjet.SecurityMetadata{
		User:          userID,
		Reversibility: "irreversible",
	}.Metadata(),
}, func(ctx context.Context) (Receipt, error) {
	return refundPayment(ctx, paymentID)
})

var denied *arcjet.GuardDeniedError
var unavailable *arcjet.GuardUnavailableError
switch {
case errors.As(err, &denied):
	// Policy evaluated and said no. Do not retry.
	reportPolicyDenial(denied.Decision.Reason)
case errors.As(err, &unavailable):
	// Policy could not be evaluated and the helper failed closed.
	alertOperator(unavailable)
	queueForRetry(paymentID)
case err != nil:
	// The wrapped function itself failed.
	return err
default:
	// Allowed, and the function ran.
	recordReceipt(out)
}
```

Guard is reached on every path that evaluates policy, even with no rules, so
a remote policy configured for the label still applies. The helper records one
capture event per call whose metadata `outcome` is `success`, `degraded`,
`denied`, `error`, or `unavailable`.

`GuardAction` bounds its Guard call with a two second deadline when the
context carries none, matching `Protect`. A `Resolve` hook runs before that
deadline is applied, so a hook that blocks is the caller's to bound. The bound
here covers the whole Guard call, local evaluation included, which is the
budget a fail-closed action wants; `Guard` on its own bounds the service call
only.

**Fail closed by default.** When policy cannot be evaluated, `GuardAction`
returns `*GuardUnavailableError` without running the function. That covers a
transport failure, a deadline, a rule error, a programmer error such as an
invalid label, a decision that failed open, and any decision that is not a
clean `ALLOW`, including a conclusion this SDK does not recognise.

`OnGuardError: arcjet.OnGuardErrorAllow` runs the function anyway, but it
covers availability only. A request `Guard` could not use at all — a nil
client, an invalid label, a nil or unbindable rule, an invalid policy input,
or a request that cannot be encoded — is denied whatever `OnGuardError` is
set to, because the action would otherwise run under policy that never ran.
Those errors wrap `ErrGuardMisconfigured` alongside their specific cause. The
capture
outcome is then `degraded`. A `DENY` always blocks and returns
`*GuardDeniedError`, whatever the setting. The two errors are distinct on
purpose: a denial is a completed decision; an unavailable evaluation is one
the SDK will not act on, whether or not a degraded decision came back.

**Correlation.** Put a request or job ID on the context once and every
helper call in that context joins one Sequence in the Arcjet console:

```go
ctx = arcjet.ContextWithCorrelationID(ctx, requestID)
```

`GuardActionPolicy.CorrelationID` overrides the context. `Guard` and
`Capture` never read the context; pass the ID to them explicitly. Nothing in
the SDK generates a correlation ID: derive it from an ID you already have.

**Model-facing denials.** When the caller is a model rather than your own
code, return `arcjet.NewGuardDenialResult(denied.Decision)` as the tool's
result. Its JSON fields (`arcjetDenied`, `reason`, `message`, `retryable`,
`retryAfterSeconds`) match the JavaScript and Python SDKs. Use
`arcjet.NewGuardUnavailableResult()` for the unavailable case; it always sets
`retryAfterSeconds` to 5, since there is no decision to derive a hint from.
For Microsoft Agent Framework tools, see the
[`agentframework`](agentframework/README.md) module.

#### `GuardActionPolicy` parameter reference

| Field | Type | Description |
| --- | --- | --- |
| `Action` | `string` | Hardcoded label sent to Guard and used as the capture event name (required) |
| `Actor` | `string` | Optional actor identity available to remote policies; empty means unset |
| `Inputs` | `map[string]arcjet.GuardPolicyInput` | Typed values exposed to remote policies |
| `Rules` | `[]arcjet.GuardRuleInput` | Bound rule inputs; may be empty, since Guard is still reached because remote policy is selected by `Action` |
| `Resolve` | `func(context.Context) (arcjet.GuardActionInputs, error)` | Computes `Actor`, `Inputs`, and `Rules` per call, replacing the static fields above. An error here counts as unevaluated policy, so it fails the action closed by default |
| `Metadata` | `arcjet.Metadata` | Attached to the Guard call and to the capture event; see [Metadata](#metadata). The capture event's `outcome` key is written by `GuardAction` and overrides any caller value of that name |
| `CorrelationID` | `string` | Overrides the correlation ID carried by the context |
| `OnGuardError` | `arcjet.OnGuardError` | Fail closed (`OnGuardErrorDeny`, the zero value) or fail open (`OnGuardErrorAllow`) when policy cannot be evaluated |

### `Guard` parameter reference

| Field | Type | Description |
| --- | --- | --- |
| `Rules` | `[]arcjet.GuardRuleInput` | Bound rule inputs; may be empty, since Guard is still reached because remote policy is selected by `Label` |
| `Label` | `string` | Hardcoded label identifying this guard call (required) |
| `Metadata` | `arcjet.Metadata` | Optional structured metadata — see [Metadata](#metadata) |
| `CorrelationID` | `string` | Opaque id correlating this call with other `Guard`/`Protect` calls |

### Capture

Use `Capture` to record a fact about what your application did. Captures are
visibility data, never security decisions — they do not affect `Guard` or
`Protect` conclusions, and they never set `HasFailedOpen()`.

```go
guard.Capture(arcjet.CaptureEvent{
	Action:        "refund.issued", // resource.verb, past tense
	CorrelationID: runID,
	DecisionID:    decision.ID,
	Metadata: arcjet.Metadata{
		"invoice":  map[string]any{"id": "inv_123", "amount": 4200},
		"refunded": true,
	},
})
```

`Action` is required. Convention is `"resource.verb"` in the past tense
(for example `"refund.issued"`). An empty action drops the event. Optional
fields: `CorrelationID`, `DecisionID`, `Metadata`, and `OccurredAt` (zero
means now). Every event is sent with source `"sdk"`.

Capture is best-effort and never blocks or returns an error. The SDK keeps a
bounded in-memory queue (1000 events), sends batches of up to 50 on size or a
100 ms delay, drops the newest event when the queue is full, and never retries
a failed batch.

Call `Flush` during graceful shutdown so the final batch is not lost:

```go
ctx, cancel := context.WithTimeout(context.Background(), time.Second)
defer cancel()
guard.Flush(ctx) // one-second deadline if ctx has none
_ = guard.Close(ctx)
```

`Flush` is optional, repeatable, and does not close the client. If its
deadline expires, remaining events belonging to that flush are dropped and
the client stays usable. `Close` flushes first, then releases local wasm. The
compiled wasm stays cached for the life of the process, so a later client
reuses it.

Metadata has the same nested-JSON shape and limits as `Guard`. A dropped key
travels with the event as `local_warnings`. A capture that is dropped before
it is sent (empty action, full queue) can only be observed locally — there is
no decision to carry a warning.

### Metadata

`Guard`, `Protect`, and every guard rule accept `Metadata`: an
`arcjet.Metadata` (a `map[string]any`) whose values may be **any
JSON-serializable value**, including nested maps and slices. It is attached to
the decision for correlation and analytics. `arcjet.SecurityMetadata` gives
the actor/resource/reversibility fields a shared vocabulary across `Guard`,
`GuardAction`, and `Capture`; call its `Metadata()` method to get an
`arcjet.Metadata` with the non-empty fields.

```go
decision, err := guard.Guard(ctx, arcjet.GuardRequest{
	Label: "tools.get-weather",
	Metadata: arcjet.Metadata{
		"user":        map[string]any{"id": userID, "plan": "pro"},
		"toolName":    "get_weather",
		"duration_ms": 160,
		"success":     true,
	},
	Rules: []arcjet.GuardRuleInput{userLimit.Key(userID, 1)},
})
```

Each top-level value is JSON-encoded by the SDK and stored verbatim, so an exact
`int64` survives. Server-enforced limits:

| Limit | Value | Over the limit |
| --- | --- | --- |
| Top-level keys | 128 | Extra keys dropped |
| Serialized bytes / value | 4 KiB | That key dropped |
| Nesting depth / value | 10 | That key dropped |
| Key names | letters, digits, `-`, `.`, `_` | That key dropped |

Nothing here can fail a call or change a decision — metadata is excluded from
fingerprinting and from the decision cache key. Every dropped key is reported:
server-side drops arrive on `decision.Warnings`, one per key, and the SDK adds a
single warning naming every key it could not encode (a channel, a func, a cycle,
`NaN`, or a string holding invalid UTF-8).

The SDK also drops keys once one request's metadata exceeds 768 KiB in total
(`arcjet.MaxMetadataBytes`, keys plus JSON-encoded values, counted before
compression). That ceiling sits well above anything the server would accept and
exists only so oversized metadata cannot push a request past the 1 MiB protocol
limit, where it would be rejected.

Metadata is untrusted and is not redacted — do not put secrets or PII in it.

Rule-level metadata is merged with `Guard`-level metadata shallowly: a duplicate
key's whole value is replaced, never deep-merged.

Go maps have no insertion order, so keys are processed in sorted order. That
makes which keys survive an over-limit blob reproducible, but it differs from the
JavaScript and Python SDKs, which preserve insertion order.

### DRY_RUN mode

All guard rules accept a `Mode` parameter. Use `arcjet.ModeDryRun` to evaluate
rules without blocking:

```go
userLimit, err := arcjet.GuardTokenBucket(arcjet.GuardTokenBucketOptions{
	Mode:       arcjet.ModeDryRun,
	RefillRate: 10,
	Interval:   time.Minute,
	Capacity:   100,
	Bucket:     "agent.user-tokens",
})
```

## Best practices

### Single-instance pattern

Create one Arcjet client at startup and reuse it across all handlers:

```go
// Good — one instance, created once at package scope.
var aj = must(arcjet.NewClient(arcjet.Config{Key: arcjetKey, Rules: []arcjet.Rule{...}}))

// Bad — new client per request wastes resources and creates a new HTTP/2
// connection each time.
func handler(w http.ResponseWriter, r *http.Request) {
	aj, _ := arcjet.NewClient(arcjet.Config{...}) // don't do this
}
```

### Shared client in its own package

For larger projects, put the client in its own package (e.g.
`internal/security/arcjet.go`) and import it from handlers. Always include
`Shield` as a base rule, then layer route-specific rules with `WithRule`:

```go
// internal/security/arcjet.go
package security

import (
	"os"

	"github.com/arcjet/arcjet-go"
)

var Client = must(arcjet.NewClient(arcjet.Config{
	Key: os.Getenv("ARCJET_KEY"),
	Rules: []arcjet.Rule{
		arcjet.Shield(arcjet.ShieldOptions{Mode: arcjet.ModeLive}),
		arcjet.DetectBot(arcjet.BotOptions{Mode: arcjet.ModeLive, Allow: []string{}}),
	},
}))
```

```go
// internal/http/chat.go
package http

import (
	"log"
	"net/http"
	"time"

	"github.com/arcjet/arcjet-go"
	"example.com/app/internal/security"
)

// Layer per-route rules without mutating the shared client. WithRule
// validates and pre-builds the rule's wire form, so it returns an error
// for misconfigured rules — keep the call at package scope so a bad rule
// fails at startup instead of on the first request.
var chatClient = must(security.Client.WithRule(arcjet.TokenBucket(arcjet.TokenBucketOptions{
	Mode:            arcjet.ModeLive,
	Characteristics: []string{"userId"},
	RefillRate:      100,
	Interval:        time.Minute,
	Capacity:        1000,
})))

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}
```

`WithRule` returns a copy — the original client is left unchanged, so the same
base instance can be specialised for many routes.

### DRY_RUN mode for testing

Use `arcjet.ModeDryRun` to test rules without blocking traffic. Decisions are
logged but requests are allowed through:

```go
arcjet.DetectBot(arcjet.BotOptions{Mode: arcjet.ModeDryRun, Allow: []string{}})
arcjet.TokenBucket(arcjet.TokenBucketOptions{
	Mode:       arcjet.ModeDryRun,
	RefillRate: 5,
	Interval:   10 * time.Second,
	Capacity:   10,
})
```

### Proxy configuration

When running behind a load balancer or reverse proxy, configure trusted IPs so
Arcjet resolves the real client IP from `X-Forwarded-For`:

```go
aj, err := arcjet.NewClient(arcjet.Config{
	Key:     arcjetKey,
	Rules:   []arcjet.Rule{...},
	Proxies: []string{"10.0.1.0/24", "10.0.0.5"},
})
```

List the address each proxy connects from, including the one that connects to
your app. Use narrow ranges: any host in them can set the client IP. Each proxy
must append to or overwrite `X-Forwarded-For`, because Arcjet can't detect one
that passes on a client's value.

If a proxy or CDN connects from a public address that you didn't list, Arcjet uses
the proxy's address, so all of its users share the same rate limits. The same
happens when a listed proxy sends no usable `X-Forwarded-For`, because Arcjet
doesn't read headers such as `X-Real-IP` from it.

If Arcjet finds no public address, it uses the private address or proxy address
it has, and reports it as verified. Call `client.ClientIPDetails(request)` to check.

### Outbound proxy

Requests to the Arcjet API are routed through an outbound proxy automatically
when the standard `HTTP_PROXY`, `HTTPS_PROXY`, and `NO_PROXY` environment
variables (or their lowercase equivalents) are set. This works out of the box
because the default `http.Client` uses `http.DefaultTransport`, which resolves
proxies via [`http.ProxyFromEnvironment`](https://pkg.go.dev/net/http#ProxyFromEnvironment).

```sh
export HTTPS_PROXY=http://proxy.internal:3128
export NO_PROXY=localhost,127.0.0.1
```

If you supply a custom `Config.HTTPClient` with its own `Transport`, set
`Proxy: http.ProxyFromEnvironment` to keep this behavior:

```go
aj, err := arcjet.NewClient(arcjet.Config{
	Key:   arcjetKey,
	Rules: []arcjet.Rule{...},
	HTTPClient: &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyFromEnvironment},
	},
})
```

### Hosting platform

When deployed on a managed hosting platform, Arcjet reads the client IP from
that platform's signed headers. Fly.io, Vercel, Render, Firebase, Railway, and
Cloudflare Pages are auto-detected from their environment variables. If your
service runs behind a platform that isn't auto-detected — most importantly a Go
origin behind the **Cloudflare CDN**, which doesn't set `CF_PAGES` — set
`Config.Platform` explicitly so Arcjet trusts the platform header (e.g.
`CF-Connecting-IP`) instead of guessing:

```go
aj, err := arcjet.NewClient(arcjet.Config{
	Key:      arcjetKey,
	Rules:    []arcjet.Rule{...},
	Platform: arcjet.PlatformCloudflare,
})
```

`NewClient` returns `ErrInvalidPlatform` for an unrecognized value.

Arcjet trusts the platform's header on every request, so make sure that clients
can't bypass the platform's proxy. `Config.Proxies` doesn't apply to headers that
hold a single address, such as `Fly-Client-IP`. If you put your own proxy in front
of the platform, pass the client IP with `WithIPSrc`.

### `Protect` parameter reference

All options are optional and passed alongside the `*http.Request`:

| Option                                     | Used by                                            |
| ------------------------------------------ | -------------------------------------------------- |
| `WithRequested(int)`                       | Token bucket rate limit                            |
| `WithCharacteristic(key, value string)`    | Rate limiting — single key/value                   |
| `WithCharacteristics(map[string]string)`   | Rate limiting (values for keys declared in rules)  |
| `WithDetectPromptInjectionMessage(string)` | Prompt injection detection                         |
| `WithSensitiveInfoValue(string)`           | Sensitive information detection (text scanned locally)            |
| `WithEmail(string)`                        | Email validation                                   |
| `WithFilterLocal(map[string]string)`       | Request filters using `local["field"]` expressions |
| `WithIPSrc(string)`                        | Manual IP override (advanced)                      |
| `WithBody([]byte)`                         | Request body override                              |
| `WithExtra(map[string]string)`             | Additional fields sent to Arcjet                   |

### Decision response

```go
decision, err := aj.Protect(r.Context(), r)

// Top-level checks.
decision.IsDenied()    // true if any LIVE rule denied the request
decision.IsAllowed()   // true if Arcjet allowed the request (false on an error)
decision.IsErrored()   // true if Arcjet encountered an error

// Branch on reason for actionable error responses. Only branch on reasons that
// produce a different response — a SHIELD arm returning 403 when the default
// already returns 403 is dead code.
switch {
case decision.Reason.IsRateLimit():
	log.Println(decision.Reason.RateLimit.Remaining)
case decision.Reason.IsBot():
	log.Println(decision.Reason.Bot.Denied)
}

// Per-rule results.
for _, result := range decision.Results {
	log.Println(result.Reason.Type, result.Conclusion)
}
```

### Error handling

`Protect` is designed to fail open: if the service is unavailable, it returns
an `ERROR` decision together with the error. An `ERROR` decision is neither
allowed nor denied (`IsErrored()` is true, `IsAllowed()` and `IsDenied()` are
false), so code that blocks only when `IsDenied()` is true lets the request
through, and code that serves only when `IsAllowed()` is true blocks it. Check
for errors explicitly if your use case requires it:

```go
decision, err := aj.Protect(r.Context(), r)
if err != nil {
	// Arcjet service error — fail open or apply fallback policy.
	log.Printf("arcjet: %v", err)
} else if decision.IsDenied() {
	http.Error(w, "Denied", http.StatusForbidden)
	return
}
```

Configuration and validation errors wrap exported sentinels so they can be
detected with `errors.Is`:

```go
aj, err := arcjet.NewClient(arcjet.Config{Key: ""})
if errors.Is(err, arcjet.ErrMissingKey) {
	log.Fatal("set ARCJET_KEY in your environment")
}
```

Available sentinels: `ErrMissingKey`, `ErrNilClient`, `ErrNilRequest`,
`ErrNilRule`, `ErrInvalidMode`, `ErrAllowDenyConflict`, `ErrInvalidProxy`,
`ErrInvalidLabel`, `ErrInvalidRateLimit`, `ErrEmptyKey`, `ErrMissingFunc`,
`ErrInvalidWasm`, `ErrWasmClosed`, `ErrWasmExportNotFound`, `ErrEmptyResponse`,
`ErrGuardMisconfigured`, `ErrNilAction`.

`ErrGuardMisconfigured` is joined to the specific cause on a Guard request
that could not be used at all, so `errors.Is` finds either. `GuardAction`
denies on that class whatever `OnGuardError` is set to.

Remote and per-rule errors are surfaced as `ArcjetError` values with a `Code`
field. Match a specific server error code with `errors.Is`:

```go
if errors.Is(err, arcjet.ArcjetError{Code: "AJ1100"}) {
	// handle a specific Arcjet error code
}
```

`Decision.Err()` and `GuardDecision.Err()` return the underlying `ArcjetError`
(or `nil`) when the decision errored — useful for bubbling Arcjet errors out
of helpers.

## Verify decisions

After wiring up protection, confirm it is actually firing. There is no shortcut
to seeing a real decision — trigger one, then check the platform.

1. Build and start the app (`go build ./... && ./your-app`).
2. Trigger a real request, e.g. `curl http://localhost:3000/chat`. To trip a
   rate limit, loop the call:
   ```sh
   for i in {1..50}; do curl -s -o /dev/null -w "%{http_code}\n" http://localhost:3000/chat; done
   ```
   For guard calls, invoke the protected function directly (`go run ./cmd/agent-smoketest`)
   rather than trying to `curl` something — there is no HTTP surface.
3. Confirm the decision via the Arcjet CLI:
   ```sh
   arcjet requests list --site-id <id>   # request protection
   arcjet guards list --site-id <id>     # guard
   arcjet requests explain --site-id <id> --request-id <id>
   ```

The dashboard at [app.arcjet.com](https://app.arcjet.com) shows the same data
with filtering and history.

## Gotchas

- **Wrong client**: `NewClient` is for HTTP routes; `NewGuardClient` is for
  non-HTTP code (tool calls, MCP servers, queue workers, background jobs).
  Using the wrong one is the most common mistake — MCP "servers" don't receive
  HTTP requests, so they use `NewGuardClient`.
- **Wrong placement**: `Protect` belongs inside each handler, not in generic
  middleware that wraps every request including static assets.
- **Wrong layer for `Guard`**: don't put `guard.Guard` in a
  `handleToolCall(name, args)` dispatcher. Put it inside each specific tool
  function (or the dispatch arm right before the call) so the `Label` and
  `Metadata` can be hardcoded.
- **Interpolated labels**: `Label: fmt.Sprintf("tools.%s", name)` defeats the
  dashboard grouping. Use a hardcoded string per tool.
- **Double-counting**: calling `Protect` or `Guard` multiple times for the same
  operation counts against rate limits multiple times.
- **Hardcoded keys**: never hardcode `ARCJET_KEY` — read it from the
  environment. Don't commit it to source.

## Support

This repository follows the [Arcjet Support
Policy](https://docs.arcjet.com/support).

## Security

This repository follows the [Arcjet Security
Policy](https://docs.arcjet.com/security).

## License

Licensed under the [Apache License, Version
2.0](http://www.apache.org/licenses/LICENSE-2.0).
