// Package guestconfig holds the wazero runtime configuration shared by the
// bundled wasm guests in internal/local/jsreq and internal/local/redact.
package guestconfig

import "github.com/tetratelabs/wazero"

// MemoryLimitPages caps the linear memory of each guest instance, in 64 KiB
// wasm pages: 16384 pages is 1 GiB, a quarter of the 4 GiB a wasm32 guest
// could otherwise grow to in the host process.
//
// Guest memory grows with the text scanned, so this limit sets the largest
// text a DetectSensitiveInfo or Redact call can handle; a larger one returns
// an error. The sensitive-info rules never pass DetectSensitiveInfo more than
// arcjet.BundledSensitiveInfoMaxInputChars characters, a sixteenth of the
// most that scans under this limit. Redact has no such limit. Measured peak memory after
// one call on a fresh instance, for 8 MiB of text:
//
//   - prose mixed with emails, card numbers, phone numbers and IP addresses:
//     1458 pages (DetectSensitiveInfo), 1497 pages (Redact)
//   - plain English prose: 2467 and 2448 pages
//   - single-letter words separated by spaces, the densest input measured:
//     4773 and 4754 pages
//
// Peak memory rises with text length for each shape, and steps up where the
// guest doubles a buffer. Under this limit the largest text that succeeds, to
// within 16 KiB, is about 16.0 MiB (16,775,168 bytes) of single-letter words,
// 45.3 MiB of plain prose and 66.5 MiB of the mixed text, for either call; a
// call past that fails with a wasm trap. Counted in characters,
// DetectSensitiveInfo on one-character words fails past about 16.0 million
// whatever their width in bytes: ASCII, two- and three-byte runes, emoji, and
// invalid bytes scanned as Latin-1 all stop at the same count.
const MemoryLimitPages = 16384

// compilationCache holds every guest compiled in this process, the js_req
// guest and the redact guest alike, so a factory built after the first
// compile of the same guest and configuration reuses the compiled code. The
// cache does not serialize compilation: factories built at the same time
// before the first compile finishes may each compile. Closing a factory does
// not free the compiled code; it stays cached for the life of the process.
//
// The two configurations compile the same guest into different code, and
// both share this cache safely: wazero includes CloseOnContextDone in the
// module ID it caches a compiled module under.
var compilationCache = wazero.NewCompilationCache()

// RuntimeConfig returns the wazero runtime configuration for a guest factory
// whose calls are short and run on every request, such as fingerprinting and
// bot, email and filter rules. It caps memory but does not stop a call when
// its context is done: see [CancellableRuntimeConfig] for the cost.
func RuntimeConfig() wazero.RuntimeConfig {
	return wazero.NewRuntimeConfig().
		WithMemoryLimitPages(MemoryLimitPages).
		WithCompilationCache(compilationCache)
}

// CancellableRuntimeConfig returns [RuntimeConfig] with CloseOnContextDone, for
// a guest factory that scans caller-supplied text, whose calls can run for
// seconds.
//
// CloseOnContextDone makes a call stop when its context is done, so the
// caller's deadline or cancellation also stops a long scan or a guest that
// loops. Stopping a call closes the instance it ran on. Every caller
// instantiates a fresh instance per call and closes it afterwards, so this
// only closes an instance that was going to be discarded.
//
// The guest then checks for cancellation in every loop, which makes
// loop-heavy calls slower: fingerprinting a request with 200 headers and 200
// cookies took about three times as long, and with 16,000 of each about eight
// times. That is why [RuntimeConfig] leaves it off.
func CancellableRuntimeConfig() wazero.RuntimeConfig {
	return RuntimeConfig().WithCloseOnContextDone(true)
}
