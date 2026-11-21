// Package guestconfig holds the wazero runtime configuration shared by the
// bundled wasm guests in internal/local/jsreq and internal/local/redact.
package guestconfig

import "github.com/tetratelabs/wazero"

// MemoryLimitPages caps the linear memory of each guest instance, in 64 KiB
// wasm pages: 16384 pages is 1 GiB, a quarter of the 4 GiB a wasm32 guest
// could otherwise grow to in the host process.
//
// Guest memory grows with the text scanned, and local evaluation scans
// whatever text the caller passes, so this limit sets the largest text a
// DetectSensitiveInfo or Redact call can handle; a larger one returns an
// error. Measured peak memory after one call on a fresh instance, for 8 MiB
// of text:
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
// call past that fails with a wasm trap.
const MemoryLimitPages = 16384

// RuntimeConfig returns the wazero runtime configuration for a guest factory.
//
// CloseOnContextDone makes a call stop when its context is done, so the
// caller's deadline or cancellation also stops a guest that loops. Stopping a
// call closes the instance it ran on. Every caller instantiates a fresh
// instance per call and closes it afterwards, so this only closes an instance
// that was going to be discarded.
func RuntimeConfig() wazero.RuntimeConfig {
	return wazero.NewRuntimeConfig().
		WithCloseOnContextDone(true).
		WithMemoryLimitPages(MemoryLimitPages)
}
