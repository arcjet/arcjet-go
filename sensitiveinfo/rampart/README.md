# Rampart sensitive-info backend

The recommended sensitive-information detection backend for
[`github.com/arcjet/arcjet-go`](https://github.com/arcjet/arcjet-go). It plugs
into the SDK's `SensitiveInfo` and `GuardSensitiveInfo` rules and detects names,
emails, phone numbers, addresses, SSNs, card numbers, tax and government IDs,
and more, using a quantized BERT named-entity-recognition model that is
**embedded in the binary** and runs entirely in-process.

This is an Arcjet SDK backend, not a standalone SDK. It is a separate Go module
so applications that don't need it don't ship the ~15 MB of model weights;
`go get github.com/arcjet/arcjet-go` is unaffected. Core and this backend are
released together at the same version.

## Add to an Arcjet application

```
go get github.com/arcjet/arcjet-go/sensitiveinfo/rampart
```

## Usage

Create one backend at startup (loading is relatively expensive) and share it;
it is safe for concurrent use.

```go
backend, err := rampart.New(rampart.Options{})
if err != nil {
	log.Fatal(err)
}

client, err := arcjet.NewClient(arcjet.Config{
	Rules: []arcjet.Rule{
		arcjet.SensitiveInfo(arcjet.SensitiveInfoOptions{
			Mode:    arcjet.ModeLive,
			Deny:    []arcjet.EntityType{arcjet.SensitiveInfoGivenName, arcjet.SensitiveInfoEmail},
			Backend: backend,
		}),
	},
})
```

For Arcjet Guard, pass the same backend to the rule and to the client, so
sensitive-info rules from remote policies use it too:

```go
guard, err := arcjet.NewGuardClient(arcjet.GuardConfig{
	SensitiveInfoBackend: backend,
})

piiScan, err := arcjet.GuardSensitiveInfo(arcjet.GuardSensitiveInfoOptions{
	Mode:    arcjet.ModeLive,
	Deny:    rampart.Entities(),
	Backend: backend,
})
```

The scanned text never leaves the process. The SDK sends only a SHA-256 hash
of the text plus the locally-computed result to Arcjet.

## Detected entity types

The NER model detects: `GIVEN_NAME`, `SURNAME`, `EMAIL`, `PHONE_NUMBER`, `URL`,
`TAX_ID`, `BANK_ACCOUNT`, `ROUTING_NUMBER`, `GOVERNMENT_ID`, `PASSPORT`,
`DRIVERS_LICENSE`, `BUILDING_NUMBER`, `STREET_NAME`, `SECONDARY_ADDRESS`,
`CITY`, `STATE`, `ZIP_CODE`. Deterministic recognizers additionally cover
`EMAIL`, `URL`, `IP_ADDRESS`, and `SSN`. Labelled
candidates cover 6–17 digit bank accounts, checksum-valid ABA routing numbers,
numbered apartment or suite units, and named US states in a state field.
These preserve exact spans; a checksum does not prove issuance. Phone numbers are
left to the model because their digit shape overlaps with financial and
government identifiers (recognizer results take precedence over the model on
overlapping text).

`CREDIT_CARD_NUMBER` is detected by Arcjet's own card detection
(`arcjet.DetectCardNumbers`), the same as the bundled analyzer, whatever
recognizers are configured. The model's card labels are not used.

`rampart.Entities()` returns the full set, handy for
`Deny: rampart.Entities()`.

## Performance

Detection runs on the request hot path. Inference is pure Go (no cgo, no SIMD
assembly), parallelized across CPU cores. Cost scales with input length: input
is scanned in 480-character windows, and each window is one full forward pass,
or up to four when its text expands to more tokens than the model takes at once.

On a 10-core machine, a single forward pass is roughly 25–70 ms. Typical short request
fields are a single window.

Two mechanisms bound worst-case cost so large input cannot become a
denial-of-service vector:

- **`Options.MaxInputChars`** (default `100000`, as in the JavaScript and
  Python SDKs) is the hard character limit, counted in Unicode code points. The
  SDK's `SensitiveInfo` and `GuardSensitiveInfo` rules deny longer input
  without scanning it, so personal information can't be hidden past the limit.
  Calling `Detect` directly scans only the first `MaxInputChars` characters and
  logs a warning. Text is scanned in 480-character windows: one model pass each
  for most text, and up to four for text that expands to several tokens per
  character, such as spaced Korean. Pure-Go inference makes a large input
  expensive on the request path: on an Apple M-series laptop, prose took about
  0.4 s at 4,096 characters, 1.6 s at 16,384 and 9.5 s at 100,000. Lower the
  limit to deny long input at once, without scanning it. For longer text, or to
  detect PHI, use the server-side sensitive information detector in an agent
  guard policy instead (see the [SDK README](../../README.md)).
- **Context cancellation** — `Detect` checks the context between windows, so a
  request deadline (`context.WithTimeout`, or the incoming `*http.Request`
  context) caps total inference regardless of input length. If the context
  ends before the scan finishes, the SDK's `SensitiveInfo` and
  `GuardSensitiveInfo` rules deny the request.

Inference is memory-bound rather than compute-bound at high core counts, so it
scales sublinearly with cores; per-window latency, not throughput, is what
`MaxInputChars` and the context deadline bound.

## The model

Bundled model:
[`nationaldesignstudio/rampart`](https://huggingface.co/nationaldesignstudio/rampart)
— a `BertForTokenClassification` network (MiniLM-L6-H384, 6 layers, hidden 384),
int4 block-quantized, fine-tuned for multilingual PII detection (en, es, fr, de,
it, pt, nl).

The Go source is Apache-2.0. The bundled model artifacts (`weights.bin`,
`vocab.txt`) are CC BY 4.0, © National Design Studio — see [`NOTICE`](./NOTICE).

## Regenerating the weights

`weights.bin` is produced offline from the model's int4 ONNX by
`internal/modelgen` (a minimal, dependency-free ONNX reader that repackages the
`MatMulNBits` weights and uint8 embeddings). See
[`testdata/README.md`](./testdata/README.md) for the full procedure and how the
golden validation vectors are captured from ONNX Runtime.
