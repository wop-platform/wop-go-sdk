# WOP Go SDK
[![Go Reference](https://pkg.go.dev/badge/github.com/wop-platform/wop-go-sdk.svg)](https://pkg.go.dev/github.com/wop-platform/wop-go-sdk)
[![CI](https://github.com/wop-platform/wop-go-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/wop-platform/wop-go-sdk/actions/workflows/ci.yml)
[![Mutation Gate](https://github.com/wop-platform/wop-go-sdk/actions/workflows/mutation.yml/badge.svg)](https://github.com/wop-platform/wop-go-sdk/actions/workflows/mutation.yml)
[![Release](https://img.shields.io/github/v/release/wop-platform/wop-go-sdk)](https://github.com/wop-platform/wop-go-sdk/releases)
[![License: MIT](https://img.shields.io/github/license/wop-platform/wop-go-sdk)](LICENSE)

[![Go 1.27+](https://img.shields.io/badge/go-1.27%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Coverage](https://img.shields.io/badge/coverage-99.1%25-brightgreen)](https://github.com/wop-platform/wop-go-sdk/actions/workflows/ci.yml)
[![Mutation Kill](https://img.shields.io/badge/mutation_kill-84.9%25%20(%E5%8F%A3%E5%BE%84B)-blueviolet)](https://github.com/wop-platform/wop-specs/pull/5)
[![Gherkin](https://img.shields.io/badge/bdd-18%20scenarios-orange)](features/wop_gateway.feature)
![CodeRabbit Pull Request Reviews](https://img.shields.io/coderabbit/prs/github/wop-platform/wop-go-sdk?utm_source=oss&utm_medium=github&utm_campaign=wop-platform%2Fwop-go-sdk&labelColor=171717&color=FF570A&link=https%3A%2F%2Fcoderabbit.ai&label=CodeRabbit+Reviews)

The official Go client library for the WOP gateway (merchant side). It encapsulates the
protocol core (suite parsing, canonicalRequest, structured signing, content-digest,
L2 digital envelope, verify-and-decrypt) plus a pluggable HTTP layer, so merchants
integrate without touching the wire formats.

- Protocol sources of truth: `crypto-strategy-spec.md` (v0.3-reviewed) + `wop-sdk-spec.md` (v1.0-ratified)
- All four suites: `WOP-RSA2048-SHA256` / `WOP-RSA3072-SHA256` / `WOP-RSA4096-SHA256` (crypto/rsa) and
  `WOP-SM2-SM3` (emmansun/gmsm)
- Zero non-whitelisted dependencies: the only runtime dependency is
  [emmansun/gmsm](https://github.com/emmansun/gmsm) (the designated SM library — do NOT use
  tjfoc/gmsm, it lacks GCM)

## Quick Start

```go
package main

import (
	"fmt"

	wop "github.com/wop-platform/wop-go-sdk"
)

func main() {
	client, err := wop.NewClient(wop.Config{
		AppKey:             "app_test_001",
		SecurityReq:        "WOP-RSA2048-SHA256", // or WOP-RSA4096-SHA256 / WOP-SM2-SM3
		MerchantPrivateKey: merchantPrivateKeyPEM,
		PlatformPublicKey:  platformPublicKeyPEM,
		GatewayBaseURL:     "https://wop.example.com",
	})
	if err != nil {
		panic(err) // config errors are explicit, safe for integration self-checks
	}

	// One call: L2 encrypt + sign → send → F6 verification
	// (verify → digest recheck → DEK unwrap → alg family check → bulk decrypt)
	result, resp, err := client.Do("POST", "/gateway/logistics.order.query",
		[]byte(`{"waybillNo":"W202607200001"}`), wop.Level2)
	if err != nil {
		if we, ok := err.(*wop.Error); ok {
			fmt.Println("code:", we.Code) // programmable; verify/decrypt errors are fuzzy (I7)
		}
		return
	}
	fmt.Println("HTTP", resp.StatusCode, "plaintext:", string(result.Plaintext))
}
```

Bringing your own HTTP stack? Consume `RequestDraft` directly (pure functions, zero IO):

```go
draft, err := client.BuildRequest("POST", "/gateway/secure.api", body, wop.Level2)
// send draft.Headers / draft.WireBody with any HTTP client
```

Webhook (callback) verification — the canonical URI is the callback path:

```go
res := client.VerifyCallback(callbackURL, http.Header(req.Header), body)
if !res.OK {
	log.Printf("callback rejected: [%s] %s", res.Code, res.Reason)
	return
}
handle(res.Plaintext)
```

## Select an API environment or version

Merchants with access to the API can select one route per request.

- Choose `prod`, `gray`, or `draft` with `x-wop-api-env`. Example: `wop.WithAPIRoute(wop.APIDraft)`.
- Choose a version number from 1 to 2147483647 with `x-wop-api-ver`. Use the API version number, not the database ID. Example: `wop.WithAPIRoute(wop.APIVersion(8))`.

The SDK adds the selected header after signing. Neither header is signed. Repeated `WithAPIRoute` options fail before sending. Omit the route for default routing. The gateway URL and API path stay the same.

## ISV Sub-Merchant Identity (ISV D-13)

When calling business APIs on behalf of a sub-merchant, pass `WithSubMchID` per request
(value = the sub-merchant's `plf_co_id`):

```go
_, err := client.BuildRequest("POST", "/gateway/order/create", body, wop.Level0,
	wop.WithSubMchID("PLF-SUB-001"))
// one-shot:
_, _, err = client.Do("POST", "/gateway/order/create", body, wop.Level0,
	wop.WithSubMchID("PLF-SUB-001"))
```

The SDK writes `x-wop-sub-mch-id` before signing and includes it in the `x-wop-sign`
signedHeaders. Leading/trailing whitespace is trimmed; the value must be printable ASCII
(0x20–0x7E), contain no internal whitespace, and be at most 128 characters — violations
return `wop.Error` (`CodeConfiguration`). Omitting it (or passing blank) keeps the app's
own identity: the header is absent and the header set/signature are byte-identical to
earlier versions (AC-20). The header takes effect only when the gateway sub-merchant gray
gate is open for the app and the app is an ISV app (`app_type=20`).

## Key Preparation (D12 distribution contract)

| Key | Format | Notes |
|---|---|---|
| RSA merchant private | PKCS#8 DER, PEM or single-line Base64 | Bit size must match the suite (3072/4096) |
| RSA platform public | X.509 SPKI DER, PEM or single-line Base64 | Platform-issued format |
| SM2 merchant private | 32-byte big-endian scalar d, Base64 | Public point derived as d·G and cross-checked |
| SM2 platform public | Uncompressed point `04‖X‖Y` (65 bytes), Base64 | On-curve check against sm2p256v1 |

Keys are passed as strings (PEM blocks or Base64, line breaks tolerated); all parse
failures return an explicit `wop.Error` with `CONFIG` code. SM2 wire formats are pinned:
bare `r‖s` 64-byte signatures, `C1C3C2` ciphertext splicing, ASN.1/DER forbidden on the wire.

## L0 / L2 Examples

```go
// L0 plaintext: signing + content-digest only (digest header absent when there is no body, D2)
draft, _ := client.BuildRequest("POST", "/gateway/open.api", body, wop.Level0)

// L2 full envelope:
//   CSPRNG CEK (32B AES / 16B SM4) + IV (12B) → GCM encrypt → {"encrypted":"<b64url>"}
//   DEK payload alg$key$iv wrapped with the platform public key
//   (RSA-OAEP dual SHA-256 + empty label / SM2) → x-wop-encrypt: L2;dek=...
//   content-digest covers the ciphertext carrier (digest object = raw wire bytes)
//   L2 requires a non-empty body; a none body (nil/empty string/empty bytes/typed nil)
//   fails at build time with a configuration wop.Error (visible change from older versions)
draft, _ = client.BuildRequest("POST", "/gateway/secure.api", body, wop.Level2)
```

Request bodies accept three input kinds (`BuildRequest` / `Do` / `Execute` share the rule):

```go
type OrderQuery struct {
	WaybillNo string `json:"waybillNo"`
}

// DTO: encoded to UTF-8 JSON by encoding/json; digest and L2 encryption cover the encoded bytes
client.Do("POST", "/gateway/logistics.order.query", OrderQuery{WaybillNo: "W202607200001"}, wop.Level2)
// string: sent as raw UTF-8, never wrapped in JSON quotes
client.Do("POST", "/gateway/x", `{"waybillNo":"W1"}`, wop.Level0)
// []byte: sent as-is; wire bytes for existing callers do not change
client.Do("POST", "/gateway/x", []byte(`{"waybillNo":"W1"}`), wop.Level0)
// nil / empty string / empty []byte: no body, x-wop-content-digest absent (D2)
client.Do("POST", "/gateway/x", nil, wop.Level0)
```

Named string and []byte types (`type MyStr string`, `type Raw []byte`) follow the same raw
path as `string` and `[]byte`; typed nil pointers, nil maps and nil slices count as no body.
Encoding failures (chan, func, cyclic values) return a configuration `wop.Error` before
signing and any network IO. Cross-language JSON bytes are not promised to match: field
order, float formatting and Unicode escaping depend on each language's encoder.

DTO encoding fidelity (Appendix O6):

- Time: `time.Time` (including `*time.Time`) renders as `yyyy-MM-dd HH:mm:ss`, appending `.SSS`
  (truncated to milliseconds) when the sub-second part is non-zero; zoned values convert to the
  +08:00 wall clock, and the converted year must fall in 0001–9999 (otherwise a configuration
  error). Go has no date-only type.
- Decimal: `json.Number` keeps its original digits with no exponent (`1.10` stays `1.10`,
  `1E+21` becomes `1000000000000000000000`; expansion over 4096 chars is a configuration
  error); `float32`/`float64` keep the standard library's shortest round-trip form.
- Escape hatch: types implementing `json.Marshaler` or `encoding.TextMarshaler` are not
  rewritten and keep their own encoding method; pointer-receiver methods apply only to
  addressable values under Go 1.27 `encoding/json` rules, otherwise the value is encoded
  field-wise with its times rewritten. `omitzero` zero fields stay omitted.
- Errors: `NaN`/`±Inf`, chan, func, cyclic values, nesting deeper than 1000, time map keys that
  collide after formatting, and unexported anonymous pointer embeds return a configuration
  `wop.Error` (`Code == wop.CodeConfiguration`) before signing and any network IO.

Test hooks: with `WithTimestamp` / `WithNonce` / `WithRandom` injecting a deterministic
random source, `BuildRequest` is byte-for-byte reproducible (idempotent replay assertions).
Never pin randomness in production — reusing a GCM IV under the same key violates
protocol invariant I4.

## Vector Self-Test (Conformance)

The golden vector fixture `internal/testdata/crypto-vectors.json` is a byte-for-byte copy
of the protocol source of truth (never hand-edit); local tests and CI consume the same copy:

```bash
go test ./... -covermode=atomic -coverprofile=cover.out -coverpkg=.   # full suite incl. vector conformance
go tool cover -func=cover.out | grep total                # statement coverage ≥98% (currently 99.1%)
```

Coverage (spec appendix B.2 / D9):

- Positive vectors, byte-level: SHA-256/SM3 digests, RSA2048/3072/4096 signatures
  (deterministic PKCS#1 v1.5), SM2 fixed-k signature (bare r‖s) and encryption (C1C3C2),
  AES-256-GCM / SM4-GCM (ciphertext‖tag), OAEP unwrap, DEK payload assembly
- Negative vectors, all rejected: MGF1-SHA1 trap ciphertext (the #1 cross-language drift
  source), C1C2C3 legacy splicing, 63/65-byte signatures, DER signatures, base64url with
  `=`, cross-family digest tags / securityReq, tampered signatures/ciphertexts/digests
- Invariant matrix: `invariants_test.go` maps every clause via `spec:<ID>` comment index
  (D2/I1/I2/I3/I5/I7/F2/F7/D9); Go has no native branch counting, so the explicit negative
  checklist substitutes per spec §3

## Error Handling & Fuzziness (I7)

| Code | Class | External semantics |
|---|---|---|
| `CONFIG` / `SUITE_PARSE` / `SUITE_UNSUPPORTED` / `PROTOCOL` | config/parse/support/protocol | **explicit** (public protocol knowledge, pre-auth) |
| `DIGEST_MISMATCH` | integrity | explicit "digest mismatch" |
| `VERIFY_FAILED` | signature | **fuzzy**: fixed message, no detail |
| `DECRYPT_FAILED` | decryption | **fuzzy**: no distinction between tag failure / wrong key (oracle-proof) |
| `ALG_MISMATCH` | consistency | explicit (public mapping knowledge, I3 allows early rejection) |

## Transport

```go
// Default net/http adapter
wop.DefaultTransport{HTTPClient: http.DefaultClient, BaseURL: "https://wop.example.com"}

// Bridge any http.RoundTripper (reuse your connection pool / middleware)
tr := wop.RoundTripperTransport(myRoundTripper, baseURL)

// Function adapter (test mocks)
tr := wop.TransportFunc(func(d wop.RequestDraft) (wop.TransportResponse, error) { ... })
```

## Gateway Address Validation

`ServerRoot` (or its alias `GatewayBaseURL`) and `BackupServerRoots` follow the
same rules on the JSON load path and on the programmatic path (`NewClient` /
`NewFromConfig`): each must be an absolute HTTPS URL without a query, a fragment,
or user-info (`https://user:pw@gw.example.com`). An invalid root fails with a
`configuration` error such as `serverRoot 不得含 user-info: ...`.

A programmatic client with an empty `ServerRoot` is still valid: it has no primary
gateway address, so the target comes from `BackupServerRoots`, from a per-request
`WithServerRoot`, or from the `BaseURL` of a custom `Transport`. In a JSON config
file, `serverRoot` is required.
Unlike `ServerRoot`, a `BackupServerRoots` entry may not be empty or
whitespace-only: it fails with `backupServerRoots[0] 不是合法 URL: 空值`, as on
the JSON load path and in the Java SDK. The index in backup-root errors is the
JSON array index, starting at **0**.

Rejection messages never echo credentials: a user-info rejection reports only the
host (no suffix when no host can be parsed, e.g. `serverRoot 不得含 user-info`); other
rejections echo the address with the user-info stripped, and when no host can be
parsed an address containing `@` is not echoed at all (category only, e.g.
`serverRoot 不是合法 URL`), while one without `@` is still echoed as before.

## License

MIT
