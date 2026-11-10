<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# KW-VALIDATION v1 — Deterministic validation pipeline and fixture contract

Status: `[IMPLEMENTED v0.1]` in `kw-contract` and in the independent Python validator at
`tools/pyvalidator/`. Gate G0 evidence requires that both implementations return the **same
outcome** for every fixture in `fixtures/contract/cases.json`.

This document is the normative algorithm. Where the Rust types, the JSON Schema and this
document disagree, the disagreement is a defect and the fixture suite must fail. The schemas
at `specs/kw001-capability/schema.json` and `specs/kw002-receipt/schema.json` define the
structural constraints; this document defines validation order and the error code returned at
each stage.

## Pipeline (evaluated in this exact order, first failure wins)

| Step | Check | Error code on failure |
| ---- | ----- | --------------------- |
| P1 | UTF-8 JSON parses into one value; top-level is an object | `KW-1001` |
| P2 | JSON Schema structural validation (schemas include `additionalProperties: false`, patterns, enums, bounds, array limits) | `KW-1001` |
| P2b | Calendar-valid RFC 3339 UTC timestamps (`...Z`, no offsets). Structural pattern acceptance is not enough: `2026-02-30T00:00:00Z` MUST be rejected | `KW-1001` |
| P2c | Semantic invariants not expressible in the schema: unique witness `key_id` values (`KW-1011`); unique `causality.parent_event_digests` values (`KW-1001`, also expressed by `uniqueItems`); signature/witness `algorithm` must be `Ed25519` (`KW-1010`) | `KW-1011`, `KW-1001`, `KW-1010` |
| P3 | `protocol` MUST equal the expected protocol identifier (`kw-capability` or `kw-execution-receipt`) | `KW-1002` |
| P4 | `version` MUST be `0.1.<n>` for this validator generation. `0.2.0` and `1.0.0` are unsupported; patch releases are accepted | `KW-1003` |
| P5 | KW-CJ canonicalization of the signing payload succeeds (rejects floats, which schema already excludes; belt-and-braces) | `KW-1004` |
| P6 | Signature verification. Key lookup is by `key_id`; capability uses `authority.key_id`, receipt uses `signature.key_id`, witnesses use each witness `key_id`. Unknown key → `KW-1006`; cryptographically invalid signature → `KW-1005` | `KW-1005` / `KW-1006` |

Rationale for schema-before-signature order: a malformed document must never reach a
signature-verification code path with attacker-controlled lengths. Rationale for
protocol/version after structure: both fields are plain strings in the schema so that a
genuinely unsupported protocol is reported as `KW-1002`/`KW-1003`, not as a schema error.

Steps P3–P6 are implemented in the shared Python validator as well as in Rust. The Python
validator does not decide trust (issuer authorization, revocations, policy acceptance, local
time confidence, replay state); those are kernel-level checks performed by `kw-kernel` against
a local trust store, and they have separate fixtures.

## Fixture manifest format

`fixtures/contract/cases.json`:

```json
{
  "format": "kw-fixture-manifest/1",
  "generated_by": "tools/pyvalidator/generate_fixtures.py",
  "fixtures": [
    {
      "id": "cap-positive-001",
      "kind": "capability",
      "file": "positive/capability-001.json",
      "expected": "VALID"
    },
    {
      "id": "cap-negative-001",
      "kind": "capability",
      "file": "negative/capability-001-missing-authority.json",
      "expected": "INVALID",
      "error": "KW-1001"
    }
  ]
}
```

- `kind` is `capability` or `receipt`.
- `expected` is `VALID` or `INVALID`.
- `error` is present iff `expected` is `INVALID`; it must be one of the codes listed above.
- Files are relative to `fixtures/contract/`.
- Fixture files are pretty-printed JSON; validators canonicalize before signing verification.
- Negative fixtures may contain malformed JSON (a `.json` file that is not parseable); P1
  must still yield `KW-1001`.

`fixtures/contract/keys.json` — **test-only** key material. Seeds are derived deterministically
from the strings documented there; these keys MUST NOT be used outside fixtures:

```json
{
  "format": "kw-test-keys/1",
  "note": "TEST ONLY - PUBLIC TEST VECTORS, NOT SECRETS FOR DEPLOYMENT",
  "keys": [
    {
      "key_id": "kw-test-issuer-1",
      "role": "issuer",
      "seed_hex": "<64 hex chars>",
      "public_key_hex": "<64 hex chars>"
    }
  ]
}
```

`fixtures/contract/canonicalization.json`:

```json
{
  "format": "kw-canonical-vectors/1",
  "vectors": [
    {
      "id": "canonical-001",
      "value": { "...": "..." },
      "canonical": "{\"...\":1}",
      "canonical_sha256": "sha256:<64 hex>"
    }
  ]
}
```

Both implementations MUST produce byte-identical `canonical` output and the same
`canonical_sha256` for every vector.

## What the fixture suite does not prove

Agreement on fixtures proves parser/canonicalizer/signature-verifier compatibility for the
shapes covered. It does not prove security, trust policy correctness, resistance to
side-channel attacks, or production key hygiene. Those are separate gate evidence items.

## Known validator edge limitations (v0.1)

- **Leap seconds.** KW-VALIDATION v1 rejects `:60` seconds in all timestamp fields. RFC 3339
  permits leap seconds, but common datetime libraries disagree on representing them; accepting
  them in only one implementation would split G0 conformance. Producers must not emit `:60`.
- **Integral floats.** JSON Schema Draft 2020-12 treats a number such as `10.0` as an integer,
  while Rust's serde rejects it at the deserialization boundary. No protocol fixture uses
  integral floats, and no producer may emit them; if one appears, implementations may report
  either `KW-1001` or `KW-1004`. This is recorded as G0-H2 and must be eliminated by a schema
  clarification before two independent production implementations interoperate.
- **Duplicate object members.** Parsers use last-value-wins semantics in v0.1; duplicate member
  detection is G0-H1.
