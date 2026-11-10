<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# KW-CJ v1 — Canonical JSON for Signing

Status: `[IMPLEMENTED v0.1]` in `kw-contract`; cross-checked against an independent
Python implementation through `fixtures/contract/canonicalization.json`.

## Why a canonical encoding is a security requirement

A signature is only as strong as the bytes it covers. If two implementations serialize the
same semantic object to different bytes, a valid envelope produced by one is rejected by the
other. KW-CJ v1 is therefore deliberately small: it is a restricted profile of RFC 8785
(JSON Canonicalization Scheme), not a general-purpose JSON canonicalizer.

## KW-CJ v1 rules

1. Output is UTF-8 without a byte-order mark, with no insignificant whitespace.
2. The top-level value MUST be a JSON object for protocol artifacts that are signed.
3. Object members are sorted by the **UTF-16 code-unit sequence** of their names
   (RFC 8785 ordering). Protocol member names are ASCII, where this is identical to byte
   ordering, but the rule is stated in UTF-16 terms so that a future field name was chosen
   deliberately rather than accidentally.
4. Duplicate object member names are invalid. KW-CJ v1 does not silently normalize them.
5. Strings follow ECMAScript `JSON.stringify` escaping:
   - `"` → `\"`, `\` → `\\`
   - U+0008, U+0009, U+000A, U+000C, U+000D → `\b`, `\t`, `\n`, `\f`, `\r`
   - other code points U+0000–U+001F → `\u00xx` with lowercase hex digits
   - all other code points are emitted as literal UTF-8 (not `\u` escaped)
6. Numbers MUST be integers representable exactly as either a signed 64-bit or unsigned
   64-bit integer. Floating-point numbers are rejected: the KW-001/KW-002 schemas contain no
   floating-point fields, and accepting floats would require IEEE-754 edge-case agreement.
   Integers are rendered in base 10, without leading zeros, without a leading `+`.
7. `true`, `false`, `null`, arrays and nested objects follow the same rules recursively.
8. KW-CJ v1 is used **only** for signature payloads. Wire formats may be pretty-printed JSON;
   verifiers canonicalize before verifying.

Known limitation of v0.1: duplicate member detection is not implemented in either the Rust or
the Python validator; both parse with last-value-wins semantics. This is recorded as a
hardening item (G0-H1) rather than silently claimed. No fixture relies on duplicate members.

## Signature coverage

Each signed artifact defines exactly which canonical bytes are covered. Omitting a field from
the payload is equivalent to leaving it unsigned; the omission is part of the protocol, not an
implementation detail.

### KW-001 capability envelope

```
capability_signing_payload =
    KW-CJ( envelope object with signature.value removed )
```

The `signature` object remains present with its `algorithm` member. Everything else — source
references, authority identifiers, resource limits, constraints, envelope id — is covered.

The capability digest used by receipts is:

```
capability_digest = "sha256:" + hex(SHA-256(KW-CJ(complete envelope, including signature)))
```

The complete envelope is digested, because receipts must identify the exact authorization
bytes they were executed under.

### KW-002 execution receipt — executor signature

```
receipt_executor_signing_payload =
    KW-CJ( receipt object with signature.value removed )
```

`signature.key_id` and `signature.algorithm` remain covered, as do all witness signatures.

### KW-002 execution receipt — witness signatures

Witnesses sign the claim **before** the executor finalizes it. Their payload excludes every
signature value, including their own:

```
receipt_witness_signing_payload =
    KW-CJ( receipt object with the `signature` member removed,
           and with each witnesses[i].value removed )
```

A witness therefore attests to: capability digest, operation id, resource, quantity, execution
status, evidence digest, execution time and time confidence, causality references, and the set
of co-witness key ids. It does not attest to other witnesses' signature bytes (which cannot
exist yet) nor to the executor's signature.

## Non-goals

KW-CJ v1 is not a general canonicalizer for arbitrary JSON documents, does not support
floating point, and makes no claim about JSON documents with duplicate members. Audit exports
that need to be hashed use the same profile, but only for shapes without floats.
