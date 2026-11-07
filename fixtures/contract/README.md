# KW contract fixtures (Gate G0)

This directory is a **generated fixture set**. Everything here is produced by
`tools/pyvalidator/generate_fixtures.py`:

* `keys.json` - Ed25519 test-vector keys (`kw-test-keys/1` format);
* `positive/` and `negative/` - pretty-printed JSON envelope fixtures;
* `canonicalization.json` - KW-CJ v1 canonicalization vectors
  (`kw-canonical-vectors/1` format);
* `cases.json` - the fixture manifest (`kw-fixture-manifest/1` format);
* this `README.md`.

Do not edit these files by hand: regeneration overwrites them.

## TEST-ONLY KEY MATERIAL - NOT SECRETS FOR DEPLOYMENT

`keys.json` contains public Ed25519 test vectors. Each seed is derived
deterministically from the public key id:

```
seed_hex = sha256(b"koinoweave-test-key:" + key_id.encode("utf-8")).hexdigest()
```

Deriving the Ed25519 private key from `seed_hex` and signing with it reproduces
every signature in this directory (Ed25519 signatures are deterministic).

These keys are **TEST ONLY - PUBLIC TEST VECTORS, NOT SECRETS FOR DEPLOYMENT**.
They must never be used outside this fixture suite; any production or
deployment use is a key-hygiene defect.

## Regenerate and verify

From the repository root:

```sh
python3 tools/pyvalidator/generate_fixtures.py
python3 tools/pyvalidator/validator.py --fixtures fixtures/contract
```

`generate_fixtures.py` re-derives all keys, re-signs every positive fixture and
then asserts - before writing `cases.json` - that
`tools/pyvalidator/validator.py` returns exactly the declared `expected`
outcome and error code for every generated case. The generator is
deterministic: running it twice produces byte-identical files.

The canonicalization vectors can also be regenerated and inspected on their
own:

```sh
python3 tools/pyvalidator/canonical_vectors.py
```

## Fixture manifest format (`kw-fixture-manifest/1`)

```json
{
  "format": "kw-fixture-manifest/1",
  "generated_by": "tools/pyvalidator/generate_fixtures.py",
  "fixtures": [
    {
      "id": "cap-positive-001",
      "kind": "capability",
      "file": "positive/capability-001-minimal.json",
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

* `kind` is `capability` (KW-001) or `receipt` (KW-002).
* `expected` is `VALID` or `INVALID`; `error` is present iff `INVALID` and is
  one of the KW-1xxx validation codes.
* `file` is relative to this directory.
* Fixture files are pretty-printed JSON; validators canonicalize before
  signature verification. Negative fixtures may contain malformed JSON (still
  a `.json` file); P1 must yield `KW-1001` for those.

## Validation pipeline (KW-VALIDATION v1)

First failure wins; the expected error code names exactly one violated rule:

| Step | Check | Error |
| ---- | ----- | ----- |
| P1 | UTF-8 JSON parses into one top-level object | `KW-1001` |
| P2 | JSON Schema 2020-12 structural validation | `KW-1001` |
| P2b | Calendar-valid `...Z` RFC 3339 timestamps | `KW-1001` |
| P2c | Unique witness `key_id` (`KW-1011`), unique causality digests (`KW-1001`), `Ed25519` algorithm (`KW-1010`) | `KW-1011` / `KW-1001` / `KW-1010` |
| P3 | `protocol` equals the expected identifier | `KW-1002` |
| P4 | `version` is inside `0.1.<n>` | `KW-1003` |
| P5 | KW-CJ canonicalization of the signing payload succeeds | `KW-1004` |
| P6 | Ed25519 verification; unknown `key_id` / bad signature | `KW-1006` / `KW-1005` |

The suite does not decide trust (issuer authorization, revocations, policy
acceptance, local time confidence, replay state); those are kernel checks with
separate fixtures.

## Canonicalization vectors (`kw-canonical-vectors/1`)

`canonicalization.json` holds vectors of the form:

```json
{
  "id": "canonical-001",
  "value": {},
  "canonical": "{}",
  "canonical_sha256": "sha256:<64 lowercase hex>"
}
```

`canonical` is the exact KW-CJ v1 UTF-8 string for `value`; `canonical_sha256`
is the SHA-256 over the UTF-8 bytes of `canonical` (the human-readable
`sha256:` prefix is not hashed). Every implementation must produce
byte-identical `canonical` output and the same `canonical_sha256` for every
vector.

## What the fixture suite does not prove

Agreement on these fixtures proves parser/canonicalizer/signature-verifier
compatibility for the covered shapes. It does not prove security, trust policy
correctness, resistance to side-channel attacks, or production key hygiene.
