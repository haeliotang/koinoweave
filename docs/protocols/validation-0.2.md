<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# KW-VALIDATION 2 — pipeline and result codes for generation 0.2

Two independent implementations MUST return the same outcome for every input. The first failing step decides the code. A validator
knows only the bytes, a registry of identity records and a crypto policy; key state, trust, roles, revocation, replay and time are
kernel checks, described in the artifact documents.

## 1. Inputs

- **Artifact kind** is chosen by the caller, never detected from the bytes.
- **Registry**: the valid KW-004 records held, giving for each (`identity_id`, epoch) a set of keys `{key_id, suite, public key, purposes}`. Forks
  can give more than one key per epoch; superseded and compromised keys stay in the registry.
- **Policy and usage**: `signatures-0.2.md` section 7. Unless said otherwise the built-in policy and usage `New`.

## 2. Pipeline for KW-001, KW-002, KW-005 and the interop binding

| Step | Check | Code |
|---|---|---|
| P1 | size limit (262144 bytes); strict JSON; top-level object | KW-1001 |
| P2 | `protocol` exists and is a string | KW-1001 |
| | `protocol` is the one of the expected kind | KW-1002 |
| P3 | `version` exists and is a string | KW-1001 |
| | `version` is exactly `0.2.0` | KW-1003 |
| P4 | JSON Schema of the kind; calendar-valid timestamps; unique lists; assurance rules (KW-001) | KW-1001 |
| P5 | every `suite` in the document is known | KW-8001 |
| P6 | KW-002: witness `identity_id` values are distinct and none equals `signature.identity_id` | KW-1011 |
| P7 | KW-001: `authority.issuer_id` = `signature.identity_id`. KW-005 and binding: top-level `identity_id` = `signature.identity_id` | KW-1211 |
| P8 | KW-CJ of every message to be verified | KW-1004 |
| P9 | for each signature, in the order below, a to e | |
| P9a | the registry has the identity, and a key at that epoch | KW-1006 |
| P9b | one of the keys at that epoch has this `key_id`, and its suite equals `suite` | KW-8004 |
| P9c | the key's `purposes` include the purpose | KW-8011 |
| P9d | policy permits (suite, purpose) for the usage | KW-8002 |
| P9e | signature length for the suite, and cryptographic verification | KW-1005 |

Signature order: KW-002 executor, then witnesses in array order, all five sub-steps for one signature before the next. Other kinds have one signature. The binding continues with the
checks 1 to 3 of `interop-key-binding-0.2.md`.

Purposes: KW-001 `capability-issue`; KW-002 `receipt-execute` and `receipt-witness`; KW-005 `ledger-checkpoint`; binding `interop-key-binding`.

Structure comes first, so attacker-controlled lengths never reach a cryptographic library; `protocol` and `version` come before the schema, so a document of another
generation is reported as such whatever its members are.

## 3. Pipeline for KW-004 records

| Step | Check | Code |
|---|---|---|
| P1 | size limit (65536 bytes as KW-CJ); strict JSON of the enclosing file; the record is an object | KW-1001 |
| P2, P3 | as above, `kw-identity-record` | KW-1001, KW-1002, KW-1003 |
| P4 | schema; calendar; `purposes` and `compromised_epochs` strictly ascending | KW-1001 |
| P5 | suites in `body.key`, `body.recovery_key` and `signatures` are known | KW-8001 |
| I1 | each public key passes strict construction, `key` before `recovery_key` | KW-8003 |
| I2 | suite class: `key` composite, `recovery_key` SLH-DSA; the list of `signatures[].purpose` is exactly the required one | KW-8007 |
| P8 | KW-CJ of the message | KW-1004 |
| I3 | ancestry rules of `kw-004-identity-0.2.md` section 2, and the registry rule | KW-8007 |
| I4 | for each signature in order: `key_id` and `suite` are those of the expected key | KW-8004 |
| | then length and cryptographic verification | KW-1005 |
| I5 | policy, with usage `New` or `VouchedHistory` as section 4 of that document decides | KW-8002 |

I4 is completed for all signatures of the record before I5, because the usage depends on descendants. I5 is therefore the one place where cryptography precedes policy.

## 4. Input to code

Rows apply to every kind that has the member. "Any" means whatever the rest contains.

| Input | Code |
|---|---|
| **Bytes (P1)** | |
| larger than the limit | KW-1001 |
| empty, truncated, or not JSON | KW-1001 |
| byte-order mark; UTF-16; invalid UTF-8 | KW-1001 |
| second value or other bytes after the object | KW-1001 |
| top level is an array, string, number, `true` or `null` | KW-1001 |
| duplicate member name, at any depth, also when one is written with escapes | KW-1001 |
| unpaired surrogate escape in a name or string; raw control character in a string | KW-1001 |
| `-0`, `1.0`, `1e2`, `01`, `NaN`, `Infinity`; integer above 2^64-1 or below -2^63 | KW-1001 |
| depth 33 (depth 32 passes P1) | KW-1001 |
| **Protocol and version (P2, P3)** | |
| `protocol` missing or not a string | KW-1001 |
| `protocol` another string, any other content | KW-1002 |
| `version` missing or not a string | KW-1001 |
| `version` = `0.1.0`, `0.2.1`, `0.2`, `1.0.0`, `0.2.0 `, or any other string but `0.2.0` | KW-1003 |
| wrong `protocol` and wrong `version` | KW-1002 |
| **Structure (P4)** | |
| member missing or unknown, at any depth; wrong JSON type; null for an optional member | KW-1001 |
| enum value unknown; number out of bounds; string too long; pattern mismatch, also by a trailing newline | KW-1001 |
| uppercase hex in a digest, id or UUID; UUID not version 4 | KW-1001 |
| timestamp with offset, lowercase `z`, 10 fraction digits, second 60, 30 February, year 0000 | KW-1001 |
| `value` empty, unpadded, URL-safe alphabet, whitespace, non-zero trailing bits, longer than 21632 characters | KW-1001 |
| duplicate `parent_event_digests` entry; 65 entries; 11 witnesses | KW-1001 |
| KW-001 `source.assurance` missing | KW-1001 |
| KW-001 `weave-record/1` without `CLASSICAL_ONLY`; `authorized-local-issuer` without `POST_QUANTUM`; `test` without `NOT_ESTABLISHED` | KW-1001 |
| a 0.1 signature member (`algorithm`), or `authority.key_id`, in a 0.2 document | KW-1001 |
| KW-002 `signature.signed_at` missing, or present in a witness entry | KW-1001 |
| KW-004 `purposes` empty, unsorted, repeated, without `identity-control`, or with `identity-recovery` | KW-1001 |
| KW-004 genesis with `seq` or `epoch` not 0 or with a `previous_digest`; other type without one, or with `seq` 0 | KW-1001 |
| KW-004 `compromised_epochs` unsorted or repeated; four signatures; no signature | KW-1001 |
| **Suite (P5)** | |
| suite `Ed25519`, `id-mldsa87-ecdsa-p384-sha512` (case), or any other unknown id, also in a witness entry | KW-8001 |
| **Cross-member (P6, P7)** | |
| two witness entries of one identity, even with different epochs or keys | KW-1011 |
| witness identity equals the executor | KW-1011 |
| KW-001 `issuer_id` differs from `signature.identity_id`, even if the signature is valid | KW-1211 |
| KW-005 or binding top-level `identity_id` differs from `signature.identity_id` | KW-1211 |
| **Signature (P9)** | |
| identity unknown; identity known but no key at `key_epoch` | KW-1006 |
| `key_id` is another key, also one of the same identity at another epoch | KW-8004 |
| `suite` is known but not the suite of the registered key | KW-8004 |
| key valid but purpose not in its `purposes` | KW-8011 |
| suite tightened to `HistoryOnly` or `Forbidden`, usage `New` | KW-8002 |
| `HistoryOnly`, usage `History` | valid |
| signature length wrong for the suite (well-formed base64) | KW-1005 |
| either half altered, removed, or taken from another message; halves swapped | KW-1005 |
| signature made for another purpose or suite, or over a payload with one changed member | KW-1005 |
| ECDSA: trailing byte, non-minimal length or integer, r or s = 0 or >= n | KW-1005 |
| ECDSA: s replaced by n - s | valid |
| Ed25519: small-order or non-canonical R; S >= L | KW-1005 |
| receipt signed by a second executor with copied witness entries | KW-1005 (first witness) |
| receipt with an unknown witness | KW-1006 (kernel import instead stores it as unverified) |
| pretty-printed or reordered members, otherwise valid | valid |
| **Interop binding, after P9** | |
| `wr_public_key` small-order or non-canonical | KW-8003 |
| `wr_key_id` not the id of `wr_public_key` | KW-8004 |
| `wr_proof` invalid | KW-1005 |
| **KW-004** | |
| public key length wrong; compressed or hybrid P-384 point; point not on the curve; small-order or non-canonical Ed25519 key | KW-8003 |
| `key` with the SLH-DSA suite; `recovery_key` with a composite suite | KW-8007 |
| signature missing, extra, repeated, or in another order (purposes differ from the required list) | KW-8007 |
| genesis `identity_id` not the recomputed one | KW-8007 |
| parent neither held nor supplied, invalid, of another identity, or a `revoke` | KW-8007 |
| `seq` or `epoch` not the computed value | KW-8007 |
| 32nd `rotate` in a row; 8th `recover` on a path | KW-8007 |
| key, recovery key or a component reused from an ancestor, or from another pinned identity | KW-8007 |
| `compromised_epochs` entry that is no ancestor epoch | KW-8007 |
| `algorithm-failure` with the same suite again | KW-8007 |
| signature entry `key_id` or `suite` not of the expected key | KW-8004 |
| signature does not verify | KW-1005 |
| suite forbidden, record not vouched for by a recovery-signed descendant | KW-8002 |
| suite forbidden, record vouched for | valid |
| record already held, whatever its signature bytes | no-op |
| **Carriers** (`receipt-bundle-0.2.md`) | |
| too large or not strict JSON | KW-1001 |
| `format` missing or unknown; member missing, unknown or of the wrong type; more than 4096 items; an item that is not an object | KW-5007 |
| **Recovery file** (`kw-004-identity-0.2.md` section 6) | |
| too large or not strict JSON; `format` missing or not a string; other schema violation, including KDF bounds | KW-1001 |
| `format` another string | KW-1002 |
| wrong passphrase; any change to a public member or the ciphertext that passes the schema | KW-4004 |
| decrypted secret not a valid encoding | KW-8006 |
| chain record invalid | code of the first such record in file order |
| chain record repeated, out of order or on another branch; last record a `rotate` or `revoke` | KW-8007 |
| `identity_id` or derived public key does not fit the chain | KW-8004 |

KW-1004 has no document fixture: strict JSON refuses every such input first. It is tested on in-memory values.

## 5. Fixture manifest `kw-fixture-manifest/2`

Strict JSON, files relative to the manifest. Test keys live in fixtures only and are labelled as such.

```json
{
  "format": "kw-fixture-manifest/2",
  "fixtures": [
    { "id": "cap2-negative-001", "kind": "capability", "file": "negative/capability-001.json",
      "identities": ["identities/issuer-a.json"], "forbid": [], "usage": "New",
      "expected": "INVALID", "error": "KW-1211" },
    { "id": "id2-state-003", "kind": "identity-records", "file": "identity/003.json",
      "identities": [], "forbid": [], "usage": "New",
      "expected": "STATE", "state": "ACTIVE", "head": "sha256:<64 hex>", "issues": [] }
  ]
}
```

- `kind`: `capability`, `receipt`, `ledger-checkpoint`, `interop-key-binding`, `identity-records`, `receipt-bundle`.
- `identities`: `kw-identity-records/1` files loaded first, in order, under the built-in policy; all their identities count as pinned.
- `forbid`: suite ids set to `Forbidden` for every purpose after `identities` is loaded and before `file` is judged.
- `usage`: `New` or `History`, for artifact kinds.
- `expected`: `VALID`; `INVALID` with `error`; or, for `identity-records` whose carrier is valid, `STATE` with `state` (`ACTIVE`, `CONFLICT`, `STOPPED`, `REVOKED`, or
  `NONE` if nothing is held), `head` (record digest, or null in `CONFLICT`, `REVOKED` and `NONE`) and `issues` (list of `{record_digest, code}`, ascending by digest then code;
  `record_digest` null if the record fails before P8).
  For `receipt-bundle` only the carrier is judged (`VALID` or `INVALID`).
- For `identity-records` the identity of `file` counts as pinned.

Hedged signatures cannot be regenerated byte for byte. Fixtures compare messages, digests and outcomes, not freshly made signature bytes. Agreement on fixtures shows
compatibility for the covered shapes; it does not show security or a correct trust configuration.
