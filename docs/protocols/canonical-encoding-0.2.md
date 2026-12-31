<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Strict JSON, canonical encoding and digests 0.2

## 1. Strict JSON (input)

Applied to the raw received bytes of the whole document, before any part is extracted. Every violation is KW-1001.

1. Valid UTF-8 (no overlong forms, no encoded surrogates) and no byte-order mark.
2. RFC 8259 grammar. JSON whitespace (0x20, 0x09, 0x0A, 0x0D) may surround the value; nothing else may follow it.
3. The top-level value is an object. The one exception is the sidecar of `interop-key-binding-0.2.md`, an array.
4. No two members of one object have the same name, compared after unescaping (`"a"` equals `"\u0061"`).
5. No unpaired surrogate escape in any string or name. A valid pair `\ud83d\ude00` is one code point.
6. Every number token matches `0|-?[1-9][0-9]*` and lies in [-2^63, 2^64 - 1]. So `-0`, `1.0`, `1e3`, `NaN`,
   `Infinity` and leading zeros are refused.
7. Container depth is at most 32. Objects and arrays both count; the top-level value has depth 1.

Artifacts may be pretty-printed. Formatting is never signed.

## 2. Patterns, base64, timestamps

- **Patterns** in schemas and documents match the entire string. In particular a trailing newline is a mismatch
  (`$` in some regex libraries tolerates one). String lengths count Unicode code points.
- **Base64** is RFC 4648 section 4: standard alphabet, padded, no whitespace, unused trailing bits zero. Hence
  decode followed by encode gives the same string. Any other form is KW-1001.
- **Timestamps** match `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$` and are a real
  proleptic Gregorian instant: year 0001..9999, valid month and day, hour 00..23, minute 00..59, second 00..59 (no
  leap second). Otherwise KW-1001. The string is signed as written; comparisons use the instant at full precision,
  so `...:00Z` and `...:00.0Z` are the same time but different content.
- **Digests** are written `sha256:` + 64 lowercase hex digits.
- **UUIDs** are lowercase version 4, variant 8, 9, a or b.

## 3. KW-CJ v1 (output)

The canonical form is unchanged from `canonical-encoding.md` rules 1 to 7: UTF-8, no insignificant whitespace,
members sorted by the UTF-16 code units of their names, ECMAScript escaping (`\"`, `\\`, `\b`, `\t`, `\n`, `\f`, `\r`,
other code points below U+0020 as `\u00xx` in lowercase, everything else literal), integers in base 10. The vectors
in `fixtures/contract/canonicalization.json` apply. The 0.1 known limitations (duplicate members, integral floats)
do not exist in 0.2: strict JSON refuses such input first. A value KW-CJ cannot represent is KW-1004; after P1 this can
only happen to values built in memory.

"X without member m" means the member is removed, not set to null or an empty string. Optional members that were
absent on input stay absent.

## 4. Signed messages and digests

| Bytes | Definition |
|---|---|
| capability message | KW-CJ(envelope without `signature.value`) |
| receipt draft, and message of every witness | KW-CJ(receipt without `signature.value`, `signature.signed_at` and every `witnesses[i].value`) |
| receipt executor message | KW-CJ(receipt without `signature.value`) |
| identity record message (all its signatures) | KW-CJ(record without `signatures`) |
| checkpoint message | KW-CJ(checkpoint without `signature.value`) |
| binding `wr_proof` message | `koinoweave/2/interop-key-binding\n` \|\| KW-CJ(binding without `wr_proof` and `signature`) |
| binding `signature` message | KW-CJ(binding without `signature.value`) |

The messages are used as `M` in `signatures-0.2.md` section 3, without a prefix; the purpose context separates them.
Only `wr_proof`, a plain Ed25519 signature, has its domain in the message.

| Digest | Definition |
|---|---|
| capability content digest | SHA-256(`koinoweave/2/capability\n` \|\| capability message) |
| receipt content digest | SHA-256(`koinoweave/2/receipt\n` \|\| KW-CJ(receipt without `signature.value` and every `witnesses[i].value`)) |
| receipt draft digest (local only) | SHA-256(receipt draft) |
| `record_digest` | SHA-256(`koinoweave/2/identity-record\n` \|\| identity record message) |
| `identity_id` | `kwi2-` + lowercase hex SHA-256(`koinoweave/2/identity-id\n` \|\| KW-CJ(genesis without `identity_id` and `signatures`)) |

The receipt content digest covers `signed_at`; it does not cover any signature value. Content digests identify artifacts
for references, duplicate detection, revocation and erasure.

Check values, with the canonical bytes replaced by `{"a":1}` to test the prefix:

| Prefix | SHA-256 |
|---|---|
| `koinoweave/2/capability\n` | `544b0f365d279356c9b4142a18ce9d324997f71c0476e74725c09ee49c2e5f35` |
| `koinoweave/2/receipt\n` | `cac4636c47a05ff44176ef212446f0e756bd5e312d50bc9e051c7a9932a87127` |
| `koinoweave/2/identity-record\n` | `0e44c7a216e59d54ce06f18ae97408271a6f86fbd2f1264133d1078b2ef51ce8` |
| `koinoweave/2/identity-id\n` | `e059f5ad19dc7ebf7107c3fd2fc595a021903adcbb6d14dca1fdd8593549192b` |
