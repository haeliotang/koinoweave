<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Error codes added in 0.2

`error-codes.md` stays valid; codes are append-only and keep their meaning. Code names are the machine names.

| Code | Name | Meaning |
|---|---|---|
| KW-1212 | `SOURCE_ASSURANCE_NOT_ACCEPTED` | the trust record does not accept this `source.assurance` |
| KW-8001 | `SUITE_UNKNOWN` | suite id outside the closed set |
| KW-8002 | `CRYPTO_POLICY_REFUSED` | policy does not permit this suite for this purpose and usage |
| KW-8003 | `PUBLIC_KEY_MALFORMED` | public key fails strict construction |
| KW-8004 | `KEY_MISMATCH` | key id, suite, epoch or key does not match the expected or registered key |
| KW-8005 | `RANDOM_SOURCE_FAILED` | the operating system random source failed |
| KW-8006 | `SECRET_KEY_MALFORMED` | secret key is not in the one permitted encoding |
| KW-8007 | `IDENTITY_RECORD_INVALID` | record breaks an ancestry, epoch, bound, signature-set or key-reuse rule, or its parent is missing |
| KW-8008 | `IDENTITY_CONFLICT` | identity is in CONFLICT |
| KW-8009 | `KEY_EPOCH_NOT_ACCEPTED` | key retired and past `accept_until`, or compromised |
| KW-8010 | `IDENTITY_REVOKED` | identity is STOPPED or REVOKED |
| KW-8011 | `KEY_PURPOSE_NOT_ALLOWED` | the key's `purposes` do not include this use |
| KW-8012 | `LOCAL_IDENTITY_DIVERGED` | the device's own identity is not ACTIVE with the key it holds; signing stopped |

Use of existing codes in 0.2:

| Code | In 0.2 |
|---|---|
| KW-1001 | also size limits, every strict JSON rule, base64 form, assurance rules, list order |
| KW-1003 | anything but `0.2.0` |
| KW-1005 | any suite; also a wrong signature length |
| KW-1006 | identity, or epoch of the identity, not in the local registry |
| KW-1010 | not produced |
| KW-1011 | duplicate witness *identity*, or a witness that is the executor |
| KW-1207, KW-1210 | also for peers: no role, or revoked role or peer |
| KW-1211 | the identity named in the body differs from `signature.identity_id` |
| KW-1006, KW-8001, KW-8002 | also the code of the checkpoint outcome `NOT_VERIFIABLE` (KW-005) |
| KW-1209 | same *issuer* and `envelope_id`, other content digest; another issuer may use the same id |
| KW-3013 | same *executor* and `receipt_id`, other content digest; another executor may use the same id. Also the code of the conflict `RECEIPT_ID_REUSE` |
| KW-4006 | also a ledger that does not match a checkpoint, and a stored checkpoint that the device did not sign |
| KW-5007 | also a carrier (`kw-receipt-bundle/2`, `kw-identity-records/1`) that breaks its schema |

Weave bridge code added (namespace `KWW-`, ADR 0011): KWW-3019 `DERIVE_KEY_REVOCATION`, derivation check 14.
Added by ADR 0013: KWW-2017 `IMPORT_SIGNER_UNROOTED`, a signer of a received container is not covered by a declaration.
Added by ADR 0014: KWW-2018 `WEAVE_V1_RETIRED`, import, promotion or derivation without the option that accepts the retired format.

Added by ADR 0015:

| Code | Name | Meaning |
|---|---|---|
| KWW-1008 | `WEAVE_V1_EXPORT` | containers of `weave-record/1` are not written any more |
| KWW-2019 | `POLICY_REFUSED` | the policy file, or the context built for it, is not one that the verifier takes |
| KWW-3020 | `WEAVE_IDENTITY` | an identity directory, log or recovery file of `weave-record/2` is damaged, used up or of another use |
| KWW-3021 | `DERIVE_NOT_AUTHORISED` | the verifier does not accept a capability under this grant, for a reason without a code of its own |
