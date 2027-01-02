<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# KW-001 Capability Envelope 0.2.0

Schema `specs/kw001-capability/0.2.0/schema.json`; pipeline `validation-0.2.md`; message and digest
`canonical-encoding-0.2.md` section 4. Meaning, non-claims and offline double-use are as in `kw-001-capability.md`.

## Fields

Members not listed as changed keep their 0.1 meaning, type and bounds. Unknown members are refused.

| Field | Type | 0.2 |
|---|---|---|
| `protocol`, `version` | `kw-capability`, `0.2.0` | exact match |
| `envelope_id` | UUID v4 | unchanged |
| `source.system` | `axioweave`, `authorized-local-issuer`, `test` | unchanged |
| `source.contract_version` | string, 1..64 code points | unchanged |
| `source.record_digest` | digest | unchanged |
| `source.assurance` | `POST_QUANTUM`, `CLASSICAL_ONLY`, `NOT_ESTABLISHED` | **new, mandatory**: strength of the source record's own authentication, as claimed by the issuer |
| `authority.issuer_id` | `kwi2-` id | **changed**: the issuer's identity id; MUST equal `signature.identity_id` (KW-1211) |
| `authority.key_id` | | **removed** |
| `authority.policy_digest`, `authority.authorization_digest` | digest | unchanged |
| `capability.ticket_ref` | 1..256 of `A-Za-z0-9._:/-` | unchanged |
| `capability.action` | `RELEASE_RESOURCE`, `PROVISION_SAFEHOUSE`, `DEPLOY_MEDICAL_SUPPORT` | unchanged |
| `capability.resource_class` | `FOOD`, `WATER`, `MEDICAL`, `SHELTER`, `COMMUNICATIONS`, `OTHER` | unchanged |
| `capability.unit` | `RATION`, `LITER`, `DOSE`, `BED_NIGHT`, `UNIT` | unchanged |
| `capability.maximum_quantity` | 1..10^9 | unchanged |
| `constraints.not_before`, `constraints.expires_at` | timestamp | unchanged; no order check, an empty window is never admitted |
| `constraints.maximum_offline_uses` | 1..10^6 | unchanged |
| `constraints.minimum_witnesses` | 0..10, optional, absent = 0 | unchanged |
| `constraints.allow_pending_review` | boolean, optional, absent = true | unchanged |
| `constraints.time_policy` | `STRICT`, `ALLOW_DEGRADED`, optional, absent = `STRICT` | unchanged |
| `signature` | `{identity_id, key_epoch, key_id, suite, value}` | **changed**: all but `value` are signed; purpose `capability-issue` |

Assurance rules (P4, KW-1001), all applied:

1. `contract_version` = `weave-record/1` requires `CLASSICAL_ONLY`, for every `system`.
2. `system` = `authorized-local-issuer` requires `POST_QUANTUM`.
3. `system` = `test` requires `NOT_ESTABLISHED`.

So `weave-record/1` combined with `authorized-local-issuer` or `test` is always invalid. `axioweave` with another
`contract_version` may state any value.

For `contract_version` = `weave-record/2` this implementation states `POST_QUANTUM`. Record digests of that format are SHA-384, so `record_digest` is then SHA-256 over `koinoweave/2/weave-record-2-digest\n` and the digest
string of the record (`sha384:` and 96 lower-case hex digits, no line feed after it). See ADR 0015.

| Digest of the grant | `record_digest` |
|---|---|
| `sha384:eeb6baa6a7ac748e2c825230cb4299aa2ba02408bbaadd9382218e628f2660bdc616f036d63814c9bbe73aa2c1b1c97b` | `sha256:556c3092832fcfa93a7839db52d4acbf3a9268c0c397f30a99dac9d72d628abe` |

`constraints.not_before` is then the `recorded_at` of the grant. That format has no `valid_from`, so a grant that is signed now and begins later cannot be stated: it is signed when it is to begin.

The maintainer fixed both rules for Koinoweave and Axioweave on 2027-01-02. Axioweave computed the same value with two implementations of its own, as it reported; that was not repeated here.

## Local acceptance

After P1..P9 with usage `New`, in this order; first failure wins.

1. **Duplicate.** Same content digest already stored: idempotent, stored bytes and state unchanged, no artifact event,
   even if the signature bytes differ or the key has since been retired. Same issuer
   identity and same `envelope_id`, other content digest: KW-1209. An `envelope_id` is a number of its issuer: another
   issuer may use the same one, and only the content digest names one capability.
2. **Identity state** (`kw-004-identity-0.2.md`): `CONFLICT` KW-8008; `STOPPED` or `REVOKED` KW-8010.
3. **Key state**: `compromised` KW-8009. `retired`: `accept_until` rule (KW-8009 or quarantine).
4. **Trust record** for the identity: none KW-1207; revoked KW-1210; certainly outside an operator-set window KW-1210,
   uncertain: quarantine KW-1104 when `time_policy` is `STRICT`, or KW-1103 without a time anchor.
5. `policy_digest` not accepted: KW-1208. `assurance` not in the record's accepted set: KW-1212. The set defaults to
   `{POST_QUANTUM}`; `CLASSICAL_ONLY` and `NOT_ESTABLISHED` are added separately, neither implies the other.
6. **Capability window**: as 0.1 (KW-1101, KW-1102, KW-1103, KW-1104).

Refusals and quarantines are recorded as events; what a bundle holds without a signature that verifies is recorded
together (`receipt-bundle-0.2.md`, *Import*). Later checks (re-evaluation, prepare, commit) repeat P1..P9 on the stored
bytes with usage `New` and steps 2 to 6, except that the `accept_until` rule applies only until the first acceptance.
Limits are read from the verified envelope. The result is kept in an authority state separate from the delivery status:
`ACTIVE`; `REVOKED` (final) if the trust record is revoked, the identity is `REVOKED` or the signing key is `compromised`;
`SUSPENDED` for any other failure. Prepare and commit need status `ADMITTED` and authority state `ACTIVE`.

## Example

`<...>` stands for a full value.

```json
{
  "protocol": "kw-capability",
  "version": "0.2.0",
  "envelope_id": "b1e5c1a2-4f3d-4a6b-9c7e-8d2f0a1b3c4d",
  "source": { "system": "authorized-local-issuer", "contract_version": "local/1",
              "record_digest": "sha256:<64 hex>", "assurance": "POST_QUANTUM" },
  "authority": { "issuer_id": "kwi2-<64 hex, A>", "policy_digest": "sha256:<64 hex>",
                 "authorization_digest": "sha256:<64 hex>" },
  "capability": { "ticket_ref": "AW/2B/ticket-42", "action": "RELEASE_RESOURCE", "resource_class": "FOOD",
                  "unit": "RATION", "maximum_quantity": 10 },
  "constraints": { "not_before": "2026-11-07T00:00:00Z", "expires_at": "2026-11-14T00:00:00Z",
                   "maximum_offline_uses": 2, "minimum_witnesses": 2 },
  "signature": { "identity_id": "kwi2-<64 hex, A>", "key_epoch": 0, "key_id": "kwk2-<64 hex>",
                 "suite": "id-MLDSA87-ECDSA-P384-SHA512", "value": "<base64>" }
}
```
