<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# KW-002 Execution Receipt 0.2.0

Schema `specs/kw002-receipt/0.2.0/schema.json`; pipeline `validation-0.2.md`; messages and digest
`canonical-encoding-0.2.md` section 4. The three kinds of evidence, the reconciliation conflicts and the non-claims are as
in `kw-002-receipt.md`: a receipt is a provisional claim, never proof of delivery or settlement.

## Fields

| Field | Type | 0.2 |
|---|---|---|
| `protocol`, `version` | `kw-execution-receipt`, `0.2.0` | exact match |
| `receipt_id`, `operation_id` | UUID v4 | unchanged |
| `source_capability_digest` | digest | **changed**: the capability *content digest* |
| `resource.class`, `.quantity`, `.unit` | as KW-001; quantity 1..10^9 | unchanged |
| `execution.status` | `LOCALLY_COMPLETED`, `PENDING_REVIEW` | unchanged |
| `execution.evidence_digest` | digest | unchanged |
| `execution.evidence_kind` | `DELIVERY_ATTESTATION`, `SERVICE_ATTESTATION`, `DEVICE_DECLARATION` | unchanged |
| `execution.time_confidence` | `TRUSTED_ANCHOR`, `DEGRADED`, `UNVERIFIED` | unchanged |
| `execution.executed_at` | timestamp | time of preparation |
| `privacy` | optional; `disclosure_policy` (`MINIMAL`, `NONE`), optional `nullifier_scope` (1..128), `nullifier_hash` (digest) | unchanged, nullifiers reserved |
| `causality.parent_event_digests` | 0..64 distinct digests | unchanged |
| `witnesses[]` | 0..10 of `{identity_id, key_epoch, key_id, suite, value}` | **changed**; identities distinct and not the executor (KW-1011); purpose `receipt-witness` |
| `signature` | `{identity_id, key_epoch, key_id, suite, signed_at, value}` | **changed**; purpose `receipt-execute`; `signed_at` is the timestamp of commit |

## Preparation and commit

1. **Prepare** fixes every member except `signature.signed_at`, `signature.value` and `witnesses[i].value`. The executor
   members `identity_id, key_epoch, key_id, suite` and each witness's current epoch, key id and suite are part of the draft.
2. **Witnesses** sign the draft. A witness signature is therefore valid for one executor key only.
3. **Commit** rebuilds the draft from the recorded preparation, compares its digest, requires a verifying signature for
   exactly the prepared witness set, adds `signed_at`, and the executor signs. It refuses with KW-8004 if the executor
   members differ from the device's active key or a witness is no longer at the prepared epoch; the proposal must then be
   cancelled. Changing any witness value afterwards invalidates the executor signature.

## Import

P1..P8 as for any artifact, then P9 with usage `New`: the executor first, then the witnesses in array order.

- Executor failure: the receipt is refused with that code.
- Witness result KW-1006 (identity or epoch not in the registry): the entry is stored as *unverified*.
- Any other witness failure (KW-8004, KW-8011, KW-8002, KW-1005): the whole receipt is refused with KW-3004.

A strict validator (fixtures) does not have the second rule: an unknown witness is KW-1006.

Then, in order:

1. Same content digest stored: duplicate (KW-3002, informational), nothing changes, no artifact event. This comes before
   KW-3004 too.
2. Executor: identity state (KW-8008, KW-8010); key `compromised` KW-8009; key `retired` and `signed_at` > `accept_until`
   KW-8009; no executor role KW-1207; role or peer revoked KW-1210.
3. A stored receipt of the same executor identity with the same `receipt_id`: KW-3013; the stored one stays as it is. A
   `receipt_id` is a number of its executor: another executor may use the same one, and only the content digest names one
   receipt.
4. A witness entry that verified but whose identity is not `ACTIVE`, whose key is `compromised` or retired with
   `signed_at` > `accept_until`, or that has no unrevoked witness role is stored but not counted as verified.

### Refused receipts

A refused receipt whose executor signature verified for a pinned identity (KW-3004, KW-3013, and every code of step 2) is
evidence. It is not stored as a receipt, but recorded once for each content digest and code, in the event
`receipt_rejected`: content digest, claimed capability digest, executor identity, `receipt_id`, quantity, code, with
KW-3013 the digest of the stored receipt, and the complete signed receipt. Replay verifies the signature again and requires that the
events before give exactly this refusal. A receipt whose signature does not verify for a pinned identity says nothing
about anybody and is only counted (`receipt-bundle-0.2.md`, *Import*).

Reconciliation never counts a refused receipt as an observation. It reports

- KW-3013 as the critical conflict `RECEIPT_ID_REUSE`, with both digests, on each capability that one of the two receipts
  names. The capability becomes `CONFLICT`. Only an executor that was accepted at the import can cause this, because step 2
  comes first.
- everything else in the list `unaccepted_receipts`, which stands beside the report: content digest, claimed capability digest, executor, `receipt_id`,
  quantity, codes. It is no conflict and changes no status: otherwise the holder of a stolen key of a peer could block any
  capability. A person has to review the list. A receipt that is accepted later leaves it. The report itself, which becomes
  part of the ledger, has only their number and the digest of the list: whoever has the key decides how long the list is.

One exception concerns the device's own identity. A receipt signed by any epoch of it that is not in this ledger shows
that the capability was used elsewhere, for example before a recovery. Whatever the code of the refusal, this device
prepares and commits no more deliveries under that capability (KW-6001). The status stays. So the holder of an old key of
this identity can stop capabilities on this device; the way out is a newly issued capability.

### Order, time and witnesses

No device time is used and there is no quarantine for receipts. `signed_at` is the signer's own claim; protection against
backdating is `compromised`, not `retired`. The verified-witness count is fixed at import. Reconciliation computes its own
count: distinct witness identities other than the executor that verify under usage `History`, whose identity is not
`REVOKED`, whose key is not `compromised`, and that hold an unrevoked witness role now. A device cannot register its own
identity as a peer; its own identity counts as holding the witness role, never the executor role.

## Example

```json
{
  "protocol": "kw-execution-receipt",
  "version": "0.2.0",
  "receipt_id": "0d9f5b2a-1c3e-4f5a-9b7c-2e4d6f8a0b1c",
  "source_capability_digest": "sha256:<64 hex>",
  "operation_id": "7a2b4c6d-8e0f-4a1b-9c3d-5e7f9a1b3c5d",
  "resource": { "class": "FOOD", "quantity": 2, "unit": "RATION" },
  "execution": { "status": "LOCALLY_COMPLETED", "evidence_digest": "sha256:<64 hex>",
                 "evidence_kind": "DELIVERY_ATTESTATION", "time_confidence": "DEGRADED",
                 "executed_at": "2026-11-08T12:00:00Z" },
  "privacy": { "disclosure_policy": "MINIMAL" },
  "causality": { "parent_event_digests": ["sha256:<64 hex>"] },
  "witnesses": [ { "identity_id": "kwi2-<64 hex, W>", "key_epoch": 1, "key_id": "kwk2-<64 hex>",
                   "suite": "id-MLDSA65-Ed25519-SHA512", "value": "<base64>" } ],
  "signature": { "identity_id": "kwi2-<64 hex, E>", "key_epoch": 0, "key_id": "kwk2-<64 hex>",
                 "suite": "id-MLDSA87-ECDSA-P384-SHA512", "signed_at": "2026-11-08T12:03:10Z",
                 "value": "<base64>" }
}
```
