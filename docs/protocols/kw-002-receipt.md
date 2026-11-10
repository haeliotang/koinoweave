<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# KW-002 Execution Receipt v0.1

Status: `[IMPLEMENTED v0.1]` types, canonical form, layered Ed25519 signatures and
fixture-tested validation (`kw-contract`); receipt ingestion and reconciliation (`kw-kernel`,
`kw-settlement`). `[NOT IMPLEMENTED]` zero-knowledge nullifiers (Gate G3), authoritative final
settlement (Gate G4+), real Traceweave import.

Schema: `specs/kw002-receipt/schema.json`. Canonical form and signature coverage:
`docs/protocols/canonical-encoding.md`. Validation order: `docs/protocols/validation.md`.

## Three kinds of evidence — do not conflate them

| Layer | What it proves | What it does not prove |
| ----- | -------------- | ---------------------- |
| Executor signature | This device, holding `signature.key_id`, claims the operation happened | That the device is honest, uncompromised, or that goods existed |
| Witness signatures | Named witnesses also signed the same claim | That witnesses are independent, truthful, or not colluding/coerced |
| Physical record | (outside the protocol) a delivery actually reached a person | — |

A receipt is therefore a **provisional claim**, not a proof of delivery and never by itself a
settlement. Reconciliation can find contradictions; adjudication belongs to the governance
layer (Axioweave) after review, not to a nullifier check or a signature.

## Fields

| Field | Type | Meaning |
| ----- | ---- | ------- |
| `protocol` | `"kw-execution-receipt"` | Protocol identifier |
| `version` | `"0.1.<n>"` | Receipt generation |
| `receipt_id` | UUID v4 | Identity of this receipt (dedupe key) |
| `source_capability_digest` | `sha256:` | Digest of the **complete** canonical KW-001 envelope |
| `operation_id` | UUID v4 | Local operation identity, used to detect duplicate claims |
| `resource.class` / `.quantity` / `.unit` | enum/int/enum | Actually delivered amount (quantity ≤ capability maximum is checked at reconciliation) |
| `execution.status` | `LOCALLY_COMPLETED` \| `PENDING_REVIEW` | `PENDING_REVIEW` preserves under-evidenced emergency deliveries; it is not a rejection |
| `execution.evidence_digest` | `sha256:` | Digest of an evidence object (not transported in v0.1) |
| `execution.evidence_kind` | enum | `DELIVERY_ATTESTATION`, `SERVICE_ATTESTATION`, `DEVICE_DECLARATION` |
| `execution.time_confidence` | enum | Time knowledge the executor had: `TRUSTED_ANCHOR`, `DEGRADED`, `UNVERIFIED` |
| `execution.executed_at` | RFC 3339 UTC | Claimed execution time |
| `privacy.disclosure_policy` | `MINIMAL` \| `NONE` | Disclosure profile (reserved) |
| `privacy.nullifier_scope` / `.nullifier_hash` | optional | Reserved for Gate G3 anonymous qualification proofs; not produced by v0.1 |
| `causality.parent_event_digests` | array ≤64, unique | Local event digests this operation depends on, for audit and replay |
| `witnesses[]` | ≤10 entries | `key_id`, `algorithm`, `value`; key ids unique |
| `signature.key_id` / `.algorithm` / `.value` | | Executing device's signature |

Receipts with no witnesses are structurally valid: witness policy is defined per resource
capability (`minimum_witnesses`), not globally. Requiring two witnesses for all deliveries would
block emergency aid; instead the policy decides, and emergency deliveries can be recorded as
`PENDING_REVIEW`.

## Signature layering

1. Witnesses sign the pre-signature claim (all signature values excluded):
   `witness_payload = KW-CJ(receipt without signature, without any witnesses[i].value)`
2. The executor signs the complete receipt except `signature.value`:
   `executor_payload = KW-CJ(receipt with signature.value removed)`

The executor signature covers witness signature values; the witness signatures do not cover the
executor signature. Adding or changing a witness after the executor signs invalidates the
executor signature — this is intentional.

`receipt_digest = sha256(KW-CJ(complete receipt))`. Dedupe and reconciliation use this digest.
An imported receipt is stored only after executor signature verification under locally known
key material; unknown executor key material is an ingestion failure (`KW-1006`), not a silent
"unverified accepted". Witness keys may be absent; per-witness verification results are
recorded and weighted as evidence.

## Reconciliation, not adjudication

`kw-settlement` consumes observed receipts and capability quotas and reports conflicts:

| Conflict | Trigger | Severity |
| -------- | ------- | -------- |
| `OVER_QUANTITY` | observed quantity > capability maximum | Critical |
| `OVER_USE` | observed receipts > `maximum_offline_uses` | Critical |
| `DUPLICATE_RECEIPT_DIGEST` | same receipt digest observed twice | Critical |
| `DUPLICATE_OPERATION` | two receipts claim one `operation_id` | Warning |
| `RECEIPT_TIME_ANOMALY` | `executed_at` outside validity window, or `UNVERIFIED` time outside window | Warning |
| `WITNESS_MINIMUM_NOT_MET` | witness count < capability minimum | Warning |
| `RECEIPT_RESOURCE_MISMATCH` | resource class/unit differs from capability | Critical |
| unknown capability | receipt digest matches no ingested capability | Critical |

A report with no conflicts is labelled **"no conflict detected in the observed set"**, never
"settled". The absence of a receipt is not evidence of absence of delivery; the report states
how many receipts were observed. Final settlement requires an authorized settlement process
outside the offline device. This is recorded as an explicit invariant of the crate: there is no
`SETTLED` variant in the offline status enum.

## Media and transports

Receipts travel as canonical JSON inside offline bundles (KW-003) and are verified
independently on ingestion. Transport frames are unauthenticated; only the receipt signatures
matter. Duplicate ingestion is idempotent by receipt digest.

## Example

```json
{
  "protocol": "kw-execution-receipt",
  "version": "0.1.0",
  "receipt_id": "0d9f5b2a-1c3e-4f5a-9b7c-2e4d6f8a0b1c",
  "source_capability_digest": "sha256:5c1e…",
  "operation_id": "7a2b4c6d-8e0f-4a1b-9c3d-5e7f9a1b3c5d",
  "resource": { "class": "FOOD", "quantity": 2, "unit": "RATION" },
  "execution": {
    "status": "LOCALLY_COMPLETED",
    "evidence_digest": "sha256:9f8e…",
    "evidence_kind": "DELIVERY_ATTESTATION",
    "time_confidence": "DEGRADED",
    "executed_at": "2026-11-08T12:00:00Z"
  },
  "privacy": { "disclosure_policy": "MINIMAL" },
  "causality": { "parent_event_digests": ["sha256:1b2c…"] },
  "witnesses": [
    { "key_id": "witness-1", "algorithm": "Ed25519", "value": "<88-char base64>" }
  ],
  "signature": {
    "key_id": "device-1",
    "algorithm": "Ed25519",
    "value": "<88-char base64>"
  }
}
```

## Non-claims

- A receipt with witnesses does not prove the witnesses were independent or present.
- `time_confidence` is the executor's claim about its own clock knowledge.
- `privacy` nullifier fields exist in the schema for forward compatibility; v0.1 does not
  implement Semaphore proofs, does not generate nullifiers, and does not detect sybil identities.
- Receipts do not carry personal identity data by design. Correlating receipts across events via
  operation ids or timestamps is a privacy surface that must be assessed before field use.
