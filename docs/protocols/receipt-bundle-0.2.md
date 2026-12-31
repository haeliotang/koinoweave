<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Receipt bundle 2 and identity-records file 1

Both are unsigned carriers. Nothing in them is trusted except through the signatures of the contained objects, and importing them never pins an identity or creates trust.

## `kw-receipt-bundle/2`

Schema `specs/kw-receipt-bundle/2/schema.json`. All members mandatory, no others.

| Member | Meaning |
|---|---|
| `format` | `kw-receipt-bundle/2` |
| `bundle_id` | UUID v4 |
| `created_at_unix` | seconds, 0..253402300799 |
| `origin_identity_id` | claimed exporter, information only |
| `identity_records` | KW-004 records, 0..4096, sorted by (`identity_id`, `seq`, `record_digest`) |
| `capabilities` | KW-001 envelopes, 0..4096 |
| `receipts` | KW-002 receipts, 0..4096 |

Array items are the complete objects, not strings.

## `kw-identity-records/1`

Schema `specs/kw-identity-records/1/schema.json`: `{format, identity_id, records}` with 1..4096 records of that one identity. A record with another `identity_id` is KW-8007. A file may start at a record whose
parent the receiver already holds. It is the format of `kw identity export`, `--records`, and of the overflow files below.

## Limits

| Object | Maximum |
|---|---:|
| bundle or identity-records file, raw bytes | 1048576 |
| capability, receipt, checkpoint, binding | 262144 |
| identity record | 65536 |

The file size is checked before reading. A standalone artifact is measured in raw bytes; an object inside a carrier is measured as its KW-CJ encoding. Too large is KW-1001.

## Export

A bundle holds the selected receipts, the capabilities they reference, and the head ancestry of every issuer, executor, witness and the origin that is known locally. For an identity in CONFLICT it holds the ancestry
of two unrelated records that prove the conflict; for REVOKED the ancestry of the recovery `revoke`. If all this exceeds the limit, the identity chains are written as separate identity-records files, split between
records in `seq` order, and `identity_records` is empty. If the receipts alone do not fit, export refuses and asks for a selection.

## Import

1. Size and strict JSON over the whole file: KW-1001. `format` missing, wrong, or any other schema violation of the carrier: KW-5007. Nothing is imported.
2. Identity records, grouped by `identity_id`, by `kw-004-identity-0.2.md` section 4. Identities that are not pinned are reported (KW-1006) and not stored.
3. Capabilities in array order, then receipts in array order, each by its own pipeline from P1 (size) on.

Refused capabilities and receipts are recorded in two ways. If the signature verified for a pinned identity, there is one event for the item: `capability_rejected`, or `receipt_rejected` with the evidence of
`kw-002-receipt-0.2.md`, *Refused receipts*. All others (malformed, unknown signer, suite not permitted, bad signature) cost nothing to make, so they share one event `import_items_rejected` for the whole import: SHA-256 of
the file, claimed origin, their number, and the number for each kind and code. It is written last. The report still names every item.

One transaction per identity, capability and receipt. A failure is reported as an issue with its position and code and does not stop the rest. A receipt whose capability is unknown is stored and reported by
reconciliation (KW-3003), as in 0.1.
