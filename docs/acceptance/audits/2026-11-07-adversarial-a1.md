<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Adversarial finding A1 — receipt identity collision (CONFIRMED BLOCKER, FIXED)

**Status:** adversarial audit finding, not a G2A-T01 independent reproduction, not a gate record.
The audit report that found this is labelled `ADVERSARIAL_AUDIT_NOT_T01`; this document records the
defect, the reproduction, and the regression that now guards it.

## Defect

`import_receipt_bundle` discarded the boolean result of `insert_receipt`. A validly signed receipt
whose `receipt_id` matched an existing row but whose canonical content differed was therefore:

- not stored (uniqueness constraint), yet
- still appended as a `receipt_ingested` event, and
- reported as `receipts_imported=1`.

Result: the accepted event log no longer matched the deterministic projection; `kw replay` failed
with `KW-4006` and did not repair itself.

## Reproduction (pre-fix)

A trusted peer-signed receipt with a fixed `receipt_id` was imported, then a second receipt with the
same `receipt_id` but different canonical content was imported:

```
first import: imported=1 duplicate=0
second import (same receipt_id, different digest): imported=1 duplicate=0
receipt rows: 1
replay: projections_match=false
```

## Fix

- Identity is the complete canonical receipt content, not a caller-supplied digest.
- Same `receipt_id` + same canonical content remains an idempotent duplicate (no event).
- Same `receipt_id` + different canonical content is rejected atomically with the new stable code
  `KW-3013 RECEIPT_ID_COLLISION`.
- Rejection occurs before the event append; the transaction rolls back, so the receipt row set,
  event count and replay digest are unchanged.
- A declined `insert_receipt` is reclassified from the persisted row; no event can be appended for
  a row that was not stored.

Regression: `crates/kw-kernel/tests/receipt_id_collision.rs` (trusted peer signature, collision
atomicity, duplicate idempotency, projection/replay consistency).

## Explicit non-claims

This document does not set `GRANTED`, does not authorize deployment or T04, and does not substitute
for G2A-T01 independent reproduction. The G0/G1 r3 evidence record must be reviewed independently.
