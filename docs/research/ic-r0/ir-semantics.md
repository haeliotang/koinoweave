<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 independent IR semantic audit

**Status:** `SIMULATION_ONLY`.

`scripts/ic-r0/check_ir_semantics.py` reads an exported v1-draft document as **data**
and does not import the simulator. This is a separate check from the simulator's own
`export_consistency` invariant.

## Checks

- JSON Schema validity;
- unique ids per collection;
- active members have consent records;
- private resources have members as owners;
- custodians are members;
- authority holders and `revocable_by` are members;
- commitments reference existing members, resources and authorities;
- disputes name a member complainant;
- collective grants have valid beneficiaries/holders/thresholds/approvals;
- `active` collective grants have an active authority;
- `pending` grants have no authority; `terminated` grants have no active authority;
- merge decisions have a valid decision, rationale and member recorder.

## Command

```bash
python3 scripts/ic-r0/check_ir_semantics.py
```

Output: [evidence/ir-semantics.json](evidence/ir-semantics.json).

## Negative fixture

The script mutates an active collective grant to remove its authority and confirms
the check rejects it. This is an in-memory fixture; it does not modify checked files.

## Cross-runtime comparison

`scripts/ic-r0/check_ir_cross_runtime.py` runs the Python semantic audit and an
independent JavaScript audit over five documents: the exported workshop IR, `examples/conflict.ir.json`, and
generated federation-failure, fission and exit IR fixtures. Both must report zero
errors; the comparison is recorded in `evidence/ir-cross-runtime.json`.

This is still two local implementations, not external validation.

## Limits

- Semantics here are structural; they do not prove real consent, identity or fairness.
- Schema validity and structural consistency are not cryptographic authenticity.
- The audit does not execute an institution or contact a runtime.
