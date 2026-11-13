<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 simulator -> v1-draft IR export

**Status:** `SIMULATION_ONLY / EXTERNAL_VALIDATION_PENDING`.

`export_ir(institution)` maps simulator state to the v1-draft research schema. It is a
data projection, not a signed transfer and not a production export.

## Covered records

- institution id/lifecycle/rules version;
- members and consent records;
- resources, ownership and custody;
- authorities with `remaining_uses`, `expires_at` and `revocable_by`;
- commitments and disputes;
- collective grants;
- auditable merge decisions.

## Verification

```bash
python3 scripts/ic-r0/validate_export.py
```

The script builds a state with a borrow, dispute, activated collective grant and a
merge decision, exports it, validates against `institution-ir-1-draft.schema.json`,
and writes `evidence/exported-workshop.ir.json`.

It also checks representative fields (for example the drill custodian is Bob).

## Boundary

- Exporting does not create signatures or legal effect.
- The export is a research fixture, not a production data format.
- Schema validity does not prove the underlying facts are true.
