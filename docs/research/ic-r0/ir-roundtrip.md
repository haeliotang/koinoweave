<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 IR roundtrip

**Status:** `SIMULATION_ONLY`.

`export_ir` can be reversed with `import_ir`. The `ir_roundtrip` scenario:

1. creates a state with a borrow, dispute, collective grant and merge decision;
2. exports it to v1-draft IR;
3. imports that document back into simulator state;
4. exports again;
5. asserts the two canonical documents are equal.

It also checks lifecycle and collective-grant state equality.

Every scenario invariant now includes `state_exportable_to_v1_ir`, which calls
`export_consistency` and checks membership, resources, authorities, commitments,
disputes, collective grants, merge decisions and federation parent field by field.

## Why this matters

The export and import paths exercise the same schema from both directions. This
catches fields that exist in state but are omitted from the IR (and vice versa), such
as collective grants and merge decisions.

## Limits

- Equality is structural, not a proof that real-world facts are true.
- Import does not create signatures or external trust.
- The roundtrip does not test real persistence, device loss or cross-implementation
  compatibility.
