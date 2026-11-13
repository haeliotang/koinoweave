<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 offline conflict export

**Status:** `SIMULATION_ONLY`.

Offline conflicting allocations are retained rather than silently resolved.
The v1-draft IR now includes an optional `conflicts` array:

```json
{
  "resource": "drill",
  "branches": ["left", "right"],
  "resolution": "OPEN_CONFLICT"
}
```

`check_conflict_roundtrip.py` builds a partition scenario, exports it, imports it and
checks that the conflict remains open and the resource stays borrowed.

It also records an explicit human decision: `resolve_conflict` requires an active
resolve authority, a valid decision (`adopt_left` / `adopt_right` / `split`) and a
non-empty rationale. The decision, decider and rationale survive export/import.

Current result:

```text
IC-R0 conflict roundtrip OK: open conflict preserved through v1 IR
```

Artifact: [evidence/conflict-roundtrip.json](evidence/conflict-roundtrip.json).

## Compiler behaviour

`compile_institution` adds a `require_explicit_conflict_decisions` plan step:

- open conflict → `human_decision_required: true`;
- recorded decision → `human_decision_required: false`;
- invalid resolution/decision/rationale → `REQUIRES_HUMAN_DECISION`.

The compiler never auto-resolves a conflict.

## Cross-runtime audit

`examples/conflict.ir.json` is a resolved-conflict fixture audited by both Python and
JavaScript semantic validators; see [ir-semantics.md](ir-semantics.md).

## Boundary

- The conflict is represented as data; no automatic resolution or merge is performed.
- This is not a CRDT or network-conflict algorithm.
- No real offline device or partition is involved.
