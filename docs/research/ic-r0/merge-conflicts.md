<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 merge conflict preservation

**Status:** `SIMULATION_ONLY`.

`check_merge_conflicts.py` merges two institutions that each carry an offline
`OPEN_CONFLICT`, then verifies both records survive state, v1 export and import.

Result:

```text
IC-R0 merge conflicts OK: both sides' offline conflicts preserved
```

Artifact: [evidence/merge-conflicts.json](evidence/merge-conflicts.json).

## Bug found

`merge_institutions` compacted members, resources, authority ids, commitments,
disputes, retained ids and collective grants, but never copied `conflicts`. Both
sides' offline conflicts were silently dropped at merge time. The merge now copies
both conflict lists before emitting `genesis`.

## Boundary

- Preserving a record is not conflict resolution; open conflicts still force
  `REQUIRES_HUMAN_DECISION` in the compiler.
