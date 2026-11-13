<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 merge conflict preservation

**Status:** `SIMULATION_ONLY`.

`check_merge_conflicts.py` merges two institutions that each carry an offline
`OPEN_CONFLICT` and an active collective grant. It verifies that both conflict records
survive state, v1 export/import and full snapshot roundtrip, that a retained exit
obligation stays open and reachable, and that both collectives are retained as
`terminated` rather than silently inherited as active authority.

Result:

```text
IC-R0 merge conflicts OK: both sides' offline conflicts preserved
```

Artifact: [evidence/merge-conflicts.json](evidence/merge-conflicts.json).

## Bugs found

- `merge_institutions` compacted members, resources, authority ids, commitments,
  disputes, retained ids and collective grants, but never copied `conflicts`. Both
  sides' offline conflicts were silently dropped at merge time. The merge now copies
  both conflict lists before emitting `genesis`.
- An active collective grant was copied with status `active` even though merge
  deactivates every inherited authority, breaking `collective_threshold_respected`.
  Copied collectives are now `terminated` history; merge does not inherit authority.

## Boundary

- Preserving a record is not conflict resolution; open conflicts still force
  `REQUIRES_HUMAN_DECISION` in the compiler.
