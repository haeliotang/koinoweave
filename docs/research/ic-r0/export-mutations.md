<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 export consistency mutations

**Status:** `SIMULATION_ONLY`.

`check_export_mutations.py` mutates each mapped v1 export field in turn:

- lifecycle, membership, resources, authorities, commitments;
- disputes, conflicts, successors, retained commitments;
- federation, collective grants, merge decisions.

It requires the unmodified document to be consistent and every mutation to be rejected
by `export_consistency`.

Result:

```text
IC-R0 export mutation audit OK: 12 mutations detected
```

Artifact: [evidence/export-consistency-mutations.json](evidence/export-consistency-mutations.json).

## Boundary

- This proves field-level detection for this fixture, not that every possible semantic
  corruption is detected.
