<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 exit / retained-obligation export

**Status:** `SIMULATION_ONLY`.

Exiting a member retains the IDs of their open obligations. Those IDs are now part of
simulator state and the v1-draft document:

```json
"retained_commitments": ["commitment-1"]
```

`check_exit_roundtrip.py` borrows, records an open dispute, exits the borrower, exports
and imports the document, and checks retained IDs, the still-open obligation, the
retained dispute, the retained offline conflict, inactive member authority, member
status, semantic audit and compiler outcome.

Result:

```text
IC-R0 exit roundtrip OK: retained obligation preserved after exit
```

Artifact: [evidence/exit-roundtrip.json](evidence/exit-roundtrip.json).

## Bug found

`retained_commitments` was previously excluded from both `state()` and v1 export, so
state hashes and imported documents could not show that an exit had retained an
obligation. It is now included and semantically checked.

## Boundary

- Retaining the ID is a data-level statement; enforcement is not modeled.
