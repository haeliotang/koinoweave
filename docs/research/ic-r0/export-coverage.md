<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 state-to-export coverage

**Status:** `SIMULATION_ONLY`.

`check_export_coverage.py` maps every field of `Institution.state()` to a v1 export
location and fails if:

- a state field has no mapping;
- a mapping refers to a field that no longer exists in state;
- a mapped export target is absent;
- `export_consistency` rejects the resulting document.

Current result:

```text
IC-R0 export coverage OK: 12 state fields mapped
```

Mappings include lifecycle, membership, resources, authorities, commitments, disputes,
conflicts, successors, retained commitments, federation, collective grants and merge
decisions.

Artifact: [evidence/export-coverage.json](evidence/export-coverage.json).

## Why

Three portability gaps were found manually (conflicts, federation status, fission
successors, retained exit obligations); this check makes a new state field fail until it
is explicitly mapped or deliberately excluded.

## Boundary

- Coverage proves structural mapping, not semantic correctness or real-world validity.
