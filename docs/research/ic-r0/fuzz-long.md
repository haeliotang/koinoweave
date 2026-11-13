<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 extended fuzz

**Status:** `SIMULATION_ONLY`.

`check_fuzz_long.py` reuses the randomized policy from `check_fuzz.py` on 100
additional seeds (21–120). Each run checks all invariants, replays the trace, exports
v1 IR, validates the compiler plan schema and requires `production_usable=false`.

Current result:

```text
IC-R0 long fuzz OK: 100 additional seeds
```

Artifact: [evidence/fuzz-long.json](evidence/fuzz-long.json).

## Boundary

- Same local implementation and policy family; this is wider seed coverage, not
  external validation or real-world robustness.
- A green run does not prove fairness, safety or production readiness.
