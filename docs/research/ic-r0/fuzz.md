<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 randomized adversarial fuzz

**Status:** `SIMULATION_ONLY`.

`scripts/ic-r0/check_fuzz.py` runs 20 seeds with 40 random adversarial steps each.
Actions include borrow/return, dispute/resolve, exit, grant, collective proposal,
conflict recording/decision and dissolution. At the end of every run the state is
exported to v1 IR, compiled, and the compiler plan is validated against
`compiler-plan.schema.json`; `production_usable` must remain false. Rejections are counted but not required; every step checks all machine
invariants, and every completed run is replayed with a state-hash comparison.

## Current result

```text
IC-R0 fuzz OK: 20 seeds x 40 steps, invariants and replay hold
```

Artifact: [evidence/fuzz.json](evidence/fuzz.json).

## Boundary

- The policy is a deterministic pseudo-random research agent, not a human or LLM.
- A green fuzz run is not proof of safety, fairness or production readiness.
- It exercises the current model's action space, not real deployment failures.
