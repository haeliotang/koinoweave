<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 seed sweep

**Status:** `SIMULATION_ONLY`.

`scripts/ic-r0/check_seed_sweep.py` runs every scenario under 21 seeds (1–20 plus the
default seed) and checks:

- all machine invariants in every scenario;
- the lab trace is deterministic for a fixed seed;
- lab traces differ across seeds.

## Current result

```text
IC-R0 seed sweep OK: 21 seeds, 630 scenario runs, 21 unique lab traces
```

Artifact: [evidence/seed-sweep.json](evidence/seed-sweep.json).

## Boundary

- The sweep tests deterministic model robustness, not real-world variation.
- A green sweep does not prove fairness, security or correct use of funds.
- The sweeps use the same implementation; external implementers are separate.
