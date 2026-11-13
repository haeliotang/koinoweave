<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 evidence replay

**Status:** `SIMULATION_ONLY`.

`check_evidence_replay.py` re-runs all 33 scenarios from the recorded seed and compares
each scenario's `state_hash`, `trace_hash`, `status` and event count with the checked-in
evidence.

Result:

```text
IC-R0 evidence replay OK: 33 scenarios match
```

Artifact: [evidence/evidence-replay.json](evidence/evidence-replay.json).

## Found issue

Before this check, the main evidence still carried `state_hash` values from before
`retained_commitments` entered `state()`; all 33 scenarios were stale. The evidence was
regenerated and now replays exactly.

## Boundary

Replay proves determinism and freshness of this model revision, not real-world
behavior.
