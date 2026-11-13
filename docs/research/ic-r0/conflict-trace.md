<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 conflict trace conformance

**Status:** `SIMULATION_ONLY`.

`scripts/ic-r0/check_conflict_trace.py` replays recorded conflict events against
`models/conflict.tla` action ordering:

```text
record conflict -> explicit decision
```

It rejects decisions without a recorded conflict, decisions on non-open conflicts,
non-member deciders, invalid decisions and missing rationales.

Current result:

```text
IC-R0 conflict trace OK: 2 conflicts, 1 decisions
```

Artifact: [evidence/conflict-trace.json](evidence/conflict-trace.json).

## TLA+ model

`models/conflict.tla` is checked by TLC:

- 28 states generated, 14 distinct;
- no invariant violation;
- `EventualResolution == (status = "open") => (<> (status = "resolved"))` holds
  under weak fairness of `RecordConflict` and `Decide`;
- a temporary mutation setting `decision' = "none"` violates
  `Inv_ResolvedHasDecision`.

Logs: [tlc-conflict.log](evidence/tlc-conflict.log) and
[tlc-conflict-counterexample.log](evidence/tlc-conflict-counterexample.log).

## Alloy static check

`models/conflict.als` checks the same decision constraint relationally:
`NoResolvedWithoutDecision` and `NoOpenWithDecision` are UNSAT within 4-object bounds;
a temporary mutation produces SAT. See `evidence/alloy-conflict.log`.

## Boundary

- Tiny bounded state machine; not a real-world decision proof.
- The trace check covers only recorded conflict/decision events.
