<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 multi-community fuzz

**Status:** `SIMULATION_ONLY`.

`scripts/ic-r0/check_fuzz_multi.py` exercises two communities, merges them with explicit
consents and bootstrap grants, then runs 20 random post-merge actions including borrow,
return, dispute, exit, grant, collective proposal, fission and dissolution.

For every seed it checks:

- all machine invariants after each step;
- merged IDs are unique (a collective and its authority intentionally share one id);
- merge preserves both sides' namespaced disputes and offline conflicts, and they
  remain after 20 post-merge actions;
- dissolution/fission does not drop open obligations;
- event replay reproduces the final state hash;
- the final state passes the independent IR semantic audit;
- the final state compiles to `SIMULATION_PLAN_ONLY` with `production_usable=false`.

Current result:

```text
IC-R0 multi-community fuzz OK: 10 seeds, invariants/replay/ids hold
```

Artifact: [evidence/fuzz-multi.json](evidence/fuzz-multi.json).

## Bug found

The first multi-community run found that an active collective authority could be held
by a member who then exited: `exit_member` deactivated the authority but left the grant
`active`. Fixed by marking such grants `terminated`; `collective_beneficiary_exit`
regression scenario covers it.

## Boundary

- Randomized research policy, not a real agent or deployment.
- Green fuzz is not proof of safety or fairness.
