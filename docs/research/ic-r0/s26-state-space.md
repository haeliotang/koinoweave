<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 S26 state-space check

**Status:** `SIMULATION_ONLY`; bounded independent model, not TLA+/Alloy.

`check_s26_state_space.py` is a small exhaustive state-space model written separately
from the simulator. It enumerates the reachable states of:

- founder active/exited;
- grant authority absent/pending/active;
- termination authority absent/pending/active (the same threshold shape covers
  dissolve and fission);
- dissolution.

It checks:

- grant/dissolve authority can become active only after **two distinct** approvals;
- one approval leaves the grant pending with no authority;
- dissolution after founder exit requires a recovered termination authority;
- a recovery path to dissolution exists after founder exit.

Result:

```text
IC-R0 S26 state space OK: 32 states, recovery path exists
```

Artifact: [evidence/s26-state-space.json](evidence/s26-state-space.json).

## Boundary

This is a tiny hand-written model of the rule, not a TLA+/Alloy proof and not a
substitute for external validation.
