<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 TLA trace conformance

**Status:** `SIMULATION_ONLY`.

`scripts/ic-r0/check_tla_trace.py` replays recorded collective events using the action
order of `models/collective.tla`:

```text
proposed -> approved* -> activated
```

It rejects:

- approvals before proposal;
- approvals after activation;
- approvals from non-holders;
- activation before proposal;
- activation below the recorded threshold;
- duplicate activation.

## Current result

```text
IC-R0 TLA trace conformance OK: 6 grants, 6 activations
```

Artifact: [evidence/tla-trace-conformance.json](evidence/tla-trace-conformance.json).

## Boundary

- This checks recorded traces against a small action ordering; it is not a full TLA
  history proof.
- It does not model member exit's effect on active threshold; simulator policy is
  separate and documented.
- It does not validate real signatures or votes.
