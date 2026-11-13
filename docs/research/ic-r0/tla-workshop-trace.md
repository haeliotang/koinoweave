<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 workshop TLA trace conformance

**Status:** `SIMULATION_ONLY`.

`scripts/ic-r0/check_tla_workshop_trace.py` replays workshop events using the
preconditions of `models/workshop.tla`:

- `authority_granted` / `federation_joined` / `collective_activated` establish borrow
  authorities;
- `resource_borrowed` requires active institution, active member, matching authority
  and available resource;
- `resource_returned` requires an open obligation;
- dispute/resolve require active context;
- exit requires active member and removes held authorities;
- dissolve requires active lifecycle, clears active authorities and must not change the
  obligation set (matching the termination TLA properties).

Current evidence:

```text
IC-R0 workshop trace conformance OK: 240 events
```

Artifact: [evidence/tla-workshop-trace.json](evidence/tla-workshop-trace.json).

A negative fixture with a borrow and no authority is rejected.

## Boundary

- Events outside the small workshop TLA model (federation failure, merge decisions,
  collective proposals, fission, partition) are skipped rather than modeled.
- The replay uses final-recorded membership/resource status where needed; it is not a
  full history proof.
- No real signatures, people or legal effects are checked.
