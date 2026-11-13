<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 federation trace audit

**Status:** `SIMULATION_ONLY`.

`check_federation_trace.py` replays recorded federation events:

- `federation_joined` records the delegated authority set;
- `federation_failed` must deactivate exactly that set and assert local preservation;
- after failure, no delegated or `federation:` authority may remain active.

Current result:

```text
IC-R0 federation trace OK: 1 scenarios, 1 failures
```

Artifact: [evidence/federation-trace.json](evidence/federation-trace.json).

## Boundary

- One fixed scenario currently exercises federation failure.
- This is event-level conformance, not a full history proof or a real network test.
