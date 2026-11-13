<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 event trace structure

**Status:** `SIMULATION_ONLY`.

`check_event_schema.py` audits every recorded event:

- `seq` is exactly `1..n` per scenario;
- `kind` and `actor` are non-empty strings;
- `kind` appears in the traceability event set;
- the event is JSON-serializable.

Result:

```text
IC-R0 event schema OK: 484 events across 32 scenarios
```

Artifact: [evidence/event-schema.json](evidence/event-schema.json).

## Boundary

This is structural consistency, not proof of real-world event occurrence.
