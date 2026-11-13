<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 Python/JS illegal-state parity

**Status:** `SIMULATION_ONLY`.

`check_ir_semantics_parity.py` runs both local semantic audits over every illegal
fixture built by `check_illegal_states.py` and requires both to reject each case.

Result:

```text
IC-R0 IR semantics parity OK: 15 illegal cases rejected by both
```

Artifact: [evidence/ir-semantics-parity.json](evidence/ir-semantics-parity.json).

## Boundary

- Both implementations are local; agreement does not establish external validation.
