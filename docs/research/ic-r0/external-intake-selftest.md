<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 external intake self-test

**Status:** `SIMULATION_ONLY`.

`check_external_intake.py` exercises the intake in a temporary directory:

1. writes the valid compiler submission and a generated adapter submission, requiring
   `OK` with both accepted;
2. replaces them with an unknown-format file and requires `REJECTED`;
3. confirms `external_validation` remains false.

Result:

```text
IC-R0 external intake self-test OK: valid accepted, broken rejected
```

Artifact: [evidence/external-intake-selftest.json](evidence/external-intake-selftest.json).

## Boundary

This tests the intake code path, not an external implementation.
