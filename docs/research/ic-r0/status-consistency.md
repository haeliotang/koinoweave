<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 status consistency

**Status:** `PACKAGE_ONLY`.

`check_status_consistency.py` requires the consolidated [status](status.md) to:

- list all six research directions;
- state `EXTERNAL_VALIDATION_PENDING`;
- contain no real-world validation claim;
- match acceptance `external_validation = PENDING`;
- match zero external submissions and no participants.

Result:

```text
IC-R0 status consistency OK: directions and pending claims match evidence
```

Artifact: [evidence/status-consistency.json](evidence/status-consistency.json).
