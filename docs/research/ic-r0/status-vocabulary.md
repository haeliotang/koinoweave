<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 status vocabulary

**Status:** `PACKAGE_ONLY`.

`check_status_vocabulary.py` scans every evidence JSON and allows only:

- `OK`
- `FAILED`
- `SIMULATED`
- `PARTIAL_SIMULATION`
- `EXTERNAL_VALIDATION_PENDING`

Any status implying real-world validation, production readiness or deployment fails.
`external_validation` may only be `PENDING` (or absent/False for intake).

Result:

```text
IC-R0 status vocabulary OK: 53 evidence files, no validation claims
```

Artifact: [evidence/status-vocabulary.json](evidence/status-vocabulary.json).
