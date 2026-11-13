<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 verification runner

**Status:** `SIMULATION_ONLY`.

`scripts/ic-r0/verify_all.py` runs all research checks in a fixed order and writes
[evidence/verification.json](evidence/verification.json).

```bash
python3 scripts/ic-r0/verify_all.py
```

Current result:

```text
IC-R0 verification: 11/11 checks passed
```

## Checks

1. deterministic self-test
2. IR migration
3. v0 schema validation
4. simulator-to-v1 export schema
5. independent IR semantic audit
6. operation traceability
7. acceptance audit
8. DP-COMMONS/DP-DIGNITY cross-language conformance
9. static UI accessibility
10. keyboard E2E
11. visual model tests

## Boundary

This is a local reproducibility runner. It does not run Rust workspace tests, does not
represent external validation, and does not execute a Koinoweave production path.
