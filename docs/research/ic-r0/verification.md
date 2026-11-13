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
IC-R0 verification: 19/19 checks passed
```

## Checks

1. deterministic self-test
2. IR migration
3. v0 schema validation
4. simulator-to-v1 export schema
5. independent IR semantic audit
6. cross-runtime IR semantic comparison
7. operation traceability
8. acceptance audit
9. DP-COMMONS/DP-DIGNITY cross-language conformance
10. static UI accessibility
11. keyboard E2E
12. visual model tests
13. external contract self-test
14. TLA trace conformance
15. TLA workshop trace conformance
16. seed sweep
17. fuzz sweep
18. illegal-state fixtures
19. review manifest

## CI

`.github/workflows/research-ic-r0.yml` runs the same 13 checks on changes under
`docs/research/ic-r0/**` or `scripts/ic-r0/**`. It installs Python `jsonschema`, Node
24 and Chrome for the keyboard check, and sets `REA_CHROME` for the test script.

The workflow is research-only: it has no deployment step, no secrets and no
protocol-baseline paths.

## Boundary

This is a local reproducibility runner. It does not run Rust workspace tests, does not
represent external validation, and does not execute a Koinoweave production path.
