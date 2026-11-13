<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 branch scope audit

**Status:** `PACKAGE_ONLY`.

`check_branch_scope.py` compares `main...HEAD` (or `origin/main`) and requires every
changed path to stay inside:

- `docs/research/`
- `scripts/ic-r0/`
- `REUSE.toml`
- `.github/workflows/research-ic-r0.yml`

If no base ref is available (for example a shallow CI checkout), it records `SKIPPED`
rather than claiming a clean audit.

Result on the research branch:

```text
IC-R0 branch scope OK: 250 changed files inside research paths
```

Artifact: [evidence/branch-scope.json](evidence/branch-scope.json).
