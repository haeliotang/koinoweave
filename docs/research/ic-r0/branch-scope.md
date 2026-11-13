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
IC-R0 branch scope OK: all changed files inside research paths
```

The artifact stores the verdict and the allowed prefixes, not a changed-file count:
committing this artifact would itself change that count and make the check
non-reproducible. The exact count is printed by the check but deliberately not
recorded in the artifact or this document.

Artifact: [evidence/branch-scope.json](evidence/branch-scope.json).
