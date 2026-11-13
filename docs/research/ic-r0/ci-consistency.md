<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 CI/document consistency

**Status:** `PACKAGE_ONLY`.

`check_ci_consistency.py` requires:

- `verification.md` headline count equals the real `verify_all.CHECKS` count;
- `README.md` describes the CI step with the same count;
- the research workflow invokes `verify_all.py`;
- the workflow contains no deployment step.

Current result:

```text
IC-R0 CI consistency OK: docs and workflow match 48 checks
```

Artifact: [evidence/ci-consistency.json](evidence/ci-consistency.json).

## Found issue

The verification doc still said the CI ran "the same 13 checks"; it now states the real
count and this guard prevents drift.
