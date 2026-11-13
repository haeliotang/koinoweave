<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 reproduce script contract

**Status:** `PACKAGE_ONLY`.

`check_reproduce_script.py` statically verifies `scripts/ic-r0/reproduce.sh`:

- strict mode;
- Python/Node preflight;
- Chrome preflight with clear failure;
- runs `verify_all.py`;
- runs `reuse lint`;
- prints key digests;
- is executable.

Result:

```text
IC-R0 reproduce script OK: prerequisites, checks and digests present
```

Artifact: [evidence/reproduce-script.json](evidence/reproduce-script.json).
