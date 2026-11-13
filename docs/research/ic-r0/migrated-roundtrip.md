<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 migrated v1 roundtrip

**Status:** `SIMULATION_ONLY`.

`check_migrated_roundtrip.py` takes the v0→v1 migrated fixture and verifies:

- semantic audit accepts it;
- `import_ir` loads it;
- re-export remains consistent;
- federation is `none`;
- compiler is plan-only and non-production.

Result:

```text
IC-R0 migrated v1 roundtrip OK: import/export/compiler agree
```

Artifact: [evidence/migrated-roundtrip.json](evidence/migrated-roundtrip.json).
