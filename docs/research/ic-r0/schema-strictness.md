<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 schema strictness

**Status:** `SIMULATION_ONLY`.

`check_schema_strictness.py` walks the core contract schemas and rejects any object that
sets `additionalProperties: true`. Unknown fields should fail a contract, not be silently
accepted.

This round closed the last open object: `federation`.

Result:

```text
IC-R0 schema strictness OK: 4 contracts closed
```

Artifact: [evidence/schema-strictness.json](evidence/schema-strictness.json).
