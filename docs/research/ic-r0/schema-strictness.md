<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 schema strictness

**Status:** `SIMULATION_ONLY`.

`check_schema_strictness.py` walks the core contract schemas and rejects any object that
sets `additionalProperties: true`. Unknown fields should fail a contract, not be silently
accepted.

The audit treats an object without `additionalProperties: false` as open (JSON Schema
default), not only explicit `true`. This exposed `compiler-plan.schema.json`: its
top-level and plan-item objects were open and the plan's `invariants` field was not
declared. Both are fixed.

Result:

```text
IC-R0 schema strictness OK: 4 contracts closed
```

Artifact: [evidence/schema-strictness.json](evidence/schema-strictness.json).
