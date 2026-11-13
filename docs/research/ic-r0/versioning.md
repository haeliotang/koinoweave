<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 IR versioning and compatibility (research)

**Status:** `EXPERIMENTAL_NON_NORMATIVE`.

## Current version

Only `institution-ir/0` is accepted. The JSON Schema and compiler both reject any
other `ir_version`.

## Compatibility rules

- **Exact-match gate:** an unknown version returns `REQUIRES_HUMAN_DECISION`; it is
  never silently coerced to the current version.
- **No silent unknown sections:** the schema rejects unknown top-level sections and
  unknown fields inside core objects unless a new schema version declares them.
- **Additions need a version bump:** new optional fields are not retrofitted into
  `institution-ir/0`; they require a new research version and fixtures.
- **Migration must preserve critical facts:**
  - active-member consent records;
  - open and historical obligations;
  - dispute ids and resolution history;
  - private ownership and custody;
  - authority history and already-completed acts.
- **No retroactive invalidation:** a migration may not turn a previously valid act
  into an invalid one without an explicit recorded transition.
- **Unknown enums** return `REQUIRES_HUMAN_DECISION` rather than being dropped.

## Tests

```bash
python3 scripts/ic-r0/validate_ir.py
python3 scripts/ic-r0/ic_r0.py --compile docs/research/ic-r0/examples/workshop.ir.json
```

`validate_ir.py` rejects an unknown `ir_version` and unknown top-level fields. The
compiler rejects unknown `research_status`/`lifecycle` and malformed membership,
ownership and authority references.

## Future migration checklist

1. Add a new schema with a new `$id` and `ir_version`.
2. Add valid and malformed fixtures for the new version.
3. Add a migration function and a test that critical facts survive.
4. Keep the old schema and fixtures available for historical replay.
5. Do not claim external interoperability from a local migration test.
