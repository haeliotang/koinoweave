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

## v1-draft migration experiment

`institution-ir-1-draft` is an **additive research schema** for authority use/expiry
metadata, collective grants and auditable merge decisions. It requires
`remaining_uses`/`expires_at` on each authority, a top-level `collective_grants` array
and a top-level `merge_decisions` array, so a v0 body cannot be passed off as v1
without migration.

```bash
python3 scripts/ic-r0/migrate_ir.py
```

The migration adds `remaining_uses: null`, `expires_at: null`, empty
`collective_grants`, `merge_decisions`, `conflicts`, `successors` and
`retained_commitments` lists, plus an empty federation object
(`status: none`, no parent/delegated authorities). It validates the result against the
v1-draft schema and checks
that member ids, consent records, resource ids, commitments, disputes and authority ids
are preserved. The generated fixture is
`examples/workshop.ir.v1.json`.

`institution-ir/1-draft` is accepted by the **compiler** as a research input: it emits
a simulation plan with a separate `validate_authority_use_expiry_and_revocation_limits`
step. The richer simulator still uses its own v0-shaped internal state. The v1 draft
is not a signed or externally validated artifact, and it never creates production
authorization.

## Future migration checklist

1. Add a new schema with a new `$id` and `ir_version`.
2. Add valid and malformed fixtures for the new version.
3. Add a migration function and a test that critical facts survive.
4. Keep the old schema and fixtures available for historical replay.
5. Do not claim external interoperability from a local migration test.
