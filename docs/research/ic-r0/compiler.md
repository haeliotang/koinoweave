<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 Commons Compiler dry-run

**Status:** `SIMULATION_PLAN_ONLY`; never production authorization.

`compile_institution(ir)` parses a research IR document and returns one of:

- `SIMULATION_PLAN_ONLY` with a simulation plan;
- `REQUIRES_HUMAN_DECISION` with explicit missing/unsafe conditions;
- `UNSUPPORTED_INVARIANT` when the document declares an unsupported invariant.

`production_usable` is always false.

## Conflict plan

The last plan step is `require_explicit_conflict_decisions`:

- open conflict → `human_decision_required: true`;
- recorded human decision → `human_decision_required: false`;
- invalid resolution/decision/rationale → `REQUIRES_HUMAN_DECISION`.

It also rejects dissolved/fissioned institutions with active authorities or open
commitments, and active collective grants without an active authority.

## Plan schema

Every result carries `format: "ic-r0-compiler-plan/0"` and is validated against
`compiler-plan.schema.json`. `production_usable` is constrained to false.

## Audit

```bash
python3 scripts/ic-r0/check_compiler_conflicts.py
```

Result:

```text
IC-R0 compiler conflicts OK: open/decided/invalid plans distinct
```

Artifacts: [evidence/compiler-conflicts.json](evidence/compiler-conflicts.json),
[evidence/compiler-plans.json](evidence/compiler-plans.json) and
[evidence/compiler-contract-self-test.json](evidence/compiler-contract-self-test.json).
Compiler-contract vectors validate against the matching IR schema except the
intentionally invalid `missing-exit-rule` vector.

## Boundary

- The plan is a research artifact, not executable governance.
- It does not sign, deploy or authorize real transfers.
