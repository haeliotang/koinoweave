<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 acceptance report

**Status:** `SIMULATED`; **external validation: PENDING**.

This report is generated from the deterministic evidence package by
`scripts/ic-r0/check_acceptance.py`. It is an audit of the research demonstrator,
not a Koinoweave gate.

## Criteria

| ID | Requirement | Status | Evidence |
| --- | --- | --- | --- |
| IC0-1 | Machine-readable five-person workshop | `SATISFIED_IN_SIMULATION` | IR example + JSON Schema + validator; [v1-draft migration](versioning.md) is a separate research fixture |
| IC0-2 | Form, authorize, deliver, dispute, exit, dissolve | `SATISFIED_IN_SIMULATION` | `baseline`, `lifecycle_closure` |
| IC0-3 | Operations traceable to rules/authorization assumptions | `PARTIAL_SIMULATION` | compiler plan with event/invariant/authorization metadata (v0 and v1-draft, including collective threshold and authority-limit steps), event trace, authorization ids, [traceability.json](evidence/traceability.json) |
| IC0-4 | Reject unauthorized transfer and forged consent | `SATISFIED_IN_SIMULATION` | `unauthorized_transfer`, `forged_consent` |
| IC0-5 | Preserve obligations without blocking exit indefinitely | `SATISFIED_IN_SIMULATION` | `exit_with_obligation` + TLA+ liveness under fairness |
| IC0-6 | Explainable state after founder exit/partition; blocked reasons | `SATISFIED_IN_SIMULATION` | `founder_exit`, `founder_exit_collective_recovery`, `partition_conflict`, `recovery_corrupt` |
| IC0-7 | Same seed reproduces same trace | `SATISFIED_IN_SIMULATION` | self-test equality + lab seed check |
| IC0-8 | Explicitly list model-only limits | `SATISFIED_IN_SIMULATION` | scope/limitations/non-validation flags |

## Generated artifact

- [evidence/acceptance.json](evidence/acceptance.json)
- `scenario_count = 33`
- `external_validation = PENDING`

## Non-claims

- Not a formal Koinoweave gate.
- Not real-world validation, legal validity or ethical proof.
- `IC0-3` remains partial because traceability is by recorded references and
  assumptions, not cryptographic proof of real consent.
- Liveness is conditioned on weak fairness, not real participant behavior.
