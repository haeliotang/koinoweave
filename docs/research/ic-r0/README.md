<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 — Institutional Continuity Research Demonstrator 0

**Status:** `FORMALIZED / SIMULATED`; `EXTERNAL_VALIDATION_PENDING`.

IC-R0 studies a narrow question: can a voluntary five-person shared workshop keep its
rules, rights, resources and obligations intelligible when a founder exits, a member
exits with an open obligation, a majority tries to erase dissent, a community splits,
or nodes disagree offline?

This is a **research demonstrator**, not a Koinoweave Gate. Its evidence package is
separate from G0/G1/G2A and from the J1a/L9 protocol evidence.

**Start here:** [status.md](status.md) maps the directions, acceptance criteria, local
proofs and the external actions that remain pending.

## Non-goals

- No real users, money, devices, federation, BLE, Cashu or ZK.
- No production governance API, no signing keys for real institutions, and no
  authorization that a Koinoweave runtime could execute.
- No claim that simulated satisfaction equals real-world fairness or consent.
- No claim that a formal model proves ethics, legality or factual truth.

## Isolation and evidence boundary

The research track uses the state sequence:

```text
RESEARCH_HYPOTHESIS -> FORMALIZED -> SIMULATED -> EXTERNAL_VALIDATION_PENDING
```

`SIMULATED` is not `VALIDATED_IN_REAL_WORLD`. The protocol baseline stays at its own
merged state. Research tests must not be cited as Koinoweave protocol evidence, and
protocol evidence must not be cited as validation of an institution model.

## Deliverables in this round

| ID | Deliverable | Where |
| --- | --- | --- |
| A1 | Institution IR minimal semantics, JSON Schema, version rules, v1-draft with collective/limit metadata and migration | [institution-ir-0.md](institution-ir-0.md), [schema](institution-ir.schema.json), [v1-draft](institution-ir-1-draft.schema.json), [versioning](versioning.md) |
| A2 | Institutional invariants registry | [invariants.md](invariants.md) |
| B1 | Pure simulation compiler dry-run and finite checker | `scripts/ic-r0/ic_r0.py` |
| A3 (partial) | TLA+ checked with TLC (safety + fairness-bounded exit liveness); Alloy checked for workshop and collective/threshold models; TLA+ checked for workshop safety/liveness and collective threshold/liveness transitions, including counterexample runs | [models/](models/), [TLC positive](evidence/tlc-workshop.log), [TLC counterexample](evidence/tlc-counterexample.log), [Alloy positive](evidence/alloy-workshop.log), [Alloy counterexample](evidence/alloy-counterexample.log) |
| B1 | Compiler dry-run and scenario plan | [scripts/ic-r0/ic_r0.py](../../../scripts/ic-r0/ic_r0.py) |
| Lab design | First Commons Laboratory experiment, seeded 24-step run and IC-R0 mapping | [experiment-plan.md](experiment-plan.md) |
| Continuity matrix | Founder exit, fission, federation failure, recovery status | [continuity.md](continuity.md) |
| Portability (B3) | Event-trace snapshot export/import and corrupt-import refusal | [portability.md](portability.md) |
| Merge (B3) | Explicit-consent merge, collision refusal, ID namespacing and no authority inheritance | [merge.md](merge.md) |
| Combined cycle | Two-community merge -> bootstrap -> collective -> fission | [multi-community.md](multi-community.md) |
| IR export | Simulator state -> validated v1-draft IR | [ir-export.md](ir-export.md) |
| IR roundtrip | Export/import structural equality | [ir-roundtrip.md](ir-roundtrip.md) |
| IR semantic audit | Independent Python + JavaScript validation of exported IR | [ir-semantics.md](ir-semantics.md) |
| Verification runner | All research checks with machine-readable summary | [verification.md](verification.md) |
| Formal evidence audit | Model/log/metadata consistency for TLA and Alloy | `evidence/formal-evidence.json` |
| Seed sweep | 21 seeds x 33 scenarios invariant/replay sweep | [seed-sweep.md](seed-sweep.md) |
| Fuzz sweep | 20 seeds x 40 random adversarial steps | [fuzz.md](fuzz.md) |
| Extended fuzz | 100 additional seeds of the same random policy | [fuzz-long.md](fuzz-long.md) |
| Multi-community fuzz | Merge then random collective/fission/dissolve policy | [fuzz-multi.md](fuzz-multi.md) |
| Recovery fuzz | Random states through snapshot/IR roundtrip and corrupt import | [fuzz-recovery.md](fuzz-recovery.md) |
| Termination | Dissolution retains obligations but deactivates authorities | [termination.md](termination.md) |
| Conflict export | Open offline conflict preserved through v1 IR | [conflict-export.md](conflict-export.md) |
| Conflict trace | TLA+ conflict decision ordering and trace replay | [conflict-trace.md](conflict-trace.md) |
| Federation trace | Delegated authority shutdown replay | [federation-trace.md](federation-trace.md) |
| Federation export | Failed status and delegated set survive v1 IR | [federation-export.md](federation-export.md) |
| Fission export | Successors and obligations survive v1 IR | [fission-export.md](fission-export.md) |
| Exit export | Retained obligation IDs survive v1 IR | [exit-export.md](exit-export.md) |
| Export coverage | Every state field has a v1 export mapping | [export-coverage.md](export-coverage.md) |
| Export mutations | Every mapped field corruption is detected | [export-mutations.md](export-mutations.md) |
| Semantics parity | Python and JS reject the same 15 illegal cases | [ir-semantics-parity.md](ir-semantics-parity.md) |
| Compiler submission example | Validated third-party submission format | [external-submission-example.md](external-submission-example.md) |
| External submissions | Validated intake; currently pending | [external-submissions.md](external-submissions.md) |
| Intake self-test | Valid accepted, malformed rejected | [external-intake-selftest.md](external-intake-selftest.md) |
| Compiler | Dry-run plan and explicit human-decision outcomes | [compiler.md](compiler.md) |
| Illegal states | Seven executable invalid-IR fixtures | [illegal-states.md](illegal-states.md) |
| External-review package | Manifest, integrity check, deterministic bundle and reviewer questions | [review-package.md](review-package.md) |
| User-study protocol | Planned comprehension/usability study; no participants yet | [user-study-protocol.md](user-study-protocol.md) |
| External implementer contract | Adapter and compiler-plan submission formats | [external-contract.md](external-contract.md) |
| TLA trace conformance | Collective and workshop events replayed against TLA action order | [tla-trace.md](tla-trace.md), [tla-workshop-trace.md](tla-workshop-trace.md) |
| Research CI | Isolated GitHub Actions workflow for 66 checks | `.github/workflows/research-ic-r0.yml` |
| Merge semantics (B3) | Explicit human decisions over semantic overlaps and auditable decision records | [merge-semantics.md](merge-semantics.md) |
| Merge preservation | Offline conflicts, disputes, retained ids kept; collectives terminated | [merge-conflicts.md](merge-conflicts.md) |
| Founder-exit gap | Direct succession blocked; collective recovery works | [founder-exit-gap.md](founder-exit-gap.md) |
| Succession design | Research hypothesis for future succession mechanisms | [succession-design.md](succession-design.md) |
| S26 state space | Bounded exhaustive check of founder-exit recovery | [s26-state-space.md](s26-state-space.md) |
| Branch scope | Only research/REUSE/CI paths changed on this branch | [branch-scope.md](branch-scope.md) |
| Path hygiene | Evidence JSON contains no host-specific absolute paths | [path-hygiene.md](path-hygiene.md) |
| Portability | Clean clone and source archive both reproduce | [portability.md](portability.md) |
| External validation | Exit criteria before leaving pending status | [external-validation-plan.md](external-validation-plan.md) |
| Grant expiry (B3) | Event-sequence-limited authority and replay | [grant-expiry.md](grant-expiry.md) |
| Revocable grants (B3) | Delegated revocation by a designated member | [revocable-grants.md](revocable-grants.md) |
| Collective grants (B3) | Threshold approval, holder-exit and founder-exit continuity (active and pending) | [collective-grants.md](collective-grants.md) |
| Domain packs (B2/C1) | DP-COMMONS / DP-DIGNITY simulation adapter | [domain-packs.md](domain-packs.md) |
| Domain contract (C1) | Routing, shared vectors, cross-language check and full B2 loop | [domain-pack-contract.md](domain-pack-contract.md) |
| Interactive prototype (C2) | Terminal walkthrough, visual browser prototype, static accessibility and headless keyboard E2E | [interactive-prototype.md](interactive-prototype.md), [visual-prototype.md](visual-prototype.md) |
| IC-R0 | Deterministic evidence package | [evidence/ic-r0-evidence.json](evidence/ic-r0-evidence.json) |
| Acceptance audit | Executable mapping of the eight IC-R0 conditions | [acceptance-report.md](acceptance-report.md), [acceptance.json](evidence/acceptance.json) |
| Traceability (IC0-3) | Operation -> event -> authorization -> scenario mapping | [traceability.md](traceability.md), [traceability.json](evidence/traceability.json) |

## Reproduce

```bash
python3 scripts/ic-r0/ic_r0.py --self-test
python3 scripts/ic-r0/ic_r0.py --run --out docs/research/ic-r0/evidence/ic-r0-evidence.json
python3 scripts/ic-r0/ic_r0.py --compile docs/research/ic-r0/examples/workshop.ir.json
python3 scripts/ic-r0/ic_r0.py --compile docs/research/ic-r0/examples/workshop.ir.v1.json
python3 scripts/ic-r0/validate_ir.py
python3 scripts/ic-r0/check_acceptance.py
python3 scripts/ic-r0/check_traceability.py
python3 scripts/ic-r0/migrate_ir.py
python3 scripts/ic-r0/validate_export.py
python3 scripts/ic-r0/check_ir_semantics.py
python3 scripts/ic-r0/verify_all.py
python3 scripts/ic-r0/build_review_package.py
python3 scripts/ic-r0/check_external_contract.py --self-test
python3 scripts/ic-r0/check_compiler_contract.py --self-test
python3 scripts/ic-r0/check_tla_trace.py
python3 scripts/ic-r0/check_tla_workshop_trace.py
python3 scripts/ic-r0/check_seed_sweep.py
python3 scripts/ic-r0/check_fuzz.py
python3 scripts/ic-r0/check_fuzz_multi.py
python3 scripts/ic-r0/check_fuzz_recovery.py
python3 scripts/ic-r0/check_illegal_states.py
python3 scripts/ic-r0/check_conflict_roundtrip.py
python3 scripts/ic-r0/check_conflict_trace.py
python3 scripts/ic-r0/check_compiler_conflicts.py
python3 scripts/ic-r0/check_compiler_plan.py
python3 scripts/ic-r0/check_termination_semantics.py
```

The compiler command prints a simulation plan or an explicit
`REQUIRES_HUMAN_DECISION` / `UNSUPPORTED_INVARIANT` result; it never prints a
production authorization. Open offline conflicts add a plan step with
`human_decision_required: true` and are never auto-resolved.

The TLA+ check is recorded separately in `evidence/tlc-workshop.log` and
`evidence/tlc-counterexample.log`. The TLC jar is not vendored; the log records the
exact tool version and command.

The evidence file contains the seed, trace hashes, invariant results, rejected
operations, compiler outcomes, and explicit scope limitations. Running the command
twice with the same seed must produce the same bytes.
