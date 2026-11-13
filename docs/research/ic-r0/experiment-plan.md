<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Commons Laboratory — first experiment plan

**Status:** `RESEARCH_HYPOTHESIS / FORMALIZED`; simulation implementation is in
`scripts/ic-r0/ic_r0.py`; results are `SIMULATED`, not real-world validation.

## Hypothesis

A small community can preserve the following properties when a founder leaves, a
member exits with an open obligation, a majority tries to erase dissent, a community
fissions, or two offline branches conflict:

1. no resource moves without a recorded authorization;
2. recorded disputes survive;
3. exit ends membership without erasing obligations;
4. dissolution does not transfer private property;
5. fission does not inherit authority;
6. replay from the same seed produces the same trace.

These are computational hypotheses about the model. They are not claims about a real
community's fairness or consent.

## First experiment

- 5 virtual members, 3 tool kinds (drill, saw, and a private ladder);
- deterministic rule agents plus explicit adversarial scripts;
- two simulated partitions for the conflict case;
- thirty-one deterministic scenarios, including a 24-step seeded lab run, lifecycle closure, federation failure, grant expiry, collective threshold grants with holder/founder exit (active and pending), delegated revocation, simulator-to-v1 IR export/roundtrip, merge semantic preflight and auditable decisions, positive/bootstrap/collision merge, a two-community merge/bootstrap/collective/fission cycle, adversarial, replay, corrupt-history and portability cases;
- fixed seed `20261114` by default; trace and state hashes are recorded.

The model uses only record-level consent and authority. It has no keys, no network,
no device, no money and no production governance API.

## Run loop

```text
member request / consent
    -> compile the institution into a simulation plan
    -> borrow / return / dispute / resolve / exit / dissolve / fission
    -> check machine-enforced invariants after each scenario
    -> record rejected operations and trace hashes
```

## Metrics

| Metric | Meaning |
| --- | --- |
| `invariants` | Machine-checked properties for the scenario |
| `rejections` | Operations explicitly rejected, with stable code |
| `trace_hash` | Deterministic hash of the event trace |
| `state_hash` | Deterministic hash of the resulting model state |
| `compiler.status` | Plan / human decision / unsupported invariant |

## IC-R0 acceptance mapping

| IC-R0 condition | Current evidence |
| --- | --- |
| Machine-readable five-person workshop | `examples/workshop.ir.json` |
| Simulation of form, authorize, deliver, dispute, exit, dissolve | `ic-r0-evidence.json` scenarios |
| Every operation traceable to rules/assumptions | event traces plus compiler plan; residual assumptions listed |
| Reject unauthorized transfer and forged consent | `unauthorized_transfer`, `forged_consent` |
| Preserve obligations without blocking exit | `exit_with_obligation` |
| Explainable state after founder exit/partition | `founder_exit`, `partition_conflict` |
| Same seed reproduces trace | built-in determinism check |
| List model-only limits | `limitations` in evidence |

## Compiler checks

`compile_institution` emits simulation steps with event kinds, invariant references and
authorization assumptions. The `--compile` CLI and compiler reject: unknown `ir_version`,
unknown `research_status`, empty membership, active member without consent,
unknown lifecycle, private resource without an owner, private owner not in
membership, authority holder not in membership, invalid `revocable_by`, invalid
remaining-use/expiry limits, missing rules and explicit `unsupported_invariants`.
The v1-draft fixture compiles to a simulation plan with collective-threshold,
merge-decision and authority-limit steps. The evidence records complete, missing-rule, missing-consent,
unknown-owner and unsupported-invariant outcomes.

## Domain-pack / prototype status

- DP-COMMONS and DP-DIGNITY are simulation adapters in `scripts/ic-r0/ic_r0.py`;
  unknown operations and pack-boundary violations are rejected.
- The terminal prototype is documented in `interactive-prototype.md`; the visual
  browser prototype is documented in `visual-prototype.md`. Neither is a production UI.
- No real Koinoweave capability, identity or database is used.
- C1 conformance vectors are shared between Python and JavaScript and recorded in
  `domain-pack-conformance.json`; the full B2 loop is in `domain_packs.contract`.
  Both are local implementations, not external interoperators.

## Seeded multi-step lab run

`lab_run` performs 24 agent-selected actions from a fixed repertoire (authorized
borrow, return, dispute, resolve, self-exit, history rewrite, unauthorized borrow).
The action sequence is driven only by `random.Random(seed)`; every step checks all
machine invariants. For seed `20261114` the run produced 23 events and 12 expected
rejections; every invariant stayed true. A different seed produces a different trace,
while the same seed reproduces exactly.

This is a **multi-step deterministic experiment**, not a longitudinal real-world
study. It does not add an LLM agent or a judge.

## Export consistency invariant

Every scenario checks `state_exportable_to_v1_ir`: membership, resources, authorities,
commitments, disputes, collective grants, merge decisions and federation parent must
appear in the v1 export with matching fields. This is a structural consistency check,
not a claim that exported facts are true.

## Independent IR semantic audit

`check_ir_semantics.py` validates an exported v1 document as data, without importing
the simulator. `check_ir_cross_runtime.py` compares that Python audit with an
independent JavaScript audit of the same document. It checks references, collective/authority status consistency and
decision rationale, and rejects a negative in-memory fixture.

## TLA trace conformance

`check_tla_trace.py` replays the recorded collective events with the same
Propose/Approve/Activate ordering as the TLA model. Current evidence: 6 grants and 6
activations, no ordering errors; a synthetic below-threshold activation is rejected.
This checks recorded traces against action semantics, not a full TLA history proof.
`check_tla_workshop_trace.py` additionally replays borrow/return/dispute/exit/dissolve
events against `workshop.tla` preconditions; current evidence covers 240 events.

## Seed sweep

`check_seed_sweep.py` runs all 33 scenarios under 21 seeds (20 fixed sweep seeds plus
the default). Result: 693 scenario runs, all invariants true, 21 unique lab traces;
the same seed reproduces the same lab trace. This exercises deterministic behaviour,
not real-world variation.

## Fuzz sweep

`check_fuzz.py` runs 20 seeds with 40 random adversarial steps each, mixing granted
and unauthorized borrows, returns, disputes, exits, grants, collective proposals,
conflict recording/decisions and dissolution. Every step checks all invariants; every run is replayed and state-hashed.
Current result: 20 seeds × 40 steps, no invariant or replay failure. Each final state
is also compiled and the plan must validate against the compiler-plan schema.

## Illegal-state fixtures

`check_illegal_states.py` builds seven illegal IR documents (missing consent, private
resource without owner, exited authority holder, missing authorization, active
collective without authority, dissolved with active authority, blank decision
rationale) and requires the semantic checker to reject all seven.

## Multi-community fuzz

`check_fuzz_multi.py` merges two communities and runs 20 random post-merge actions per
seed across 10 seeds. It checks invariants after each step, unique merged IDs (with the
collective/grant shared id exception) and replay state hashes.

## Recovery fuzz

`check_fuzz_recovery.py` builds 10 random states and verifies snapshot import,
v1 IR roundtrip and corrupt-snapshot rejection. It extends the portability checks
beyond the fixed scenarios.

## Conflict export roundtrip

`check_conflict_roundtrip.py` builds a partition conflict, exports v1 IR, imports it and
checks the conflict remains `OPEN_CONFLICT` with the resource still borrowed.

## Conflict decisions

`resolve_conflict` records an explicit human decision for an open conflict. It requires
an active resolve authority, one of `adopt_left`/`adopt_right`/`split`, and a non-empty
rationale; the decision survives v1 IR export/import. No automatic resolution occurs.

## Conflict compiler step

The compiler adds `require_explicit_conflict_decisions`; open conflicts set
`human_decision_required: true`, resolved conflicts set it false, and invalid
decisions force `REQUIRES_HUMAN_DECISION`.

## Conflict TLA+

`models/conflict.tla` is checked by TLC (28 states, 14 distinct, no error) and replayed
against recorded evidence. `EventualResolution` holds under weak fairness of conflict
recording and decision. A mutation removing the recorded decision violates
`Inv_ResolvedHasDecision`.

## Compiler conflict audit

`check_compiler_conflicts.py` verifies that open conflicts require a human decision,
decided conflicts do not, invalid resolutions are rejected, and no plan step
auto-resolves a conflict. `production_usable` remains false.

## Compiler plan schema

`check_compiler_plan.py` validates complete, missing-rule, unsupported-invariant and
conflict outcomes against `compiler-plan.schema.json`; `production_usable` must be
false for all five outcomes.

## Compiler contract

`compiler-plan-vectors.json` exposes 7 compiler outcomes to external implementations;
`check_compiler_contract.py` validates a submission or runs a synthetic self-test.

## Termination semantics

`check_termination_semantics.py` dissolves a workshop with an open borrow and checks
that the obligation is retained, authorities are inactive, the semantic audit passes
and the compiler still returns a simulation plan.

## Termination in TLA+

`workshop.tla` now clears authorities on dissolve and keeps obligations unchanged;
`Inv_DissolvedNoAuthorities` and `Inv_DissolvePreservesObligations` are checked by TLC
alongside the existing safety and exit-liveness properties.

## User-study protocol

`user-study-protocol.md` defines a small-sample comprehension/usability study with
consent, tasks, data handling and stop criteria. No participants have been recruited;
it is a protocol, not a result.

## Extended fuzz

`check_fuzz_long.py` runs the randomized policy on 100 additional seeds (21–120),
checking invariants, replay and compiler-plan validity for each final state.

## Federation TLA+

`federation.tla` checks that parent failure removes delegated authority while retaining
local authority; a mutation erasing local authority violates `Inv_LocalAlwaysPresent`.

## Federation trace

`check_federation_trace.py` verifies the recorded failure deactivates exactly the
delegated authority set and leaves no `federation:` authority active.

## Federation export

`check_federation_roundtrip.py` verifies that `status=failed` and the delegated
authority set survive v1 IR export/import, and that the delegated authority stays
inactive.

## Fission export

`check_fission_roundtrip.py` verifies successors, no inherited authority and retained
obligations survive v1 IR export/import, and that the semantic audit and compiler agree.

## Exit export

`check_exit_roundtrip.py` verifies retained obligation IDs survive export/import and
remain linked to an open obligation after the member exits.

## Export coverage

`check_export_coverage.py` requires every `Institution.state()` field to have an
explicit v1 export mapping and checks the resulting document consistency.

## Formal-check status

- TLA+ bounded model: checked with TLC, including `ExitLiveness` under
  `WF_vars(ExitAction)` and a separate collective threshold/liveness transition model; logs are in
  `evidence/tlc-workshop.log`, `evidence/tlc-counterexample.log`,
  `evidence/tlc-collective.log` and `evidence/tlc-collective-counterexample.log`.
- Alloy static model: checked with Alloy 6.2.0; logs are in
  `evidence/alloy-workshop.log` and `evidence/alloy-counterexample.log`.
- Both are bounded model checks of drafts, not proofs about real institutions.

## Non-claims

- Large-language-model agents are not independent judges; this round uses no LLM
  agents at all.
- Simulation satisfaction is not real-user satisfaction.
- The Alloy/TLA+ drafts are not checked in this round.
- No result here is a Koinoweave Gate result.
