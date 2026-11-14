<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 status

**Research state:** `SIMULATED` → `EXTERNAL_VALIDATION_PENDING`.

IC-R0 is an independent research evidence package. It is not a Koinoweave gate,
deployment, legal opinion, or claim about real communities.

## Final freeze (Round 256/256)

Internal auto-advance stopped by owner adjudication. IC-R0 is frozen as a research
baseline; the evidence supports the boundary below and no further internal scenarios,
seeds, bundles or UI are added.

| Dimension | Verdict |
|---|---|
| Internal research implementation | `RESEARCH_BASELINE_FROZEN` |
| Internal verification | `PRODUCER_VERIFIED`, 66/66 |
| Model checking | models and experiments exist; S26 formalization still pending |
| External implementation | `NOT_STARTED` |
| Independent reproduction | `NOT_STARTED` |
| User study | `NOT_STARTED` |
| Real-world institutional continuity | `NOT_ESTABLISHED` |
| Overall | `SIMULATED / EXTERNAL_VALIDATION_PENDING` |

The next stage is external falsification, not another IC-R0 round. Continuity is split
into four outcomes: authorized continuation, safe suspension, governed recovery and
peaceful dissolution. Safe suspension is a valid result; an unauthorized successor is
not.

## Six directions

| Direction | Status | Primary evidence |
|---|---|---|
| Institution IR | v0 + v1-draft, migration, roundtrip | [institution-ir-0.md](institution-ir-0.md), [versioning.md](versioning.md) |
| Commons Compiler | dry-run only; never production | [compiler.md](compiler.md), [compiler-plan vectors](evidence/compiler-plans.json) |
| Model checking | TLA+ and Alloy bounded logs | [models/README.md](models/README.md), [evidence/formal-evidence.json](evidence/formal-evidence.json) |
| Commons Laboratory | 33 deterministic scenarios + seed lab | [experiment-plan.md](experiment-plan.md) |
| DP-COMMONS / DP-DIGNITY | simulated adapter and vectors | [domain-packs.md](domain-packs.md) |
| Federation & Portability | merge/fission/federation/recovery fixtures | [continuity.md](continuity.md), [federation-export.md](federation-export.md) |

## Acceptance criteria

The eight criteria in [acceptance-report.md](acceptance-report.md) are
`SATISFIED_IN_SIMULATION` except `IC0-3`, which remains `PARTIAL_SIMULATION` because
authorization is recorded by reference, not cryptographically proven.

## What is verified locally

- deterministic self-test, evidence replay and state/trace hashes;
- v0/v1 schemas, migration defaults and migrated roundtrip;
- independent Python/JS semantic audits over legal and illegal documents;
- unauthorized transfer, forged consent and history rewrite rejection;
- exit retains obligations; dissolution/fission retain obligations and stop authority;
- federation failure stops delegated authority and preserves local authority;
- founder exit blocks direct succession (no invented successor) while a collective
  threshold can recreate grant/dissolve authority;
- conflict retention and explicit member decision;
- compiler dry-run statuses, plan-step authorization/invariants and external contract;
- review manifest, bundle and digest guards;
- static accessibility and keyboard E2E.

Current runner: [verification.md](verification.md).

## Leaving `EXTERNAL_VALIDATION_PENDING`

The concrete exit criteria are in
[external-validation-plan.md](external-validation-plan.md). A green local run or a
self-clone does not satisfy them.

## What is not verified

- no real community, device, deployment, legal or financial effect was observed;
- no external implementation has submitted to
  [external-submissions/](external-submissions/);
- no participant has run the [user-study protocol](user-study-protocol.md);
- [succession design](succession-design.md) is a research hypothesis, not an
  implemented or validated mechanism;
- no TLC/Alloy rerun is performed by the verifier; logs and hashes are recorded;
- the research CI workflow has not yet been executed on a GitHub runner in this
  session.

## Next external actions

1. Run [reproduce.sh](../../../scripts/ic-r0/reproduce.sh) on a clean machine; clean
   clone and source-archive forms are recorded in [portability.md](portability.md).
2. Submit an adapter or compiler implementation through
   [external-submissions/](external-submissions/README.md).
3. Recruit participants using [user-study-materials/](user-study-materials/).
4. Record results in new evidence only; do not change the frozen protocol baseline.

Until then every claim above is `SIMULATED` and `EXTERNAL_VALIDATION_PENDING`.
