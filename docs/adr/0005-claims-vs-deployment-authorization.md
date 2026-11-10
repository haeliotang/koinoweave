<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# ADR-0005: Technical evidence and deployment authorization are separate

**Status:** Accepted · **Date:** v0.1 — 2026-11-07 · **Scope:** evidence governance, pilot authorization, claims publication.

---

## Context

The original proposal used lab results and demos as proof of safety for field participants: a passing simulation, a device demo, or a cryptographic review was treated as permission to deploy and as assurance that participants were safe. The architecture review rejected this. It mixes two different things:

- **Technical evidence** answers "what did we test, on which artifact set, in which environment, with what result and what limits?" It is produced by engineering and review processes.
- **Deployment authorization** answers "should this be used now, for these people, in this place, under whose accountability?" It is produced by accountable humans and institutions, including people who are not engineers, and it can legitimately be withheld for reasons outside the code.

A lab result cannot become a safety guarantee for field participants because evidence is environment-bound, coverage-bound, and adversary-bound. A security review proves a review happened, not that risk is absent.

## Decision

1. **Two separate registries with separate records.**
   - *Technical evidence*: gate records KW-G0..KW-G5 (including the KW-G5 security-review sub-record) and the Security Claims Register (`docs/security/threat-model.md` §11).
   - *Deployment authorization*: a separate institutional record, **not a numbered gate**, signed by named accountable humans/institutions (`docs/acceptance/gates.md` §2.7).
2. **No lab result becomes a safety guarantee for field participants.** Technical records may state what was tested and its limits; they may never state that deployment is safe or authorized. The word "safe" is not an engineering output.
3. **Authorization is scoped, artifact-bound, time-bound, and revocable.** A deployment authorization record binds: scope (site, population, duration, activities), artifact set (commit, build digests), environment, permitted and forbidden claims, stop conditions, incident process, approvers, and an expiry date.
4. **Evidence does not transfer.** It does not transfer across artifact sets, environments, device models, domains, or populations. A successful youth mutual-aid pilot does not authorize a disaster-response deployment; a v0.1 Linux demo does not authorize Android field use.
5. **Engineering cannot self-authorize.** Passing KW-G0..KW-G5 (including the KW-G5 security-review sub-record) does not imply deployment authorization. A security review is not authorization; a pilot plan is not authorization; a rollout announcement is not authorization.
6. **Participant-facing material must state non-guarantees** before consent: no safety guarantee; offline bearer tokens can be double-spent; no anonymity or untraceability; device seizure/coercion is not defended; a signed claim is not a proven fact (`docs/positioning.md` §5).
7. **Claims publication follows the evidence.** Public and participant claims must be traceable to a gate record or labeled `[PLANNED Gx]` / `[NOT IMPLEMENTED]`. The claims register is the single place where claim status is tracked; marketing language cannot outrun it.
8. **Invalidation triggers re-evaluation.** A new build, changed dependency, changed hardware, new domain, or a review finding that contradicts a claim voids the affected authorization coverage until re-evaluated. Stop conditions are executed, not negotiated, when triggered.
9. **Corrections are recorded, not erased.** A superseded record remains; a new record names it by digest (`docs/acceptance/gates.md` §3).

## Consequences

**Positive.**

- Participants and communities see honest limits before consent, which supports informed refusal as much as informed participation.
- Engineering boundaries are clear: the team produces evidence; accountable institutions decide deployment.
- Claims cannot drift silently; every published capability has a register row and status.
- When something goes wrong, the distinction between "we tested this" and "we authorized this" remains auditable.

**Negative.**

- Deployment is slower; authorization may block a technically working build indefinitely.
- Non-technical approvers must understand limitations, which requires education material and time.
- Gate records and claims maintenance are ongoing costs; stale rows are a review defect.
- Pilots may be run in smaller scope than engineering ambition desires.

**Neutral.**

- The distinction does not make the system safer by itself; it makes responsibility explicit.
- Deployment authorization is institutional, so its "definition of done" is about records and accountability, not code behavior.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Engineering self-certification after tests | Conflates capability with legitimacy; no independent accountability; directly reverses the review correction. |
| Security review treated as deployment authorization | A review reports findings and residual risk; it cannot decide community consent, safety, legality, or scope. |
| Pilot treated as implicit authorization to expand | Evidence from one scope does not transfer; expansion without a new record is the exact overreach this ADR prevents. |
| Single combined "readiness" score | Collapses technical evidence, residual risk, and institutional judgment into a number that will be misused; the two registries must stay separate. |

## Compliance and verification

- The deployment authorization record template requires named approvers, artifact binding, permitted/forbidden claims, stop conditions, and acceptance of residual risks (`docs/acceptance/gates.md` §2.7, §3).
- The KW-G5 security-review sub-record requires reviewer independence and claims-register updates; it cannot be recorded as authorization.
- The five record types (cryptographic correctness, simulation, device demo, security review, pilot authorization) are distinct; none substitutes for another (`docs/acceptance/gates.md` §1.2).
- `docs/positioning.md` §5 lists the claim-language rules derived from this ADR.
- Review checklist: docs, README, and participant material must not state safety, untraceability, absolute detection, or finality without a supporting record; such statements are defects, not marketing.
- At v0.1 no gate record and no deployment authorization exist; no pilot is authorized.

## References

- `docs/acceptance/gates.md` §1.2 (separate records never substitute) and §2.7 (deployment authorization)
- `docs/security/threat-model.md` §11 (claims register)
- `docs/positioning.md` §5 (claim-language rules)
- `docs/adr/0001-independent-repository.md` (evidence scope is local, not external compatibility)

*Version: v0.1 — 2026-11-07.*
