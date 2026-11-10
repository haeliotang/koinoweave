<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# ADR-0004: Provisional settlement — LOCALLY_VALID, ACCEPTED_AT_RISK, SETTLED

**Status:** Accepted · **Date:** v0.1 — 2026-11-07 · **Scope:** settlement states, transitions, conflict preservation, finality authority.

---

## Context

The original proposal treated offline acceptance as settlement: a receipt accepted by a device was described as final. The review rejected this. Offline, a device sees only the records it holds; it cannot know whether another device or partition accepted an overlapping claim, whether a receipt was forged by a key holder under coercion, or whether all consumption records exist. Finality asserted from a single local view is a false claim, and it is dangerous because allocation decisions downstream depend on it.

The corrected baseline needs terminology that is honest on a device screen, precise enough to test, and resistant to being collapsed by convenience.

## Decision

Settlement has exactly three canonical states, plus conflict records as first-class evidence:

| State | Meaning | Produced offline? | Reversible? |
|---|---|---|---|
| `LOCALLY_VALID` | This device verified the object's signatures, canonical encoding, envelope bindings, and local policy (including time confidence). The record is valid **here and now**. | Yes | Yes — later evidence may conflict |
| `ACCEPTED_AT_RISK` | Policy permitted an action despite insufficient or untrusted evidence (e.g. `UNVERIFIED` time, missing countersignature, unanchored device). The risk, reason, and authorizing operator are recorded. | Yes, only with explicit recorded authority | Yes — but the risk record persists |
| `SETTLED` | Reconciliation under policy authority determined the claim is final for the defined scope, using evidence beyond a single local record. | **No** (authority interface only; simulated at KW-G4) | Only by a new, recorded reconciliation; prior state is preserved |

Rules:

1. **Offline acceptance is provisional, never final settlement.** No offline code path emits `SETTLED`. The v0.1 baseline has no `SETTLED` variant; KW-G4 acceptance requires a simulated-authority reconciliation demonstrating that final settlement is reachable only through an explicit authority interface. Real institutional settlement remains `[NOT IMPLEMENTED]` beyond v0.1.
2. **`SETTLED` requires evidence plus authority.** Evidence must go beyond one local record (for example complete consumption records per the declared scope, issuer or reconciliation authority, and a stated evidence basis). Authority is a policy/deployment decision, not an inference from possession.
3. **Conflicts are preserved, never silently overwritten.** A new claim does not replace an earlier claim. Conflicting receipts, duplicate reservations, and repeated presentations are recorded as conflict records naming both claims and their evidence pointers. Reconciliation never deletes history.
4. **Every classification states its evidence basis.** A report that says only "valid" or "settled" is defective. Missing evidence yields `unknown`, not "clean".
5. **Chosen semantics are conservative:** `LOCALLY_VALID` is a statement about local verification, not a promise about the world; `ACCEPTED_AT_RISK` is a governance decision, not a validation result.

**Receipt status is not settlement status.** KW-002 receipt execution status (`LOCALLY_COMPLETED` / `PENDING_REVIEW`) describes what the executor recorded; it is not a settlement classification. Settlement states apply to reconciliation results, and neither status is `SETTLED`.

```
 offline (single device)                     reconciliation (evidence + policy)
 ------------------------                    --------------------------------
 claim --> LOCALLY_VALID ----+
                             +--> (conflict record preserved) ---> [SETTLED]  simulated-authority path at KW-G4; no v0.1 offline path
 claim --> ACCEPTED_AT_RISK -+                                      requires authority
             (recorded reason)

 no path from offline state to SETTLED without reconciliation evidence and authority.
```

## Consequences

**Positive.**

- Device UI, reports, and exports can state exactly what is known; no false finality.
- Conflicts remain available as evidence for human/institutional review, which supports appeals without the protocol adjudicating.
- Reconciliation can be tested against a clear state machine; missing evidence is representable.

**Negative.**

- Users expecting a definitive "paid/settled" signal will see provisional language; this must be explained in participant materials.
- Reports need evidence-basis metadata, increasing surface area and test cases.
- An authority interface is required before `SETTLED` is reachable; KW-G4 requires a simulated-authority record, and real institutional settlement is `[NOT IMPLEMENTED]`.
- Preserving conflicts grows storage over time; retention is a versioned policy decision, not a protocol constant.

**Neutral.**

- Conflict records are not a fourth settlement state; they annotate evidence and can exist alongside any state.
- `ACCEPTED_AT_RISK` will be overused if operator acknowledgment is cheap; policy must define when it is permitted and review the recorded reasons.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Two-state accept/final | Hides the difference between local verification and final settlement; invites the original overclaim. |
| Local finalization for demo simplicity | False certainty; downstream allocation could rely on an unresolvable claim. |
| Automatic revocation on conflict | Converts a nullifier/receipt conflict into a permanent punishment without context, proportionality, or appeal — explicitly prohibited (`docs/positioning.md` §2.2). |
| Never use the word settlement at all | Loses the useful distinction between verification, risk acceptance, and finality; the three states make the honesty explicit. |
| A numeric confidence score instead of states | False precision; a score compresses missing evidence and risk into a number that will be used as truth. |

## Compliance and verification

- KW-G4 scenarios assert: no offline `SETTLED`; conflicts preserved with both claims; evidence basis present; partial evidence yields unknown; simulated-authority reconciliation is the only path to final settlement (`docs/acceptance/gates.md` §2, KW-G4).
- Unit/integration tests target the state machine and rejection of non-monotonic or duplicate transitions.
- Review checklist: any code path that writes a settlement classification must carry an evidence basis; no UI may collapse `LOCALLY_VALID`/`ACCEPTED_AT_RISK` into "settled".
- Deployment authorization is a separate institutional record and is never derived from a gate pass (`docs/acceptance/gates.md` §2.7).
- The claims register records final settlement as `[NOT IMPLEMENTED]` (`docs/security/threat-model.md` §11, SR-09).

## References

- `docs/architecture/overview.md` §2.5 (KW-Settlement invariant table)
- `docs/acceptance/gates.md` KW-G4 and §2.7 (deployment authorization)
- `docs/positioning.md` §2.2 (no automatic permanent revocation)
- `docs/adr/0005-claims-vs-deployment-authorization.md`

*Version: v0.1 — 2026-11-07.*
