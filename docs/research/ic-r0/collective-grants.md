<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 collective / threshold grants (research)

**Status:** `SIMULATION_ONLY / EXTERNAL_VALIDATION_PENDING`.

A collective grant requires named holders to approve up to a threshold before any
authority exists. This models a small-group decision rule without claiming that the
approvals are signatures or a real vote.

## Scenario `collective_grant`

1. Alice proposes a collective grant for Dan to borrow `saw`.
2. Holders are Bob, Carla and Eve; threshold is 2.
3. Dan's borrow is rejected before any approval and after only Bob approves.
4. Carla approves; the threshold is reached and an authority is created.
5. Dan borrows and returns `saw`.

## Rules

- holders must be active, non-empty and unique;
- threshold must be between 1 and the number of holders;
- duplicate approvals are rejected;
- an actor outside the holder set cannot approve;
- no authority exists until threshold approval;
- the resulting authority has `source = collective`.

## Holder exit

`collective_holder_exit` tests continuity: Bob approves, then exits. Bob's approval
remains in the recorded list for history, but it no longer counts toward the active
threshold. Carla's approval alone is insufficient; Eve's approval reaches the active
threshold and activates the authority.

This is a deliberate rule: **exit does not erase the historical act, but an exited
member no longer supplies current threshold weight.**

## Pending grant after founder exit

`collective_pending_founder_exit` covers the other case: Alice approves but the grant
is still below threshold when she exits. Bob's approval alone is insufficient; Carla's
approval reaches the active threshold and activates the grant. A founder exit neither
blocks nor automatically completes an unfinished collective decision.

## Founder exit after activation

`collective_founder_exit` activates a grant with Alice and Bob approving, then Alice
(founder) exits. The already-activated `source=collective` authority remains active
and Dan can borrow. This tests that a completed collective decision does not depend on
the founder's continued presence.

## v1 schema

The v1-draft schema declares `collective_grants[]` with holders, threshold, approvals
and status. The compiler validates beneficiary/holder membership and threshold range,
and emits a simulation step for collective threshold checks. This is schema/plan
support, not a real voting implementation.

## Formal check

`models/collective.als` checks the relational structure with Alloy 6.2.0: no active
grant below threshold, no approval outside holders, and no authority for a different
beneficiary. A temporary mutation removing the threshold fact produces a SAT
counterexample.

`models/collective.tla` checks the transition model with TLC: 31 states generated,
13 distinct, no error for `Inv_ActiveThreshold`, `Inv_AuthorityMatchesActive` and
`Inv_NoAuthorityBeforeProposal`. It also checks
`EventualActivation == proposed => <>active` under per-member and activation weak
fairness. A temporary mutation removing the threshold precondition produces an
invariant violation. Both checks are bounded; liveness is conditional on fairness and
neither is a history proof or a real-world voting proof.

## Beneficiary exit

`collective_beneficiary_exit` covers a beneficiary leaving after activation: the active
collective authority is deactivated and the grant becomes `terminated`, avoiding an
`active` grant whose authority is gone. This was found by the multi-community fuzz run.

## Invariant

`collective_threshold_respected`: a **pending** collective grant has no authority; an
**active** collective grant has an active authority. Historical approvals are retained,
but current holder status is only used when deciding whether to activate a pending
grant.

## Boundaries

- Approval is a recorded model event, not a cryptographic signature.
- One member can be in multiple collectives; there is no collusion analysis.
- The model does not implement weighted, secret, or verifiable voting.
- Threshold rules can still be captured by a majority; fairness remains external.
