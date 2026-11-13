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

## Invariant

`collective_threshold_respected`: an active collective grant has at least its recorded
threshold of approvals.

## Boundaries

- Approval is a recorded model event, not a cryptographic signature.
- One member can be in multiple collectives; there is no collusion analysis.
- The model does not implement weighted, secret, or verifiable voting.
- Threshold rules can still be captured by a majority; fairness remains external.
