<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 Community Merge (research)

**Status:** `SIMULATION_ONLY / EXTERNAL_VALIDATION_PENDING`.

The merge experiment joins two independently formed five-member communities. It is a
model-level exercise, not a legal merger, identity federation or authority transfer.

## Preconditions

- both institutions are active;
- member IDs are disjoint;
- resource IDs are disjoint;
- every active member of both institutions is present in an explicit consent set;
- otherwise the merge is rejected (`REJECTED_DUPLICATE_MEMBER`,
  `REJECTED_DUPLICATE_RESOURCE`, `REJECTED_MISSING_CONSENT`).

## Result

The merged institution:

- contains the union of members and resources;
- preserves private ownership (for example Judy's loom);
- carries over open commitments and disputes from both sides;
- records `institution_merged` with source trace hashes;
- keeps old authority records for traceability but marks every authority **inactive**.

Consequently, a member cannot borrow merely because their old community had an
authority; a new explicit grant would be required. The scenario checks this with
`REJECTED_UNAUTHORIZED`.

## Boundaries

- No real identity matching, signature verification or consent ceremony.
- No transfer of legal property, debts or governance legitimacy.
- Replay is from a merged genesis event, not a cryptographic proof of both source
  histories.
- The merged authority question is deliberately conservative: no automatic
  inheritance. A later governance design must specify how new grants are made.
