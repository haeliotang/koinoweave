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

Dedicated scenarios `merge_member_collision` and `merge_resource_collision` prove
that overlapping ids are refused rather than silently merged or overwritten.

## Result

Local identifiers are not globally unique. Merge namespaces them by source
(`left:commitment-1`, `right:commitment-1`) and remaps commitment authorization
references accordingly. The scenario asserts that authority, commitment, dispute and
collective-grant ids remain unique after the merge. This avoids silently overwriting
one side's history.

The merged institution:

- contains the union of members and resources;
- preserves private ownership (for example Judy's loom);
- carries over open commitments and disputes from both sides;
- records `institution_merged` with source trace hashes;
- keeps old authority records for traceability but marks every authority **inactive**.

Consequently, a member cannot borrow merely because their old community had an
authority. The scenario first rejects an un-granted borrow of `press` with
`REJECTED_UNAUTHORIZED`.

A merge can also carry an explicit `bootstrap_grants` list representing the new
community's recorded compact. These grants are created with `source = merge-compact`
and are the only active authorities after the merge. Each grant may carry a
`remaining_uses` budget. In the scenario Bob receives `merge-auth-bob-saw` with one
use: he can borrow `saw` once, has to be rejected for `press`, and the same grant is
inactive for a second `saw` borrow.

## Voluntary agreements

Merge does not inherit authority. An active collective grant from either side is
retained as `terminated` history, not copied as active, so the merged institution
cannot silently exercise a predecessor's collective authority.

## Offline conflicts

Conflict records have no local numeric id, so the merge copies both sides' conflict
lists verbatim instead of namespacing or resolving them. A regression check,
[merge-conflicts.md](merge-conflicts.md), merges two institutions that each carry an
open conflict and verifies both survive state, export and import.

## Boundaries

- No real identity matching, signature verification or consent ceremony.
- No transfer of legal property, debts or governance legitimacy.
- Replay is from a merged genesis event, not a cryptographic proof of both source
  histories.
- Namespacing preserves local identifiers but does **not** decide whether two
  differently named records describe the same real-world obligation or person.
- The merged authority question is deliberately conservative: no automatic
  inheritance. Bootstrap grants are a research stand-in for an explicit compact;
  they are not signatures and they are not rooted in a verified member vote.
- The long-term governance rule for producing later grants remains an open design
  question.
- Merging two federated institutions is **not modeled**. The merged institution starts
  with `federation.status = none`; parent membership and delegated authorities are not
  inherited. A future revision must either reject such a merge explicitly or model the
  federation transition. Do not read the current merge as continuing federation
  membership.
- The one-use budget is a deliberate research constraint, not a complete governance
  design; it prevents a permanent post-merge grant from silently becoming a new
  single point of authority.
