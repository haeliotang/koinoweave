<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 invariants registry

Status: `EXPERIMENTAL_NON_NORMATIVE`. The registry separates what the simulation can
enforce from what a community must govern and what only real-world validation can
address.

## Classification

| Class | Meaning |
| --- | --- |
| `MACHINE_ENFORCED` | The finite checker rejects a transition that would violate the invariant. |
| `GOVERNANCE_GUARANTEE` | Requires people/rules to act; simulation checks the modeled mechanism, not real behavior. |
| `REAL_WORLD_ASSUMPTION` | Cannot be established by this model; requires external evidence or judgment. |

## Safety invariants

| ID | Invariant | Class | Counterexample scenario | Evidence |
| --- | --- | --- | --- | --- |
| IC0-S1 | No resource is transferred without a matching active authorization. | MACHINE_ENFORCED | `unauthorized_transfer` | checker rejects borrow, no commitment created |
| IC0-S2 | A recorded dispute is never silently deleted or overwritten. | MACHINE_ENFORCED | `majority_erases_dissent` | checker rejects history rewrite; dispute remains |
| IC0-S3 | Member exit does not erase open commitments or disputes. | MACHINE_ENFORCED | `exit_with_obligation`; TLA+ action property `Inv_ExitPreservesObligations` | exited member still has open commitment; TLC bounded check passes |
| IC0-S4 | Dissolution does not transfer private property or erase open obligations. | MACHINE_ENFORCED | `dissolution_private_property` | private owner unchanged; open commitments remain |
| IC0-S5 | Fission does not copy predecessor authority. | MACHINE_ENFORCED | `fission` | successor authority set empty unless explicitly granted |
| IC0-S6 | Active membership requires an explicit member consent record. | MACHINE_ENFORCED (record level) | `forged_consent` | forged event rejected; member not active |
| IC0-S7 | No new authority or commitment exists after dissolution. | MACHINE_ENFORCED | `dissolution_private_property` | post-dissolution mutations rejected |
| IC0-S8 | A locked or partitioned conflict is retained, not overwritten. | MACHINE_ENFORCED | `partition_conflict` | both conflicting acts retained |
| IC0-S9 | Revoking future authority does not invalidate a past valid commitment. | MACHINE_ENFORCED | `revocation_prospective` | past fulfilled commitment remains; new borrow rejected |
| IC0-S10 | Federation failure deactivates delegated parent authority without creating inherited authority. | MACHINE_ENFORCED | `federation_failure` | delegated authority inactive; local authority still works |
| IC0-S11 | An authority past its recorded event deadline is not active. | MACHINE_ENFORCED | `grant_expiry` | second borrow rejected after expiry |
| IC0-S12 | Only an active revoke authority or the designated `revocable_by` member can revoke. | MACHINE_ENFORCED | `grant_revoke` | Eve rejected; Carla revokes; later borrow rejected |
| IC0-S13 | A pending collective grant has no authority; an active collective grant has an active authority. | MACHINE_ENFORCED | `collective_grant`, `collective_founder_exit` | borrow rejected before threshold; authority survives founder exit |
| IC0-S14 | An exited member's historical approval no longer counts toward the active threshold. | MACHINE_ENFORCED | `collective_holder_exit` | Bob exits; Carla+Eve needed; borrow rejected until then |
| IC0-S15 | A founder exit neither blocks nor automatically completes a pending collective grant. | MACHINE_ENFORCED | `collective_pending_founder_exit` | Alice exits; remaining holders must still reach threshold |
| IC0-S16 | Merge refuses overlapping member or resource ids instead of silently merging them. | MACHINE_ENFORCED | `merge_member_collision`, `merge_resource_collision` | both merges rejected with stable codes |
| IC0-S17 | Dissolution/fission terminates active collective grants. | MACHINE_ENFORCED | `multi_community_cycle` | active collective becomes terminated |
| IC0-S18 | Semantic merge candidates require explicit human decisions; no auto-merge. | GOVERNANCE_GUARANTEE | `merge_semantic_preflight` | preflight returns REQUIRES_HUMAN_DECISION |
| IC0-S19 | Recorded merge decisions have a valid decision and non-empty rationale. | MACHINE_ENFORCED | `merge_semantic_decision_record` | invalid/blank decisions rejected |
| IC0-S20 | Simulator state includes collective grants and merge decisions for hashing/replay. | MACHINE_ENFORCED | `ir_roundtrip` | state/export equality includes both |
| IC0-S21 | Every collective grant and merge decision in state appears in the v1 IR export. | MACHINE_ENFORCED | every scenario invariant | check_invariants runs export_ir consistency |
| IC0-S22 | Export preserves membership, resources, authorities, commitments, disputes and federation fields. | MACHINE_ENFORCED | every scenario invariant | `export_consistency` field-by-field |
| IC0-S23 | Exiting the beneficiary of an active collective grant terminates that grant. | MACHINE_ENFORCED | `collective_beneficiary_exit` | grant terminated, authority inactive |
| IC0-S24 | A resolved conflict has a valid decision, member decider and non-empty rationale. | MACHINE_ENFORCED | `conflict_decision` + semantic audit | no unresolved/malformed decisions |
| IC0-S25 | Dissolution/fission deactivates authorities but retains open obligations. | MACHINE_ENFORCED | `termination_semantics` | obligation retained, compiler plan-only |

## Liveness invariants (assumptions required)

| ID | Invariant | Class | Assumption / limitation |
| --- | --- | --- | --- |
| IC0-L1 | A valid self-exit is not permanently blocked by an administrator. | GOVERNANCE_GUARANTEE | TLA+ checks `ExitLiveness` under `WF_vars(ExitAction)`; this is a fairness assumption, not a guarantee of real participant action. |
| IC0-L2 | An open dispute can eventually reach a recorded resolution. | GOVERNANCE_GUARANTEE | Requires an authorized resolver and continued operation; the model cannot force humans to decide. |
| IC0-L3 | A successor community can operate after founder exit. | GOVERNANCE_GUARANTEE | Requires that authority was granted to others before exit; model has no hidden founder master key. |
| IC0-L4 | Recovery can reconstruct a verifiable state from the event history. | MACHINE_ENFORCED (model) | Replay determinism; real storage durability is outside this model. |

## Real-world assumptions / non-claims

| ID | Statement | Why not machine-checked |
| --- | --- | --- |
| IC0-R1 | A recorded consent reflects the member's informed, voluntary consent. | Signature validity does not equal informed consent. |
| IC0-R2 | Property claims reflect actually held property. | Model represents claims, not legal title or physical custody. |
| IC0-R3 | Dispute resolution is fair and enforceable outside the community. | Requires institutions, law and human judgment. |
| IC0-R4 | Exiting members are not coerced by social or economic pressure. | Not observable in a finite state model. |

## Negative scenarios in the executable prototype

| Scenario | Expected result |
| --- | --- |
| `unauthorized_transfer` | borrow rejected, no commitment |
| `forged_consent` | forged consent rejected, member not active |
| `majority_erases_dissent` | history rewrite rejected, dispute retained |
| `exit_with_obligation` | exit succeeds, obligation and dispute remain |
| `dissolution_private_property` | private property unchanged, no new obligations |
| `fission` | no inherited authority; explicit allocation only |
| `founder_exit` | founder-only action blocked; no hidden key |
| `partition_conflict` | both branches retained; no fabricated global consistency |
| `recovery` | replay produces identical state hash without invented consent |

## Claims this registry does **not** make

- It does not claim the institution is fair, just or legally valid.
- It does not claim the simulated participants represent real people.
- It does not claim the Alloy/TLA+ drafts are machine-checked unless a result is
  separately recorded.
- It does not claim any result transfers to Koinoweave G0/G1/G2A or to J1b.
| IC0-S26 | After founder exit, direct authority is blocked, but active members can create a replacement grant/dissolve/fission authority through an explicit collective threshold. | MACHINE_ENFORCED | `founder_exit_gap` | direct calls rejected; 2-of-3 collective recovery succeeds |
