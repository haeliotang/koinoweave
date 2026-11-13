<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Institutional Continuity — IC-R0 matrix

**Status:** research draft; only the model-level rows are simulated. Real-world
continuity remains `EXTERNAL_VALIDATION_PENDING`.

## Founder Exit

| Question | Model result | Boundary |
| --- | --- | --- |
| Do resources and members remain usable? | yes in `founder_exit`; Bob still borrows after Alice exits | simulation only |
| Is there a hidden founder master key? | no such primitive exists; founder-only authority fails after exit | absence in model is not a proof about a future implementation |
| Can the community still resolve disputes? | only if another active resolve authority exists; otherwise the operation is blocked with `REJECTED_NO_AUTHORITY` | requires pre-exit delegation |
| Is exit only admin-gated? | no admin gate in the model; `ExitLiveness` is checked under weak fairness | fairness is an assumption, not a real participant guarantee |

## Institutional Fission

| Question | Model result | Boundary |
| --- | --- | --- |
| Are private resources moved? | no; private ladder remains Dan's | claim-level, not legal title |
| Are commons resources split? | yes by explicit allocation; no automatic inheritance | allocation is an input, not a fairness judgment |
| Are old obligations transferred? | no; the model retains them with the predecessor | real-world enforcement is external |
| Are old disputes retained? | yes in predecessor records | read-only historical reference |
| Is authority inherited? | no; successor authority list is empty unless newly granted | governance must create explicit grants |

## Federation Failure

| Question | Model result | Boundary |
| --- | --- | --- |
| Can a local community keep using self-held authority after the parent fails? | yes in `federation_failure`; Bob's local borrow authority still works | local authority must have been retained |
| Are delegated parent authorities deactivated? | yes; all `source = federation:<parent>` authorities become inactive | model-level; real parent may fail silently |
| Can the community inherit new parent authority? | no; no new authority is created on failure | explicit new grants would be required |
| Are local obligations and disputes preserved? | unchanged model state | real storage durability is external |

The federation is a model-level parent link with explicitly delegated authorities. The
IR `federation` field remains intentionally minimal; exit terms and multi-parent
federation are future work.

## Institutional Recovery

| Question | Model result | Boundary |
| --- | --- | --- |
| Can the same seed replay the same trace? | yes; `recovery` rebuilds state from the event trace and compares state hashes | deterministic model, not durable storage |
| Can consent be invented on replay? | no consent event is synthesized by replay; a consent record must be in the event history | signature authenticity remains external |
| Can corrupt history be refused? | yes; an unknown event makes replay return `BLOCKED_CORRUPT_HISTORY` | real corrupted-media recovery is out of scope |
| Can unavailable operations report a reason? | yes; rejected actions carry stable codes | real recovery from corrupted media is out of scope |

## Maturity

| Continuity mode | State |
| --- | --- |
| Founder exit | `SIMULATED` |
| Fission | `SIMULATED` |
| Partition conflict | `SIMULATED` (retained conflict, no global consistency) |
| Federation failure | `SIMULATED` |
| Recovery | `SIMULATED_MODEL` |
## Community Merge

`merge_communities` requires explicit consent from all active members, unions members
and resources, retains obligations, disputes and private ownership, and marks all
prior authorities inactive. A post-merge borrow without a new grant is rejected.
The optional `bootstrap_grants` compact creates explicit `merge-compact` authorities;
grants can be use-limited (the scenario uses one use), so they are not automatic
inheritance and not a verified vote. This is a model-level merge,
not legal succession.

## Institutional Portability

`portability_migration` exports the event trace + state, imports it into a fresh
runtime, and verifies replay equality. A tampered snapshot is rejected with
`BLOCKED_CORRUPT_IMPORT`. This is model-level portability; the digest is integrity,
not authenticity, and importing does not confer authority to act.

| Authority expiry | `SIMULATED` (event sequence, not wall clock) |
| Delegated revocation | `SIMULATED` (single designated member) |
| Collective threshold grant | `SIMULATED` (no signatures) |
| Collective holder exit | `SIMULATED` (historical approval retained, inactive weight) |
| Collective founder exit | `SIMULATED` (activated authority survives) |
| Merge collisions | `SIMULATED` (refused) |
| Combined merge/collective/fission cycle | `SIMULATED` (single deterministic run) |
| Merge semantic preflight | `SIMULATED` (explicit human decision required) |
| Auditable merge decisions | `SIMULATED` (event + rationale, not signature) |
| Pending collective founder exit | `SIMULATED` (remaining holders must still reach threshold) |
| Real-world continuity | `EXTERNAL_VALIDATION_PENDING` |

## Federation failure formal model

`models/federation.tla` captures the core rule: parent failure clears delegated
authority but preserves local authority. TLC checked 5 states / 2 distinct with no
error; a mutation that erases local authority is rejected.
