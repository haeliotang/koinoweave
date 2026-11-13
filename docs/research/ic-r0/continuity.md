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

## Institutional Fission

| Question | Model result | Boundary |
| --- | --- | --- |
| Are private resources moved? | no; private ladder remains Dan's | claim-level, not legal title |
| Are commons resources split? | yes by explicit allocation; no automatic inheritance | allocation is an input, not a fairness judgment |
| Are old obligations transferred? | no; the model retains them with the predecessor | real-world enforcement is external |
| Are old disputes retained? | yes in predecessor records | read-only historical reference |
| Is authority inherited? | no; successor authority list is empty unless newly granted | governance must create explicit grants |

## Federation Failure

Not implemented in the IC-R0 simulator. The IR has a `federation` placeholder, but no
parent/child authority, exit terms or failure scenario. This is an open B3 item.

## Institutional Recovery

| Question | Model result | Boundary |
| --- | --- | --- |
| Can the same seed replay the same trace? | yes; canonical trace and state hashes match | deterministic model, not durable storage |
| Can consent be invented on replay? | no consent event is synthesized by replay; a consent record must be in the event history | signature authenticity remains external |
| Can unavailable operations report a reason? | yes; rejected actions carry stable codes | real recovery from corrupted media is out of scope |

## Maturity

| Continuity mode | State |
| --- | --- |
| Founder exit | `SIMULATED` |
| Fission | `SIMULATED` |
| Partition conflict | `SIMULATED` (retained conflict, no global consistency) |
| Federation failure | `DESIGN_ONLY` |
| Recovery | `SIMULATED_MODEL` |
| Real-world continuity | `EXTERNAL_VALIDATION_PENDING` |
