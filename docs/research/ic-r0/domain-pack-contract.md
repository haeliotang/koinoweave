<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 Domain Pack contract (C1 research)

**Status:** `SIMULATION_ONLY / EXTERNAL_VALIDATION_PENDING`.

This is a conformance contract for the two research simulation adapters, not a
cross-project integration claim. An independent implementation may implement the
same routing and status contract without using this Python code.

## Pack routing

| Operation | Required pack |
| --- | --- |
| `borrow`, `return_tool`, `grant`, `revoke`, `dissolve`, `fission` | `DP-COMMONS` |
| `invite`, `consent`, `exit_member`, `dispute`, `resolve_dispute`, `rewrite_dispute` | `DP-DIGNITY` |

An operation must route to exactly one pack. Unknown operations must return
`UNSUPPORTED_DOMAIN_PACK`, not a silent success or a fabricated pack.

## Conformance vectors

| Case | Expected |
| --- | --- |
| `borrow` with unknown resource | `REJECTED_DOMAIN_PACK / UNSUPPORTED_INVARIANT` |
| `exit_member` of an active member | `SIMULATED`, routed only to DP-DIGNITY |
| `borrow` without matching authority | `REJECTED / REJECTED_UNAUTHORIZED` |
| `rewrite_dispute` on a recorded dispute | `REJECTED / REJECTED_HISTORY_REWRITE` |
| unknown operation | `REJECTED_DOMAIN_PACK / UNSUPPORTED_DOMAIN_PACK` |
| full loop below | every step `SIMULATED`, no production authorization |

## Full B2 loop

```text
invite frank
consent frank
grant frank borrow drill
borrow frank drill
return frank drill
dispute frank saw
resolve dispute
exit frank
fission drill/saw
```

The checked-in evidence records this loop in `domain_packs.contract.full_loop`.
It exercises DP-DIGNITY for invitation/consent/exit/dispute and DP-COMMONS for
authority/borrow/return/fission. The resulting lifecycle is `fissioned`; successors
have no inherited authority.

## Boundary

- No real capability, signature, identity or database is touched.
- The contract does not claim external implementers can interoperate yet; it is a
  testable candidate for future independent implementation.
- The terminal prototype is a separate C2 artifact and is not a production UI.
