<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 termination semantics

**Status:** `SIMULATION_ONLY`.

Dissolution or fission deactivates authorities but must **retain open obligations**.
`check_termination_semantics.py` builds a workshop with an open borrow, an open
dispute and an active collective grant, dissolves it, exports v1 IR, runs the
independent semantic audit and the compiler, and checks:

- lifecycle is `dissolved`;
- the open obligation, its retained exit id, open dissent and open offline conflict
  are retained;
- the collective grant is terminated;
- private property (`ladder`, owned by `dan`) is not transferred;
- no authority remains active;
- a second case dissolves an institution after its parent federation failed, keeping
  `federation.status = failed` and its open obligation;
- semantic audit passes;
- compiler returns `SIMULATION_PLAN_ONLY` with `production_usable=false`.

Result:

```text
IC-R0 termination semantics OK: obligations retained, authorities inactive
```

Artifact: [evidence/termination-semantics.json](evidence/termination-semantics.json).

## Bug found

Fuzz initially failed because the compiler and the semantic audit rejected any
terminated institution with open commitments. That contradicted the design rule that
dissolution does not erase historical obligations. The rule was removed; only active
authorities are forbidden after termination.

## Formal model

`models/workshop.tla` models `Dissolve` as clearing `authorities` while leaving
`obligations` unchanged. TLC checks `Inv_DissolvedNoAuthorities` and the temporal
property `Inv_DissolvePreservesObligations` over 10,192 generated states / 427
distinct, with no error. This is still a bounded abstraction, not a legal proof.

## Boundary

- Retaining an obligation is a data-level statement; it does not prove the obligation
  can be enforced in the real world.
- No legal or financial effect is modeled.
