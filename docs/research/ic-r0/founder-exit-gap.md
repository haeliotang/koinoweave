<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 founder-exit authority gap and collective recovery

**Status:** `SIMULATION_ONLY` / `KNOWN_LIMITATION`.

`check_founder_exit_gap.py` records what happens when the founder exits before
appointing a successor, and whether members can recover authority.

## Direct succession is blocked

- alice exits;
- the institution stays `active`;
- no active member holds `grant`, `dissolve` or `fission` authority;
- bob's direct attempts return `REJECTED_NO_AUTHORITY`;
- ordinary borrow still works.

This is the safety half: the simulator never invents a successor or casts a hidden
founder vote.

## Collective recovery exists

The same script then shows an explicit recovery path:

1. bob proposes a collective grant with action `grant`, holders `bob/carla/dan`,
   threshold 2;
2. bob and carla approve it; after bob's single approval the grant is still
   `pending` and no authority exists;
3. bob receives an active `grant` authority and can issue
   `succession-borrow`;
4. a second institution shows the same threshold mechanism creating a `dissolve`
   authority, after which bob can dissolve the institution;
5. a third institution uses the same mechanism to create a `fission` authority,
   after which bob can fission the institution.

So the founder-exit gap is **not** a dead end, but recovery is:

- collective, not unilateral;
- explicit, not automatic;
- still a simulation-only governance path, not validated in a real community.

Result:

```text
IC-R0 founder-exit gap OK: direct succession blocked; collective recovery works
```

Artifact: [evidence/founder-exit-gap.json](evidence/founder-exit-gap.json).

## Formal-model status

`IC0-S26` is enforced by simulator scenarios and `check_founder_exit_gap.py`. It is
**not yet modelled in TLA+ or Alloy**; the existing `workshop.tla`, `collective.tla`
and Alloy models do not cover founder-exit collective recovery. A separate bounded
32-state model is in [s26-state-space.md](s26-state-space.md), but it is a small
hand-written abstraction, not a TLA+/Alloy proof. Treat formal coverage as pending.
