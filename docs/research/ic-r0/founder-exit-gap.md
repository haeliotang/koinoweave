<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 founder-exit authority gap

**Status:** `KNOWN_LIMITATION` / `SIMULATION_ONLY`.

`check_founder_exit_gap.py` records what happens when the founder exits before
appointing a successor:

- alice exits;
- the institution stays `active`;
- no active member holds `grant`, `dissolve` or `fission` authority;
- bob's attempts return `REJECTED_NO_AUTHORITY`;
- ordinary borrow still works;
- v1 export/import and the compiler remain consistent.

Result:

```text
IC-R0 founder-exit gap OK: authority creation is blocked, not faked
```

This is a deliberate safety property and a real liveness gap:

- safe: the simulator never invents a successor or casts a hidden founder vote;
- limiting: without an explicit pre-exit succession grant or external governance
  decision, the community cannot create new authority, dissolve or fission.

It is not a claim that founder exit is solved. A future revision needs an explicit
succession/authority-recovery mechanism that is itself consented to and modelled.

Artifact: [evidence/founder-exit-gap.json](evidence/founder-exit-gap.json).
