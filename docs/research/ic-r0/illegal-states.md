<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 illegal-state fixtures

**Status:** `SIMULATION_ONLY`.

`scripts/ic-r0/check_illegal_states.py` constructs illegal IR documents in memory and
requires the independent semantic checker to reject each one.

## Cases

1. active member without consent
2. private resource without owner
3. active authority held by an exited member
4. open commitment with missing authorization
5. active collective grant without authority
6. dissolved institution with an active authority
7. merge decision with blank rationale
8. conflict referencing a missing resource
9. resolved conflict without a valid member decision/rationale
10. successor referencing a missing resource
11. successor inheriting authority
12. duplicate successor id
13. active federation without a parent
14. failed federation with a missing delegated authority
15. retained commitment that does not exist

## Result

```text
IC-R0 illegal-state fixtures OK: 15 cases rejected
```

Artifact: [evidence/illegal-ir-cases.json](evidence/illegal-ir-cases.json).

## Boundary

These are structural/semantic fixtures. They do not prove that a real institution would
be fair, lawful or free of undiscovered illegal states.
