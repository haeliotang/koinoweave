<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 interactive prototype (terminal)

**Status:** research prototype; `SIMULATION_ONLY`.

The first C2 prototype is a terminal interaction loop, not a production UI. It exists
to make the institutional state and rejections inspectable before investing in a
graphical client.

```bash
printf '%s\n' \
  'borrow bob drill' \
  'borrow bob saw' \
  'dispute carla drill' \
  'exit_member bob' \
  'dissolve alice' \
  'borrow bob drill' \
  'unknown-operation bob' \
| python3 scripts/ic-r0/ic_r0.py --interactive
```

Each output line is JSON. The banner and every result carry `SIMULATION_ONLY`; no
capability or consent is created for a real deployment. A checked-in transcript is at
[evidence/interactive-session.jsonl](evidence/interactive-session.jsonl).

## What the prototype demonstrates

- an operator can inspect the current membership, resources, authorities,
  obligations, disputes and conflicts;
- an unauthorized attempt returns a stable rejection code rather than a silent
  success;
- exit, dissent and dissolution are visible as separate institutional events;
- unknown operations are rejected as unsupported domain-pack operations;
- the same command sequence is deterministic from the same seed.

## Not demonstrated

- real user comprehension, visual usability or accessibility;
- real identity, signature or consent;
- persistence across device loss;
- any production integration path.
