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

## Static accessibility checks

`test_ui_accessibility.py` checks: html lang, one h1, section headings, viewport,
labelled controls, unique element IDs, one main/header/footer landmark, button
`type=button`, unique button names, `role=status`/`aria-live` for result, event log, conflict and federation panels,
no positive tabindex, no autofocus and no external scripts/links. CSS must provide a
`:focus-visible` outline and must not suppress it, and the conflict-decision radio group
must share one name, have exactly one checked option, and use `fieldset`/`legend`. Key text/background pairs are
checked for a WCAG contrast ratio of at least 4.5:1. These are structural checks only; no
screen-reader or disabled-user session has been run.
- real identity, signature or consent;
- persistence across device loss;
- any production integration path.

## Offline conflict demo

The prototype now shows an offline conflict (`drill: left vs right`) and provides an
"Offline conflict" selector, a radio group for `adopt_left`/`adopt_right`/`split` and
"Record decision as Alice" control. The model requires
an active resolve authority, valid decision and non-empty rationale; the panel then
shows `RESOLVED_BY_DECISION`, decider and rationale. This is local simulation data, not
a real partition or vote.

## Fission view

Fission creates two successor cards showing each successor's commons resources and "no
inherited authority". The model invariant `successors_have_no_authority` is checked by
the visual model test.

## Federation view

The prototype can join a parent federation and then simulate parent failure. Joining adds
a delegated borrow authority; failure deactivates that delegated authority, marks the
federation `failed`, and keeps local authorities active. The panel shows parent,
status and delegated IDs.

## Keyboard E2E

The headless keyboard test activates Borrow and Return with Enter, then verifies the
full Tab order from Return through dispute, exit, dissolve, fission, rewrite, dispute
select, resolve, conflict select, decision radios, record-decision and reset. It then
focuses the radio group, uses ArrowDown to choose `adopt_right`, tabs to the record
button and presses Enter, checking the panel shows `RESOLVED_BY_DECISION` and
`adopt_right`. It then joins a parent federation with Enter, verifies `active` and the
delegated authority, triggers parent failure, and verifies `failed`. It uses CDP key
events, not DOM click().
