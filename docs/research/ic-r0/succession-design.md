<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 succession design sketch

**Status:** `RESEARCH_HYPOTHESIS`; not implemented as a new runtime feature.

This note records what the simulator currently proves and what a future succession
mechanism would have to answer. It is a design hypothesis, not validated governance.

## What is already simulated

- a founder can exit while the institution stays `active`;
- direct `grant`/`dissolve`/`fission` by other members is rejected with
  `REJECTED_NO_AUTHORITY`;
- a 2-of-3 collective grant can create a replacement `grant` authority, after which
  further authority can be issued;
- a second collective grant can create a `dissolve` authority;
- open obligations, disputes, conflicts and retained exit ids survive the transition.

See [founder-exit-gap.md](founder-exit-gap.md) and invariant `IC0-S26` in
[invariants.md](invariants.md).

## Candidate mechanisms

1. **Pre-exit explicit succession grant** — the founder issues a named, scoped,
   revocable grant before exiting. Members see the successor and its scope before the
   founder leaves. This makes succession visible but depends on the founder acting.
2. **Post-exit collective recovery** — active members use a threshold grant to create
   the missing authority. This is the path the simulator already exercises. It depends
   on enough members being reachable and willing to act.
3. **Hybrid** — a pre-exit default plus a post-exit override with a higher threshold.

## Requirements for any future mechanism

- no hidden founder key and no automatic successor;
- successor scope is explicit and limited;
- the prior founder's authority becomes inactive on exit;
- obligations and dissent are not erased by succession;
- revocation of the successor remains possible;
- the mechanism is recorded as an event and survives export/import/replay;
- it is tested in TLA+/Alloy or an equivalent model before any deployment claim.

## Open questions

- What threshold and quorum are legitimate when membership is small or offline?
- Should a successor be able to dissolve the institution, or only grant/borrow?
- How are disputes about the succession itself preserved and decided?
- How does the mechanism behave under partition and corrupt recovery?

These are research questions, not settled answers. Any answer still needs external
validation with real participants.
