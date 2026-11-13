<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 visual prototype (C2)

**Status:** research prototype; `SIMULATION_ONLY`.

Open [prototype/index.html](prototype/index.html) in a browser. The page is fully
local, dependency-free and never contacts a network or a Koinoweave runtime.

![IC-R0 visual prototype](evidence/visual-prototype.png)

## What it shows

- membership and consent status;
- commons and private resources;
- obligations and disputes;
- event log;
- DP-COMMONS / DP-DIGNITY routing;
- explicit rejection results for unauthorized actions;
- lifecycle (active / dissolved / fissioned) and invariant status.

The controls are intentionally limited to the research operations: borrow, return,
dispute, resolve, self-exit, dissolve, fission and a deliberately rejected history
rewrite. Every result is rendered as a JSON status; nothing is signed or persisted.

## Checks

```bash
node --check docs/research/ic-r0/prototype/model.js
node --check docs/research/ic-r0/prototype/ui.js
node scripts/ic-r0/test_visual_model.js
python3 scripts/ic-r0/test_ui_accessibility.py
```

The model test covers routing, unauthorized borrow, dispute/resolution, exit with an
open obligation, history-rewrite rejection, dissolution and post-dissolution refusal.
The accessibility script checks structure only: language/title/headings, labelled
controls, button type/text, live regions and absence of external resources or positive
tabindex. It is **not** a WCAG audit and does not replace keyboard/screen-reader or
participant testing.

Headless Chrome was used to render the checked-in screenshot; the browser is not a
dependency of the prototype.

## Limits

- No real user testing, accessibility audit, keyboard-only session or mobile review.
- No persistence, identity, signature or network sync.
- The UI is a research communication aid, not a production product.
