<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 fission export

**Status:** `SIMULATION_ONLY`.

The v1-draft document now preserves fission `successors`:

```json
{"id": "successor-1", "resources": ["drill"], "authorities": []}
```

`check_fission_roundtrip.py` fissions a workshop with an open obligation and an open
dispute, exports and imports the document, and checks:

- lifecycle `fissioned`;
- two successors exported/imported;
- successors carry no inherited authorities;
- the open obligation, retained exit id and open dissent are retained;
- successor ids are distinct;
- an active collective grant is terminated and not inherited;
- an open offline conflict record is retained;
- a second case fissions an institution after its parent federation failed, keeping
  `federation.status = failed` and the open obligation;
- semantic audit passes;
- compiler returns `SIMULATION_PLAN_ONLY`, `production_usable=false`.

Result:

```text
IC-R0 fission roundtrip OK: successors and obligations preserved
```

Artifact: [evidence/fission-roundtrip.json](evidence/fission-roundtrip.json).

## Bug found

Before this change, `successors` existed only in simulator state; a v1 export/import
lost the successor structure. The semantic audit now also rejects duplicate successor
ids, missing resources and inherited authorities.

## Boundary

- Successor data does not establish legal succession or property division.
- No real community, registry or transfer is involved.
