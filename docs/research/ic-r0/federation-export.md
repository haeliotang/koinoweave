<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 federation export

**Status:** `SIMULATION_ONLY`.

The v1-draft `federation` object now preserves:

- `parent`
- `status` (`none` / `active` / `failed`)
- `delegated_authorities`

`check_federation_roundtrip.py` joins a parent, fails the federation, exports and
imports the document, and checks that the failed status and delegated set survive and
the delegated authority remains inactive.

Current result:

```text
IC-R0 federation roundtrip OK: failed status and delegated set preserved
```

Artifact: [evidence/federation-roundtrip.json](evidence/federation-roundtrip.json).

## Bug found

Before this change, export kept only `parent`; a local-first export/import could turn a
failed federation back into an active one and lose the delegated set. The semantic
audit did not check federation consistency. Both are now covered.

## Boundary

- This is data-level preservation, not a real federation protocol or trust proof.
