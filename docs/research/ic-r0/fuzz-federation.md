<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 federation fuzz

**Status:** `SIMULATION_ONLY`.

`check_fuzz_federation.py` runs 10 seeds of:

1. join a parent federation with four delegated authorities, including a grant authority with no local counterpart;
2. fail the parent federation;
4. require delegated authority inactive, no active `federation:` authority, and the
   delegated grant unusable, the local conflict and active local collective retained,
   and a retained exit obligation preserved;
4. export/import and require failed status/delegated set preserved;
5. require semantic audit clean and compiler still plan-only.

Result:

```text
IC-R0 federation fuzz OK: 10 seeds
```

Artifact: [evidence/fuzz-federation.json](evidence/fuzz-federation.json).

## Boundary

This is randomized model-level fuzz, not a real federation protocol test.
