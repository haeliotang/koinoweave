<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 portability/recovery fuzz

**Status:** `SIMULATION_ONLY`.

`scripts/ic-r0/check_fuzz_recovery.py` builds 10 random states (20 actions each) and
checks:

- snapshot export/import preserves the state hash and retained exit ids;
- v1 IR export/import/re-export is canonical-equal, including any open offline conflicts;
- member exit, including founder (alice) exit, keeps the state recoverable;
- a dedicated founder-exit run per seed: founder exits with an open obligation, the
  institution stays active, a non-founder completes the obligation, and snapshot/IR
  recovery still holds;
- a second founder-exit run after federation failure: failed history is retained,
  other members' authority stays active, and recovery still holds;
- dissolution/fission does not drop open obligations;
- the exported IR passes the independent semantic audit and compiles to
  `SIMULATION_PLAN_ONLY`;
- a corrupted snapshot event is rejected with `BLOCKED_CORRUPT_IMPORT`.

Current result:

```text
IC-R0 recovery fuzz OK: 10 seeds, snapshot/IR/corrupt checks hold
```

Artifact: [evidence/fuzz-recovery.json](evidence/fuzz-recovery.json).

## Boundary

- Recovery is tested by mutating one event kind; it is not a full corruption model.
- Snapshot/IR checks are local serialization checks, not external portability.
- No real device, network or backup system is involved.
