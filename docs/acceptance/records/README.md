# Acceptance records (append-only, immutable revisions)

Records are immutable by revision. `IMPLEMENTED`, `VALIDATED` and `GRANTED` are distinct states
(see `docs/acceptance/gates.md`). Automation never writes `granted: true`.

| Record | Candidate | Evidence revision | Status |
| --- | --- | --- | --- |
| [G0-G1-2026-11-07-r3](G0-G1-2026-11-07-r3/README.md) | `b493413` / tag `v0.1.0-rc.2` | `b493413` | G0/G1 **VALIDATED** (producer evidence); **GRANTED: no**; independent reproduction pending. Includes A1 receipt-id-collision fix and adversarial finding attachment. |

The r1/r2 records remain on the prior history/main branch and are not rewritten by this candidate
branch. Canonical verification for r3:

```bash
git checkout evidence-G0-G1-2026-11-07-r3
python3 scripts/evidence/freeze_g0_g1.py --verify \
  docs/acceptance/records/G0-G1-2026-11-07-r3 \
  --tag evidence-G0-G1-2026-11-07-r3
```

The record carries `record.anchor` (digest over record metadata, manifest and logs). The annotated
tag message carries `record_anchor_sha256=<digest>` as an external anchor. This is the r3 candidate;
it does not inherit r1/r2 gate conclusions.
