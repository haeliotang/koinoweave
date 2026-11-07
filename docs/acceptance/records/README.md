# Acceptance records (append-only, immutable revisions)

Records are immutable by revision. `IMPLEMENTED`, `VALIDATED` and `GRANTED` are distinct states
(see `docs/acceptance/gates.md`). Automation never writes `granted: true`.

| Record | Candidate | Evidence revision | Status |
| --- | --- | --- | --- |
| [G0-G1-2026-11-07-r4](G0-G1-2026-11-07-r4/README.md) | `b493413` / tag `v0.1.0-rc.2` | `b493413` | G0/G1 **VALIDATED** (producer evidence); **GRANTED: no**; independent reproduction pending. Corrected packaging; includes A1 receipt-id-collision fix and adversarial finding attachment. |
| G0-G1-2026-11-07-r3 | `b493413` / tag `v0.1.0-rc.2` | `b493413` | **SUPERSEDED** before independent review: packaging layout placed record files under `records/` instead of a record directory. Tag retained; not moved. |

r1/r2 remain in prior history/main and are not rewritten. Canonical verification for r4:

```bash
git checkout evidence-G0-G1-2026-11-07-r4
python3 scripts/evidence/freeze_g0_g1.py --verify \
  docs/acceptance/records/G0-G1-2026-11-07-r4 \
  --tag evidence-G0-G1-2026-11-07-r4
```

The record carries `record.anchor` (digest over record metadata, manifest and logs). The annotated
tag message carries `record_anchor_sha256=<digest>` as an external anchor. This candidate does not
inherit r1/r2/r3 gate conclusions.
