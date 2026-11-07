# Acceptance records (append-only)

Gate records are append-only. A corrected record supersedes the previous one by digest and names
it; previous records are never edited or deleted. `IMPLEMENTED`, `VALIDATED` and `GRANTED` are
distinct states (see `docs/acceptance/gates.md` §1.1a). Automation may never write
`granted: true`.

| Record | Candidate | Evidence revision | Status |
| --- | --- | --- | --- |
| [G0-G1-2026-11-07](G0-G1-2026-11-07/README.md) (revision 2) | `e29502c` / tag `v0.1.0-rc.1` | `beb1174` | G0/G1 **VALIDATED** (producer evidence); **GRANTED: no**; independent reproduction pending. Revision 2 supersedes pre-publication revision 1 (`0d76dbd`), whose manifest included an untracked file. |

The G0/G1 record includes a SHA-256 manifest over protocol docs, schemas, fixtures, validators,
kernel/core code and raw command logs. Verify it with:

```bash
python3 scripts/evidence/freeze_g0_g1.py --verify docs/acceptance/records/G0-G1-2026-11-07
```
