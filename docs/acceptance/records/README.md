# Acceptance records (append-only)

Gate records are append-only. A corrected record supersedes the previous one by digest and names
it; previous records are never edited or deleted. `IMPLEMENTED`, `VALIDATED` and `GRANTED` are
distinct states (see `docs/acceptance/gates.md` §1.1a). Automation may never write
`granted: true`.

## Immutable evidence entry policy (from 2026-11-07)

- Every evidence revision gets its own immutable annotated tag:
  `evidence-<record>-r<n>` (for example `evidence-G0-G1-2026-11-07-r2`).
- A tag is never moved after publication. A defective revision is retained and marked
  `SUPERSEDED`; a new revision gets a new tag.
- An independent reproduction report must bind the full commit SHA, the artifact manifest digest,
  the evidence revision tag, and its own environment. Human sign-off must reference the evidence
  revision tag, never a movable branch or an unversioned alias.
- The unversioned `evidence-G0-G1-2026-11-07` tag existed before this policy and currently points to
  the same commit as `-r2`; it is a **deprecated alias** and must not be moved again.
- `evidence-G0-G1-2026-11-07-r1-superseded` retains the defective revision 1 for history.

| Record | Candidate | Evidence revision | Status |
| --- | --- | --- | --- |
| [G0-G1-2026-11-07](G0-G1-2026-11-07/README.md) (revision 2, tag `evidence-G0-G1-2026-11-07-r2`) | `e29502c` / tag `v0.1.0-rc.1` | `beb1174` | G0/G1 **VALIDATED** (producer evidence); **GRANTED: no**; independent reproduction pending. Revision 2 supersedes revision 1 (`0d76dbd`, tag `…-r1-superseded`), whose manifest included an untracked file. |

The G0/G1 record includes a SHA-256 manifest over protocol docs, schemas, fixtures, validators,
kernel/core code and raw command logs. Verify it with:

```bash
python3 scripts/evidence/freeze_g0_g1.py --verify docs/acceptance/records/G0-G1-2026-11-07
```
