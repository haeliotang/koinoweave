<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 derived-artifact digest links

**Status:** `PACKAGE_ONLY`.

`check_digest_links.py` recomputes the canonical digest of the checked-in evidence and
requires:

- `acceptance.evidence_digest` equals it;
- seed and scenario count match;
- `external_validation` remains `PENDING`.

Result:

```text
IC-R0 digest links OK: acceptance references current evidence
```

Artifact: [evidence/digest-links.json](evidence/digest-links.json).

## Why

The main evidence was once stale after a state-model change; this guard makes a
derived artifact's remembered digest fail when the evidence changes.
