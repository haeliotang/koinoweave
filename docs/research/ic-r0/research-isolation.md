<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 research isolation audit

**Status:** `PACKAGE_ONLY` static scan.

`check_research_isolation.py` scans research scripts for:

- network/remote imports (`requests`, `urllib`, `socket`, ...);
- remote commands (`git push`, `curl`, `ssh`, ...);
- protocol-baseline paths (`crates/`, `protocols/`, `android/`, J1a/L9/K8).

Result:

```text
IC-R0 research isolation OK: 58 scripts, no remote/baseline access
```

Artifact: [evidence/research-isolation.json](evidence/research-isolation.json).

## Boundary

This is a static scan, not a security sandbox or proof of no side effects.
