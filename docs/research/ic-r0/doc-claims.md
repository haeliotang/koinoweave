<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 documentation numeric claims

**Status:** `PACKAGE_ONLY`.

`check_doc_claims.py` scans research Markdown for numbers that also exist as evidence
counts:

- verification check count;
- scenario count;
- illegal-case count;
- event count;
- local link count;
- bundle entry count;
- federation fuzz seed count.

Every occurrence must equal the current evidence value.

Result:

```text
IC-R0 doc claims OK: numeric claims match evidence
```

Artifact: [evidence/doc-claims.json](evidence/doc-claims.json).

## Why

Several stale counts were found manually (CI 13, scenarios 17, bundle 86/120, links
107); this check covers them in one place.
