<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 documentation link audit

**Status:** `PACKAGE_ONLY`.

`check_docs_links.py` scans every Markdown file under `docs/research/ic-r0`, ignores
external URLs and anchors, requires every local link target to exist, and validates
`file.md#anchor` links against target headings (currently no cross-document anchors).

Result:

```text
IC-R0 docs links OK: 158 local links resolve
```

Artifact: [evidence/docs-links.json](evidence/docs-links.json).

## Found issue

`external-contract.md` linked to a never-written `external-contract-result.json`; it now
points to the actual `external-contract-self-test.json`.
